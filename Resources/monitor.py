#!/usr/bin/env python3
"""核对本机代理路径和各服务的出口，在已确认的异常持续期间保护受管程序。"""
import argparse
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True

from guard_targets import enforce, protected_processes
from process_identity import last_system_wake, process_identity

GROUP = "🛡️ AI保护"
# 策略组名会随订阅变化（改名、合并、整包替换）。硬编码名字一旦对不上，
# 引擎就会判定配置异常并停摆 —— 出口 IP 变了也不会有任何事件。
# 因此组名改为「可解析」：优先 data/group.txt 指定，其次默认名，
# 最后回退到规则里 AI 域名实际指向的组，并由规则一致性校验兜底安全。
PROXY_TYPES = {"Shadowsocks", "ShadowsocksR", "Trojan", "Vmess", "Vless", "Hysteria",
               "Hysteria2", "Tuic", "WireGuard", "Socks5", "Http", "Snell", "Ssh",
               "AnyTLS", "Mieru"}
# 必须由保护组承载的域名：规则指向不符即视为配置异常。
GROUP_HOSTS = ("api.anthropic.com", "claude.ai", "platform.claude.com")
# OpenAI 允许使用其他已确认的单代理路径，其结果同样参与整体验证。
EXTRA_HOSTS = ("api.openai.com",)
HOSTS = GROUP_HOSTS + EXTRA_HOSTS
REQUIRED_HOSTS = HOSTS
ENGINE_VERSION = "1.0.3"
FRESH_SECONDS = 90
DATA = Path.home() / "Library/Application Support/AIExitIPGuard"
SOCKET = "/var/run/clash-verge-service/users/%d/verge-mihomo.sock" % os.getuid()

INTERVAL = 5          # 本地安全检查周期（秒）
PROBE_INTERVAL = 15   # 出口 IP 探测周期（秒）
FAILURE_LIMIT = 5     # 连续无效探测多少轮后判定不可用
RETRY_DELAY = 1.5     # 整组探测失败后，复核前的等待时间（秒）
ERROR_BACKOFF = 5     # 单轮异常（如磁盘写入失败）后的退避时间（秒）

# 探测失败的日志节流：同样的失败组合最多每 60 秒写一行，
# 否则节点真挂了会把 engine.log 刷满。
_probe_failure_sig = None
_probe_failure_time = 0.0

TITLES = {
    "core_down": "AI保护：Clash 本地检查不可用",
    "tun_off": "AI保护：TUN 模式已关闭",
    "offline": "AI保护：Clash 核心不可达",
    "unsafe": "AI保护：保护配置异常",
    "drift": "AI保护：出口 IP 已变化",
    "node": "AI保护：出口节点已变化",
    "inconsistent": "AI保护：不同服务出口不一致",
    "unavailable": "AI保护：连续多轮无法探测",
}


class UnsafeRoute(Exception):
    pass


def now():
    return time.time()


def initial():
    return {"version": 1, "baseline": None, "paused": False, "status": "starting",
            "message": "正在检查保护分组", "events": [], "active_alert": None,
            "candidate": None, "candidate_count": 0, "failures": 0,
            "baseline_candidate": None, "last_valid_at": None, "last_valid_ip": None, "host_last_valid_at": {},
            "required_hosts": list(REQUIRED_HOSTS), "quarantine": False, "enforcement": None}


def atomic_json(path, value):
    temp = path.with_name(path.name + ".%s.tmp" % uuid.uuid4().hex)
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(value, out, ensure_ascii=False, indent=2)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    except BaseException:
        # 写入或替换失败时清掉残留临时文件，避免磁盘紧张时越积越多。
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(str(temp))
        raise


def log_engine_error(message):
    """仅写调用方生成的错误类别，限制本地诊断日志大小。"""
    with contextlib.suppress(OSError):
        log = DATA / "engine.log"
        if log.exists() and log.stat().st_size >= 1024 * 1024:
            os.replace(log, DATA / "engine.previous.log")
        with log.open("a") as out:
            out.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), message))


@contextlib.contextmanager
def state_lock():
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(DATA / "state.lock", "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def read_state_file(path):
    raw = path.read_text()
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or value.get("version") != 1:
            raise ValueError()
        if "baseline" not in value or not isinstance(value.get("events"), list):
            raise ValueError()
        baseline = value["baseline"]
        if baseline is not None and (not isinstance(baseline, dict) or
                                     not isinstance(baseline.get("ip"), str) or
                                     not isinstance(baseline.get("node"), str)):
            raise ValueError()
    except (ValueError, TypeError):
        raise ValueError("监控状态无法校验，原文件与原基准已保留") from None
    return value


def load_state():
    try:
        return read_state_file(DATA / "state.json")
    except FileNotFoundError:
        if (DATA / "state.recovery.json").exists():
            raise ValueError("原状态缺失，等待守护引擎恢复已保存的基准") from None
        return initial()


_recovery_fields = ("baseline", "baseline_revision", "paused", "pause_revision", "active_alert", "quarantine")


def persist_recovery(value):
    path = DATA / "state.recovery.json"
    try:
        saved = read_state_file(path)
        if all(saved.get(k) == value.get(k) for k in _recovery_fields):
            return
    except (FileNotFoundError, ValueError):
        pass
    checkpoint = initial()
    checkpoint.update({k: value[k] for k in _recovery_fields if k in value})
    atomic_json(path, checkpoint)


def recover_for_owner():
    """仅持锁引擎能从独立控制备份恢复。旧采样和心跳不能成为恢复证据。"""
    owner = json.loads((DATA / "run.lock").read_text())
    identity = process_identity(os.getpid())
    if owner.get("pid") != identity.pid or owner.get("started_us") != identity.started:
        raise ValueError("恢复监测状态需要已核实的本机引擎")
    recovered = read_state_file(DATA / "state.recovery.json")
    path = DATA / "state.json"
    if path.exists():
        evidence = DATA / ("state.invalid-%s.json" % uuid.uuid4().hex)
        os.link(path, evidence)
    recovered.update(engine_version=ENGINE_VERSION, engine_instance=owner["instance"],
                     engine_pid=identity.pid, engine_started_us=identity.started,
                     engine_started_at=identity.started / 1_000_000, check_requested=True,
                     status="paused" if recovered.get("paused") else "starting",
                     message="已恢复控制设置，等待重新核实出口")
    event(recovered, "state_recovered", "AI保护：已恢复监控设置", "监控状态异常，已恢复上次保存的基准和暂停设置")
    atomic_json(path, recovered)
    return recovered


def save_state(value):
    """写状态。磁盘写满等 IO 故障只记日志并返回 False，绝不终止监控。

    原实现在 Errno 28 时直接抛出，导致引擎退出、监控静默停摆
    （2026-11-14 实例）。
    """
    try:
        _save_state(value)
    except OSError as exc:
        log_engine_error("写状态失败（系统错误 %s）" % exc.errno)
        return False
    return True


def _save_state(value):
    previous = load_state()
    atomic_json(DATA / "state.json", value)
    try:
        persist_recovery(value)
    except OSError as exc:
        log_engine_error("控制备份写入失败（系统错误 %s）" % exc.errno)
    ids = {e.get("id") for e in previous.get("events", []) if isinstance(e, dict)}
    for entry in value.get("events", []):
        if entry["id"] in ids:
            continue
        try:
            log = DATA / "events.jsonl"
            if log.exists() and log.stat().st_size >= 1024 * 1024:
                os.replace(log, DATA / "events.previous.jsonl")
            record = {k: entry[k] for k in ("id", "time", "kind", "title", "notify")}
            with log.open("a") as out:
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:
            log_engine_error("历史记录保存失败（系统错误 %s）" % exc.errno)


def event(state, kind, title, body, notify=True):
    value = {"id": uuid.uuid4().hex, "time": now(), "kind": kind,
             "title": title, "body": body, "notify": notify}
    state["events"] = (state.get("events", []) + [value])[-30:]
    return value


# ---------- Clash 核心 ----------

def core(path):
    result = subprocess.run(["/usr/bin/curl", "--disable", "--silent", "--show-error",
                             "--fail", "--max-time", "3", "--noproxy", "*",
                             "--unix-socket", SOCKET, "http://localhost" + path],
                            capture_output=True, timeout=4)
    if result.returncode:
        raise ConnectionError("Clash 核心未连接")
    return json.loads(result.stdout)


def tun_interface(config):
    """把同一段隧道网段的本机路由、接口标志和接口地址对齐。"""
    tun = config.get("tun") or {}
    if not tun.get("enable"):
        return None
    configured = tun.get("device") or ""
    addresses = []
    for key in ("inet4-address", "inet6-address"):
        family = tun.get(key) or tun.get(key.replace("-", "_")) or []
        addresses.extend([family] if isinstance(family, str) else family)
    network = None
    for address in addresses:
        try:
            item = ipaddress.ip_interface(address)
            if item.network.num_addresses >= 4:
                network = item.network
                break
        except ValueError:
            continue
    if network is None:
        pool = (config.get("dns") or {}).get("fake-ip-range") or "198.18.0.1/16"
        network = ipaddress.ip_network(pool, strict=False)
    if network.num_addresses < 4:
        return None
    destination = str(network.network_address + 2)
    family_flag = "-inet" if network.version == 4 else "-inet6"
    route = subprocess.run(["/sbin/route", "-n", "get", family_flag, destination],
                           capture_output=True, text=True, timeout=3)
    match = re.search(r"^\s*interface:\s*([\w.:-]+)\s*$", route.stdout, re.M)
    if route.returncode or not match:
        return None
    device = match.group(1)
    if configured and configured not in (device, "auto") and not (
            configured == "utun" and re.fullmatch(r"utun\d+", device)):
        return None
    interface = subprocess.run(["/sbin/ifconfig", device], capture_output=True,
                               text=True, timeout=3)
    flags = re.search(r"^" + re.escape(device) + r":\s+flags=(?:0x)?[0-9a-fA-F]+<([^>]*)>", interface.stdout)
    if interface.returncode or not flags or not {"UP", "POINTOPOINT"}.issubset(flags[1].split(",")):
        return None
    for address in re.findall(r"^\s+inet6?\s+(\S+)", interface.stdout, re.M):
        if ipaddress.ip_address(address.split("%", 1)[0]) in network:
            return device
    return None


def listening_proxy(port):
    """用仅指向回环监听器的 HTTP 请求验证端口，绝不向外部地址转发。"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.8) as conn:
            conn.settimeout(0.8)
            conn.sendall(b"OPTIONS * HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            with conn.makefile("rb") as response:
                return bool(re.match(rb"^HTTP/1\.[01] [1-5]\d\d(?: |\r)", response.readline(256)))
    except OSError:
        return False


def clause_matches(host, kind, payload):
    """按「TCP/443 访问某个域名」这一成立前提，判定单个子句是否命中。
    返回 None 表示无法核实（保守起见按不安全处理）。"""
    if kind == "Network":
        return payload.lower() == "tcp"
    if kind == "DstPort":
        try:
            return any(int(p.split("-")[0]) <= 443 <= int(p.split("-")[-1])
                       for p in payload.split("/"))
        except ValueError:
            return None
    if kind == "Domain":
        return host == payload.lower()
    if kind == "DomainSuffix":
        return host == payload.lower() or host.endswith("." + payload.lower())
    if kind == "DomainKeyword":
        return payload.lower() in host
    return None


def and_matches(host, payload):
    """AND 规则求值。旧实现只认 `(Network,udp) && (DomainSuffix,…)` 这一种写法，
    订阅换掉后出现 `(Network,udp) && (DstPort,3478)` 就直接判「无法核实」并停摆。
    这里改为通用求值：全部子句可核实才允许跳过，任一未知仍按不安全处理。"""
    body = payload.strip()
    if body.startswith("(") and body.endswith(")"):
        body = body[1:-1]
    result = True
    for part in body.split("&&"):
        item = part.strip().strip("()").strip()
        if "," not in item:
            return None
        kind, value = item.split(",", 1)
        outcome = clause_matches(host, kind.strip(), value.strip())
        if outcome is None:
            return None
        result = result and outcome
    return result


def rule_target(host, rules):
    for rule in rules:
        if rule.get("extra", {}).get("disabled"):
            continue
        kind, payload = rule.get("type"), rule.get("payload", "")
        # 探测只使用 HTTPS/TCP；仅跳过能够证明不会匹配的前置规则。
        if kind == "AND":
            outcome = and_matches(host, payload)
            if outcome is None:
                raise UnsafeRoute("探测域名前有无法核实的组合规则")
            if not outcome:
                continue
            return rule.get("proxy")
        if kind == "Network":
            matches = payload.lower() == "tcp"
        elif kind == "DstPort":
            try:
                matches = any(int(p.split('-')[0]) <= 443 <= int(p.split('-')[-1])
                              for p in payload.split('/'))
            except ValueError:
                raise UnsafeRoute("无法核实前置端口规则")
        elif kind == "Domain":
            matches = host == payload.lower()
        elif kind == "DomainSuffix":
            matches = host == payload.lower() or host.endswith("." + payload.lower())
        elif kind == "DomainKeyword":
            matches = payload.lower() in host
        elif kind == "Match":
            matches = True
        else:
            raise UnsafeRoute("探测域名前有无法核实的规则：" + str(kind))
        if matches:
            return rule.get("proxy")
    return None


def group_candidates(rules):
    names = []
    try:
        override = (DATA / "group.txt").read_text().strip()
        if override:
            names.append(override)
    except OSError:
        pass
    env = os.environ.get("ENVGUARD_AI_GROUP", "").strip()
    if env:
        names.insert(0, env)
    names.append(GROUP)
    names.extend(rule_target(host, rules) for host in GROUP_HOSTS)
    return names


def proxy_path(proxies, target):
    """仅能沿已确定的手动选择落到一个实际代理。"""
    path = []
    while isinstance(target, str) and target and target not in path:
        item = proxies.get(target) or {}
        path.append(target)
        if item.get("type") in PROXY_TYPES:
            return path
        if item.get("type") != "Selector":
            break
        target = item.get("now")
    return []


def checked_route(config, device, extra_hosts=()):
    if config.get("mode") != "rule":
        raise UnsafeRoute("Clash 未处于规则模式")
    proxies = core("/proxies")["proxies"]
    rules = core("/rules")["rules"]
    group = next((n for n in group_candidates(rules) if n in proxies), None)
    if not group or proxies[group].get("type") != "Selector":
        raise UnsafeRoute("找不到可核实的手动保护组")
    paths = {}
    for host in dict.fromkeys(HOSTS + tuple(extra_hosts)):
        try:
            target = rule_target(host, rules)
        except UnsafeRoute:
            if host in GROUP_HOSTS:
                raise
            continue
        if host in GROUP_HOSTS and target != group:
            raise UnsafeRoute("保护域名当前未由指定分组承载")
        path = proxy_path(proxies, target)
        if path:
            paths[host] = path
        elif host in GROUP_HOSTS:
            raise UnsafeRoute("保护组的有效路径没有落到单个确定的代理")
    port = config.get("mixed-port") or config.get("port")
    if type(port) is not int or not 1 <= port <= 65535 or not listening_proxy(port):
        raise UnsafeRoute("本机 HTTP 代理监听未核实")
    node = paths[GROUP_HOSTS[0]][-1]
    identity_fields = ("id", "type", "server", "port", "interface-name", "dialer-proxy", "routing-mark")
    policy = {}
    for host in HOSTS:
        policy[host] = []
        for name in paths.get(host, []):
            attributes = {k: proxies[name][k] for k in identity_fields if k in proxies[name]}
            policy[host].append([name, attributes])
    identity = [port, device, SOCKET, group, policy, config.get("tun") or {}]
    route_key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    return {"kind": "ok", "node": node, "port": port, "device": device, "socket": SOCKET,
            "group": group, "route_key": route_key,
            "host_nodes": {h: p[-1] for h, p in paths.items()}}


def quick_check(extra_hosts=()):
    """控制套接字、目标隧道及本机代理协议均通过才放行外探。"""
    try:
        config = core("/configs")
        enabled = (config.get("tun") or {}).get("enable")
        if enabled is False:
            return {"kind": "tun_off", "message": "Clash TUN 模式已关闭"}
        if enabled is not True:
            return {"kind": "unsafe", "message": "未取得 TUN 是否已开启的配置"}
        device = tun_interface(config)
        if device is None:
            return {"kind": "unsafe", "message": "无法在同一目标隧道核实状态、地址和路由"}
        return checked_route(config, device, extra_hosts)
    except UnsafeRoute as exc:
        return {"kind": "unsafe", "message": str(exc)}
    except (ConnectionError, OSError, subprocess.SubprocessError):
        return {"kind": "core_down", "message": "Clash 控制接口或本地网络检查不可用"}
    except (ValueError, KeyError, AttributeError, TypeError, IndexError):
        return {"kind": "unsafe", "message": "Clash 配置或本机隧道信息无法解析"}


# ---------- 出口探测 ----------

def probe(host, port):
    args = ["/usr/bin/curl", "--disable", "--silent", "--show-error", "--fail",
            "--proxy", "http://127.0.0.1:%d" % port, "--noproxy", "",
            "--proto", "=https", "--connect-timeout", "3", "--max-time", "6",
            "--max-filesize", "8192", "--header", "Cache-Control: no-cache",
            "--write-out", "\n%{http_code}",
            "https://%s/cdn-cgi/trace?ai_ip_guard=%s" % (host, uuid.uuid4().hex)]
    started = time.monotonic()
    result = subprocess.run(args, capture_output=True, timeout=8)
    elapsed = time.monotonic() - started
    body, _, code = result.stdout.rpartition(b"\n")
    status = int(code) if len(code) == 3 and code.isdigit() else 0
    if result.returncode or status != 200:
        error = "HTTP %d" % status if status else "代理或传输失败（curl %d）" % result.returncode
        return {"error": error, "elapsed": elapsed}
    try:
        lines = body.decode("utf-8").splitlines()
        ips = [x[3:].strip() for x in lines if x.startswith("ip=")]
        if len(ips) != 1:
            raise ValueError()
        address = ipaddress.ip_address(ips[0])
        if not address.is_global or address.is_multicast or "%" in ips[0]:
            raise ValueError()
        country = next((x[4:].strip() for x in lines if x.startswith("loc=")), "")
        return {"ip": str(address), "elapsed": elapsed,
                "country": country if re.fullmatch("[A-Za-z]{2}", country) else ""}
    except (ValueError, UnicodeError):
        return {"error": "回显缺少有效公网 IP", "elapsed": elapsed}


def collect_hosts(hosts, port):
    if not hosts:
        return {}
    results = {}
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(hosts)) as pool:
            futures = {h: pool.submit(probe, h, port) for h in hosts}
            for host, future in futures.items():
                try:
                    results[host] = future.result()
                except (subprocess.TimeoutExpired, TimeoutError):
                    results[host] = {"error": "探针超时"}
                except Exception as exc:
                    results[host] = {"error": "探针异常（%s）" % type(exc).__name__}
    except (OSError, RuntimeError):
        for host in hosts:
            results.setdefault(host, {"error": "本机采集线程不可用"})
    return results


def log_probe_result(results):
    global _probe_failure_sig, _probe_failure_time
    failed = sorted((h, r["error"]) for h, r in results.items() if "error" in r)
    if not failed:
        _probe_failure_sig = None
        return
    stamp = time.monotonic()
    if failed == _probe_failure_sig and stamp - _probe_failure_time < 60:
        return
    _probe_failure_sig, _probe_failure_time = failed, stamp
    log_engine_error("出口观测缺样：" + "、".join("%s %s" % item for item in failed))


def probe_exit(route):
    started = now()
    control = load_state()
    pause_revision = control.get("pause_revision")
    if control.get("paused") or control.get("restart_requested"):
        return {"kind": "error", "time": now(), "message": "守护控制已暂停本轮外探"}
    eligible = [h for h in HOSTS if h in route["host_nodes"]]
    results = {h: {"error": "该服务的代理路径尚未核实"} for h in HOSTS}
    results.update(collect_hosts(eligible, route["port"]))
    missing = [h for h in eligible if not results[h].get("ip")]
    if missing:
        time.sleep(RETRY_DELAY)
        interim = quick_check()
        control = load_state()
        if control.get("paused") or control.get("restart_requested") or control.get("pause_revision") != pause_revision:
            return {"kind": "error", "time": now(), "message": "守护控制已取消本轮复核"}
        if interim.get("route_key") != route["route_key"]:
            if interim.get("kind") != "ok":
                return {**interim, "time": now()}
            return {"kind": "error", "time": now(), "message": "复核期间路径变化，本轮作废"}
        results.update(collect_hosts(missing, route["port"]))
    after = quick_check()
    if after.get("route_key") != route["route_key"]:
        if after["kind"] != "ok":
            return {**after, "time": now()}
        return {"kind": "error", "time": now(), "message": "观测期间路径变化，本轮作废"}
    if last_system_wake() > started:
        return {"kind": "error", "time": now(), "message": "探测跨过系统唤醒，等待新一轮出口观测"}
    log_probe_result(results)
    return {"kind": "ok", "node": route["node"], "route_key": route["route_key"],
            "results": results, "time": now()}


# 目标识别与执行回执集中在 guard_targets，界面只消费经核实的结果。


# ---------- 状态推进 ----------

def normalize_sample(sample):
    sample = dict(sample)
    provided = sample.get("results") or {}
    results = {}
    for host in HOSTS:
        entry = provided.get(host) if sample.get("kind") == "ok" else None
        if isinstance(entry, dict) and (entry.get("ip") or entry.get("error")):
            results[host] = dict(entry)
        else:
            results[host] = {"error": sample.get("message") or "本轮没有取得结果"}
    missing = [h for h in REQUIRED_HOSTS if not results[h].get("ip")]
    sample["results"] = results
    sample["required_hosts"] = list(REQUIRED_HOSTS)
    sample["coverage"] = {"successful": len(REQUIRED_HOSTS) - len(missing),
                          "required": len(REQUIRED_HOSTS), "complete": not missing,
                          "missing": missing}
    return sample


def positive_candidate(state, sample, ip):
    previous = state.get("baseline_candidate") or {}
    stamp = sample["time"]
    same = (previous.get("ip") == ip and previous.get("route_key") == sample.get("route_key")
            and previous.get("time", 0) >= last_system_wake()
            and 0 < stamp - previous.get("time", 0) <= FRESH_SECONDS)
    count = previous.get("count", 0) + 1 if same else 1
    return {"ip": ip, "node": sample.get("node"), "count": count, "time": stamp,
            "route_key": sample.get("route_key")}


def active_reason(state):
    active = state.get("active_alert") or {}
    return (active.get("event") or {}).get("kind") or "unsafe"


def advance(state, sample):
    """状态只接受逐站证据。活动告警与隔离使用相同的恢复条件。"""
    s = copy.deepcopy(state)
    sample = normalize_sample(sample)
    kind, stamp = sample["kind"], sample["time"]
    s["sample"], s["checked_at"] = sample, stamp
    s["required_hosts"], s["coverage"] = sample["required_hosts"], sample["coverage"]
    ips = {h: row["ip"] for h, row in sample["results"].items() if row.get("ip")}
    last = dict(s.get("host_last_valid_at") or {})
    last.update({h: stamp for h in ips})
    s["host_last_valid_at"] = last
    values = set(ips.values())
    coherent = kind == "ok" and sample["coverage"]["complete"] and len(values) == 1
    current = next(iter(values)) if coherent else None
    candidate = positive_candidate(s, sample, current) if coherent else None
    s["baseline_candidate"] = candidate
    s["current_ip"] = current
    s["candidate"] = [current, candidate["node"]] if candidate else None
    s["candidate_count"] = candidate["count"] if candidate else 0
    if coherent:
        s["last_valid_at"] = stamp
        s["last_valid_ip"] = current
    baseline = s.get("baseline")
    group_hits = sum(h in ips for h in GROUP_HOSTS)
    local_fault = kind in ("core_down", "tun_off", "offline", "unsafe")
    previous_missing = s.get("host_missing_rounds") or {}
    counts = {h: 0 if h in ips or local_fault else min(FAILURE_LIMIT, previous_missing.get(h, 0) + 1)
              for h in REQUIRED_HOSTS}
    s["host_missing_rounds"] = counts
    newly_missing = [h for h in REQUIRED_HOSTS if counts[h] == FAILURE_LIMIT
                     and previous_missing.get(h, 0) < FAILURE_LIMIT]
    if newly_missing and group_hits >= 2 and len(values) == 1 and not s.get("active_alert"):
        event(s, "coverage", "AI保护：部分站点持续缺少回显",
              "以下站点已连续五轮无法核实出口：" + "、".join(newly_missing))
    if local_fault or group_hits >= 2:
        s["failures"] = 0
    else:
        s["failures"] = s.get("failures", 0) + 1
    reason, signature = None, None
    if local_fault:
        reason, message = kind, sample.get("message", "本地保护路径异常")
        signature = [reason, message]
    elif len(values) > 1:
        reason, message = "inconsistent", "已响应站点报告不同出口"
        signature = [reason, [[h, ips[h]] for h in sorted(ips)]]
    elif baseline and group_hits >= 2 and values and baseline["ip"] not in values:
        reason, message = "drift", "本轮已响应的站点共同报告出口发生变化"
        signature = [reason, next(iter(values))]
    elif s["failures"] >= FAILURE_LIMIT:
        reason, message, signature = "unavailable", "连续多轮缺少可交叉核实的出口观测", ["unavailable"]
    elif not coherent:
        status = "partial" if ips else "error"
        message = sample.get("message") or "已取得 %d/%d 个站点回显，其余出口待核实" % (
            len(ips), len(REQUIRED_HOSTS))
    elif not baseline:
        status = "learning"
        message = ("首次出口已连续核实，等待手动确认基准" if candidate["count"] >= 2
                   else "已取得首次完整观测，正在复核候选出口")
    else:
        status, message = "stable", "全部 %d 个站点的出口与确认基准一致" % len(REQUIRED_HOSTS)
        if baseline.get("node") != candidate["node"]:
            s["baseline"] = {**baseline, "node": candidate["node"]}
            event(s, "node_relabel", "AI保护：节点标签已更新", "出口与基准一致，已更新当前节点标签", False)
    if reason:
        active = s.get("active_alert") or {}
        if active.get("signature") != signature:
            item = event(s, reason, TITLES[reason], message)
            s["active_alert"] = {"signature": signature, "event": item}
        status, message = "alert", TITLES[reason] + "，正在核实受保护程序"
    elif s.get("active_alert"):
        recovered = (coherent and baseline and current == baseline["ip"] and candidate["count"] >= 2)
        if recovered:
            event(s, "recovered", "AI保护：已恢复原基准出口", "全部必需站点已连续两次核实原基准")
            s["active_alert"] = None
        else:
            status = "alert"
            message += "，先前告警与隔离仍在"
    s["quarantine"] = bool(s.get("active_alert"))
    s["status"], s["message"] = status, message
    return s, (active_reason(s) if s["quarantine"] else None)


def fresh(stamp, limit=FRESH_SECONDS):
    return (isinstance(stamp, (int, float)) and stamp >= last_system_wake()
            and 0 <= now() - stamp <= limit)


def accept(state, expected):
    candidate = state.get("baseline_candidate") or {}
    sample = state.get("sample") or {}
    coverage = normalize_sample(sample).get("coverage") if sample.get("kind") == "ok" else {}
    valid = (not state.get("paused") and expected and candidate.get("ip") == expected and
             state.get("current_ip") == expected and candidate.get("count", 0) >= 2 and
             candidate.get("route_key") and candidate["route_key"] == sample.get("route_key") and
             candidate.get("node") and candidate["node"] == sample.get("node") and
             candidate.get("time") == state.get("last_valid_at") == sample.get("time") and
             fresh(candidate.get("time")) and coverage.get("complete") and
             all(sample["results"][h].get("ip") == expected for h in REQUIRED_HOSTS))
    if not valid:
        raise ValueError("须有连续两轮新鲜、完整且一致的站点回显才能确认此 IP")
    s = copy.deepcopy(state)
    old = s.get("baseline")
    s["baseline"] = {"ip": expected, "node": candidate["node"], "time": now()}
    s["baseline_revision"] = uuid.uuid4().hex
    s["active_alert"], s["quarantine"], s["status"] = None, False, "stable"
    s["message"] = "已手动确认新基准" if old else "已手动确认首次基准"
    event(s, "accepted", "已手动确认基准", s["message"], False)
    return s


def control_pause(state, paused, revision):
    state["paused"], state["pause_revision"] = paused, revision
    state["candidate"], state["candidate_count"], state["baseline_candidate"] = None, 0, None
    state["status"] = "paused" if paused else "starting"
    state["message"] = "已手动暂停监控" if paused else "监控已恢复，等待本轮完整核实"
    state["current_ip"] = None
    state["check_requested"] = not paused


# 磁盘临时无法写入时，守护进程继续用内存状态推进；独立控制命令只能确认实际写盘成功。
_unsaved_state = None


def read_engine_state():
    try:
        disk = load_state()
    except ValueError:
        disk = recover_for_owner()
    if _unsaved_state is None:
        return disk
    state = copy.deepcopy(_unsaved_state)
    pause_revision = disk.get("pause_revision")
    if pause_revision and state.get("pause_revision") != pause_revision:
        control_pause(state, disk["paused"], pause_revision)
    baseline_revision = disk.get("baseline_revision")
    if baseline_revision and state.get("baseline_revision") != baseline_revision:
        state["baseline"], state["baseline_revision"] = disk["baseline"], baseline_revision
        state["check_requested"] = True
    if disk.get("restart_requested") == state.get("engine_instance") and disk.get("restart_requested"):
        state["restart_requested"] = disk["restart_requested"]
    completed = set(state.get("completed_check_ids") or [])
    requests = list(dict.fromkeys((state.get("pending_check_ids") or []) + (disk.get("pending_check_ids") or [])))
    state["pending_check_ids"] = [r for r in requests if r not in completed]
    if state["pending_check_ids"]:
        state["check_requested"] = True
        state["check_id"] = state["pending_check_ids"][-1]
    # 在短暂的写入恢复窗口里，其他控制进程可能已经留下了新的操作事件。
    events = {e["id"]: e for e in disk.get("events", []) + state.get("events", [])}
    state["events"] = sorted(events.values(), key=lambda e: e["time"])[-30:]
    return state


def write_engine_state(state):
    global _unsaved_state
    if save_state(state):
        _unsaved_state = None
        return True
    _unsaved_state = copy.deepcopy(state)
    return False


def mark_completed(state, requests):
    finished = list(dict.fromkeys((state.get("completed_check_ids") or []) + list(requests)))
    state["completed_check_ids"] = finished[-64:]
    if requests:
        state["completed_check_id"] = requests[-1]
    state["pending_check_ids"] = [r for r in (state.get("pending_check_ids") or []) if r not in finished]
    state["check_requested"] = bool(state["pending_check_ids"])


def receipt_message(receipt):
    result = receipt.get("status")
    if result == "no_targets":
        return "本轮未发现正在运行的受保护程序"
    if result == "confirmed":
        return "已确认退出：" + "、".join(receipt.get("programs") or [])
    if result == "partial":
        return "部分程序的退出结果仍待确认"
    return "无法确认受保护程序的退出结果"


class RestartRequested(Exception):
    pass


def cycle(next_quick, next_probe, warm_sample=None):
    with state_lock():
        state = read_engine_state()
        if state.get("restart_requested") and state["restart_requested"] == state.get("engine_instance"):
            raise RestartRequested()
        if state.get("paused"):
            if _unsaved_state is not None:
                write_engine_state(state)
            return next_quick, next_probe
        requests = list(state.get("pending_check_ids") or [])
        requested = bool(requests or state.get("check_requested") or
                         (state.get("checked_at") or 0) < last_system_wake())
        control_revision = state.get("pause_revision")
    clock = time.monotonic()
    if not requested and clock < next_quick:
        return next_quick, next_probe
    next_quick = clock + INTERVAL
    route = quick_check()
    sample = None
    if route["kind"] != "ok":
        sample = {**route, "time": now()}
        next_probe = 0
    elif requested or clock >= next_probe:
        if (warm_sample and warm_sample.get("kind") == "ok" and fresh(warm_sample.get("time"), INTERVAL)
                and warm_sample.get("route_key") == route["route_key"]):
            sample = warm_sample
        else:
            sample = probe_exit(route)
    with state_lock():
        state = read_engine_state()
        if state.get("paused") or state.get("pause_revision") != control_revision:
            return 0, 0
        if state.get("restart_requested"):
            raise RestartRequested()
        if sample is not None:
            state, verdict = advance(state, sample)
            state["observation_message"] = state["message"]
            mark_completed(state, requests)
            if route["kind"] == "ok":
                next_probe = time.monotonic() + (PROBE_INTERVAL if state.get("baseline") else INTERVAL)
        else:
            verdict = active_reason(state) if state.get("quarantine") else None
        state["heartbeat_at"] = now()
        write_engine_state(state)
        if not verdict:
            return next_quick, next_probe
    # 逐次重读控制状态，保证暂停和人工确认的成功回执先于之后任何一次处置。
    with state_lock():
        state = read_engine_state()
        if state.get("paused") or not state.get("quarantine") or state.get("restart_requested"):
            return next_quick, next_probe
        reason = active_reason(state)
        try:
            receipt = enforce(reason)
        except Exception as exc:
            log_engine_error("受保护程序核实失败（%s）" % type(exc).__name__)
            receipt = {"time": now(), "reason": reason, "status": "unverified",
                       "programs": [], "attempted": [], "remaining": [], "unverified": []}
        state["enforcement"] = receipt
        detail = state.get("observation_message") or TITLES.get(reason, "AI保护告警")
        state["message"] = detail.removesuffix("，正在核实受保护程序") + "，" + receipt_message(receipt)
        state["heartbeat_at"] = now()
        write_engine_state(state)
    return next_quick, next_probe


def run_locked(lock, parent=None, warm_sample=None):
    """调用者持有独占锁。守护进程跨菜单栏退出继续独立运行。"""
    identity = process_identity(os.getpid())
    instance = uuid.uuid4().hex
    owner = {"pid": identity.pid, "instance": instance, "started_us": identity.started}
    lock.seek(0)
    lock.truncate()
    lock.write(json.dumps(owner) + "\n")
    lock.flush()
    os.fsync(lock.fileno())
    with state_lock():
        state = read_engine_state()
        state.update(engine_pid=identity.pid, engine_instance=instance,
                     engine_version=ENGINE_VERSION, engine_started_us=identity.started,
                     engine_started_at=identity.started / 1000000, heartbeat_at=now(),
                     required_hosts=list(REQUIRED_HOSTS), baseline_candidate=None,
                     candidate=None, candidate_count=0, current_ip=None)
        state.pop("restart_requested", None)
        if state.get("paused"):
            state["status"], state["message"] = "paused", "已暂停监控"
        elif state.get("active_alert"):
            state["status"], state["quarantine"] = "alert", True
            state["message"] = "先前告警已保留，正在重新核实"
        else:
            state["status"], state["message"] = "starting", "正在取得本次启动后的完整观测"
        write_engine_state(state)
    next_quick = next_probe = 0
    while True:
        try:
            next_quick, next_probe = cycle(next_quick, next_probe, warm_sample)
        except RestartRequested:
            with state_lock():
                state = read_engine_state()
                if state.get("engine_instance") == instance:
                    state.update(engine_pid=0, engine_instance=None, status="starting",
                                 message="引擎已响应重启请求，等待新实例",
                                 current_ip=None, baseline_candidate=None, candidate=None, candidate_count=0)
                    state.pop("restart_requested", None)
                    write_engine_state(state)
            return
        except Exception as exc:
            log_engine_error("本轮检查异常（%s）" % type(exc).__name__)
            time.sleep(ERROR_BACKOFF)
        finally:
            warm_sample = None
        time.sleep(0.5)


def run():
    with open(DATA / "run.lock", "a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        return run_locked(lock)


def owned_instance(state):
    if state.get("engine_version") != ENGINE_VERSION or not state.get("engine_instance"):
        return False
    try:
        with (DATA / "run.lock").open("r") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                owner = json.load(lock)
            else:
                return False
        pid = state["engine_pid"]
        identity = process_identity(pid)
        return (identity.uid == os.getuid() and owner.get("pid") == pid and
                owner.get("instance") == state["engine_instance"] and
                owner.get("started_us") == state.get("engine_started_us") == identity.started)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return False


def verified_route(extra_hosts, use_dedicated=True):
    state = load_state()
    sample = state.get("sample") or {}
    if (state.get("paused") or state.get("quarantine") or state.get("active_alert")
            or state.get("restart_requested") or state.get("status") != "stable"
            or not owned_instance(state) or not fresh(state.get("heartbeat_at"), 45)
            or not fresh(state.get("last_valid_at")) or not state.get("current_ip")
            or state["current_ip"] != (state.get("baseline") or {}).get("ip")
            or sample.get("kind") != "ok" or not (sample.get("coverage") or {}).get("complete")
            or sample.get("time") != state.get("last_valid_at")):
        raise ValueError("出口保护尚未完整核实")
    dedicated = use_dedicated and (DATA / "diagnostic-enabled").is_file()
    route = quick_check(() if dedicated else extra_hosts)
    if route.get("kind") != "ok" or route.get("route_key") != sample.get("route_key"):
        raise ValueError("当前本地路径与最近完整观测不一致")
    # 快检期间可能有别的控制进程暂停、重新启动或更新了基准。
    latest = load_state()
    keys = ("engine_instance", "pause_revision", "baseline_revision", "paused", "status",
            "quarantine", "active_alert", "restart_requested", "last_valid_at", "current_ip")
    if any(latest.get(k) != state.get(k) for k in keys) or not owned_instance(latest):
        raise ValueError("保护状态刚刚发生变化，请重新核实")
    nodes = {h: route["host_nodes"][h] for h in extra_hosts if h in route["host_nodes"]}
    result = {"node": route["node"], "port": route["port"], "device": route["device"],
              "socket": route["socket"], "ip": state["current_ip"], "checked_at": sample["time"],
              "route_key": route["route_key"], "claude": sample["results"]["claude.ai"],
              "hosts": list(nodes), "host_nodes": nodes}
    if dedicated:
        from diagnostic_proxy import endpoint
        result.update(endpoint(DATA, result, extra_hosts))
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="AI保护出口 IP 监控")
    parser.add_argument("action", choices=["run", "check", "pause", "resume", "accept", "restart",
                                           "route", "status", "targets", "doctor"])
    parser.add_argument("--expected-ip")
    parser.add_argument("--expected-instance")
    parser.add_argument("--hosts", default="")
    parser.add_argument("--handoff", action="store_true")
    args = parser.parse_args()
    if args.handoff and args.action != "run":
        raise ValueError("只有启动守护进程时可接管现有实例")
    if args.action == "doctor":
        route = quick_check()
        if route["kind"] != "ok":
            raise ValueError(route.get("message") or "本机保护路径未核实")
        count = sum(bool(route.get("host_nodes", {}).get(host)) for host in REQUIRED_HOSTS)
        if count != len(REQUIRED_HOSTS):
            raise ValueError("只核实了 %d/%d 个站点的本地分流，请检查手动策略组" % (count, len(REQUIRED_HOSTS)))
        print("本机预检通过：规则模式、TUN、代理监听与四站分流已核实。公网出口由运行中的守护另行采样。")
        return
    if args.action == "route":
        hosts = list(dict.fromkeys(v.strip().lower() for v in args.hosts.split(",") if v.strip()))
        if len(hosts) > 32 or any(not re.fullmatch(r"(?=.{1,253}$)[a-z0-9][a-z0-9.-]*[a-z0-9]", h)
                                  for h in hosts):
            raise ValueError("诊断域名格式无效")
        print(json.dumps(verified_route(hosts), ensure_ascii=False))
        return
    if args.action == "status":
        print(json.dumps(load_state(), ensure_ascii=False))
        return
    if args.action == "targets":
        print(json.dumps([{"pid": p, "program": n} for p, n in protected_processes()],
                         ensure_ascii=False))
        return
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.action == "run":
        if args.handoff:
            from guard_handoff import acquire_for_upgrade
            return acquire_for_upgrade(sys.modules[__name__])
        return run()
    with state_lock():
        state = load_state()
        if args.action == "accept":
            if not owned_instance(state) or not fresh(state.get("heartbeat_at"), 45):
                raise ValueError("监控实例状态未核实，无法确认基准")
            state = accept(state, args.expected_ip)
        elif args.action in ("pause", "resume"):
            control_pause(state, args.action == "pause", uuid.uuid4().hex)
        elif args.action == "restart":
            if not owned_instance(state) or not args.expected_instance or state["engine_instance"] != args.expected_instance:
                raise ValueError("待重启实例身份未核实")
            state["restart_requested"] = args.expected_instance
        elif args.action == "check":
            if state.get("paused"):
                raise ValueError("监控已暂停")
            if not owned_instance(state):
                raise ValueError("未核实正在运行的守护实例")
            pending = state.get("pending_check_ids") or []
            if len(pending) >= 64:
                raise ValueError("检查请求仍在排队")
            request = uuid.uuid4().hex
            state["pending_check_ids"] = pending + [request]
            state["check_requested"], state["check_id"] = True, request
        if not save_state(state):
            raise OSError("操作没有写入监控状态")
        print(json.dumps(state, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("监控操作失败：" + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)
