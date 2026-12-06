#!/usr/bin/env python3
"""独立监督环境通心跳、磁盘与启动。只对身份已复核的监控引擎实施恢复。"""
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

from process_identity import process_argv, process_identity

DATA = Path.home() / "Library/Application Support/AIExitIPGuard"
# 拉起目标：环境通（KeepAlive = {SuccessfulExit: false}）
LABEL = "local.envguard.app"
STATE = DATA / "watchdog-state.json"

THRESHOLD = 90           # 心跳多久没更新判定为停摆（秒，引擎心跳周期 5 秒）
POLL = 30                # 轮询周期（秒）
RESTART_GAP = 300        # 两次自动拉起的最小间隔（秒）
NOTIFY_GAP = 1800        # 同一故障重复通知的最小间隔（秒）
DISK_MIN = 2 * 1024 ** 3  # 磁盘剩余告警线（2 GiB）
DISK_NOTIFY_GAP = 21600  # 磁盘告警重复间隔（6 小时）
TMP_MAX_AGE = 600        # 残留临时文件保留时长（秒）
PYTHON = "/usr/bin/python3"


def log(message):
    try:
        with (DATA / "watchdog.log").open("a") as out:
            out.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), message))
    except OSError:
        pass


def load_json(path, fallback):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return fallback


def save_json(path, value):
    try:
        temp = path.with_name(path.name + ".tmp")
        temp.write_text(json.dumps(value, ensure_ascii=False))
        os.replace(temp, path)
    except OSError as exc:
        log("写看门狗状态失败：" + str(exc))


def notify(title, body):
    """通过 osascript 发通知：不依赖 App 是否存活。"""
    script = ('on run argv\n'
              'display notification (item 1 of argv) with title (item 2 of argv) '
              'sound name "Basso"\n'
              'end run')
    try:
        subprocess.run(["/usr/bin/osascript", "-e", script, body, title],
                       capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        log("通知发送失败：" + str(exc))


def engine_path():
    """与 Guard.swift 的 enginePath 保持同一优先级：包内 → 旧壳 → 用户目录副本。"""
    home = Path.home()
    for c in (Path("/Applications/环境通.app/Contents/Resources/monitor.py"),
              home / "Applications/环境通.app/Contents/Resources/monitor.py",
              home / "Applications/AI保护IP监控.app/Contents/Resources/monitor.py",
              DATA / "engine/monitor.py"):
        if c.is_file():
            return c
    return None


def verified_engine():
    """锁拥有者的启动参数、解释器和进程出生时间必须属于本用户的引擎。"""
    state = load_json(DATA / "state.json", {})
    try:
        with (DATA / "run.lock").open("r") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                meta = json.load(lock)
            else:
                return None
    except (OSError, ValueError):
        return None
    if not isinstance(meta, dict) or not isinstance(state, dict):
        return None
    pid = meta.get("pid")
    if not isinstance(pid, int) or pid <= 1 or not meta.get("instance"):
        return None
    if (state.get("engine_instance") != meta["instance"] or state.get("engine_pid") != pid
            or state.get("engine_started_us") != meta.get("started_us")):
        return None
    try:
        ident = process_identity(pid)
        if ident.uid != os.getuid() or ident.path != process_identity(os.getpid()).path:
            return None
        saved_start = meta.get("started_us")
        if saved_start is None or ident.started != saved_start:
            return None
        args = process_argv(pid, 8)[1:]
        if args[:1] == ["-B"]:
            args = args[1:]
        if len(args) < 2 or Path(args[0]) != engine_path() or args[1:] not in (["run"], ["run", "--handoff"]):
            return None
        return ident if process_identity(pid) == ident else None
    except (OSError, ValueError):
        return None


def reap_engine():
    original = verified_engine()
    if original is None:
        return False
    for sig, delay in ((signal.SIGTERM, 5), (signal.SIGKILL, 1)):
        if verified_engine() != original:
            return True
        try:
            os.kill(original.pid, sig)
        except ProcessLookupError:
            return True
        except PermissionError:
            log("无权限恢复监控引擎")
            return False
        deadline = time.monotonic() + delay
        while time.monotonic() < deadline:
            if verified_engine() != original:
                return True
            time.sleep(0.25)
    return verified_engine() != original


def spawn_engine():
    """直接启动独立引擎，独占锁决定哪个实例负责正式采样。"""
    engine = engine_path()
    if engine is None:
        log("找不到 monitor.py，无法直接拉起引擎")
        return False
    try:
        subprocess.Popen([PYTHON, str(engine), "run"],
                         stdin=subprocess.DEVNULL,
                         stdout=(DATA / "watchdog.out.log").open("a"),
                         stderr=(DATA / "watchdog.err.log").open("a"),
                         start_new_session=True, cwd=str(DATA))
        log("已直接 spawn 引擎：%s" % engine)
        return True
    except (OSError, subprocess.SubprocessError) as exc:
        log("spawn 引擎失败：" + str(exc))
        return False


def restart_service():
    # 无法证实旧实例时，新实例只尝试获得单实例锁，由持锁者继续工作。
    reap_engine()
    target = "gui/%d/%s" % (os.getuid(), LABEL)
    try:
        subprocess.run(["/bin/launchctl", "kickstart", target], capture_output=True, timeout=12)
    except (OSError, subprocess.SubprocessError):
        log("无法唤起菜单栏，将直接请求启动引擎")
    return spawn_engine()


def cleanup_temp():
    cutoff = time.time() - TMP_MAX_AGE
    for path in DATA.glob("state.json.*.tmp"):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
                log("清理残留临时文件：" + path.name)
        except OSError:
            pass


def check_disk(ws, now):
    try:
        free = shutil.disk_usage(str(DATA)).free
    except OSError:
        return
    if free >= DISK_MIN:
        ws["disk_ok"] = True
        return
    last = ws.get("last_disk_notify", 0)
    if now - last < DISK_NOTIFY_GAP:
        return
    ws["last_disk_notify"] = now
    ws["disk_ok"] = False
    log("磁盘剩余不足：%.1f GiB" % (free / 1024 ** 3))
    notify("AI保护监控：磁盘空间不足",
           "仅剩 %.1f GB。监控可能无法写入状态文件，建议尽快清理。"
           % (free / 1024 ** 3))


def check_heartbeat(ws, now):
    state = load_json(DATA / "state.json", None)
    valid = isinstance(state, dict) and state.get("version") == 1
    if valid and state.get("paused") is True:
        ws.pop("missing_since", None)
        ws["failing"] = False
        return
    beat = state.get("heartbeat_at") if valid else None
    if not isinstance(beat, (float, int)) or not (0 < beat <= now + 2):
        since = ws.get("missing_since")
        if not isinstance(since, (float, int)) or since > now:
            since = ws["missing_since"] = now
        age = now - since
        if age <= THRESHOLD:
            return
    else:
        ws.pop("missing_since", None)
        age = max(0, now - beat)
    if age <= THRESHOLD:
        if ws.get("failing"):
            log("心跳恢复，停摆结束")
            notify("AI保护监控：已恢复", "监控心跳恢复正常。")
            ws["failing"] = False
            ws["last_notify"] = now
        return

    ws["failing"] = True
    if now - ws.get("last_restart", 0) >= RESTART_GAP:
        ws["last_restart"] = now
        restart_service()
    if now - ws.get("last_notify", 0) >= NOTIFY_GAP:
        ws["last_notify"] = now
        minutes = int(age // 60)
        log("心跳停止 %d 分钟，已尝试重启" % minutes)
        notify("AI保护监控：已停摆",
               "监控已 %d 分钟没有心跳，已尝试自动重启。请检查磁盘空间与 App 状态。"
               % minutes)


def main():
    os.umask(0o077)
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    # 单实例锁：launchd 与手动启动器可能同时拉起，双实例会各自计时、
    # 导致重复通知和重复重启。
    with (DATA / "watchdog.lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("已有实例在运行，本实例退出")
            return
        ws = load_json(STATE, {})
        if not isinstance(ws, dict):
            ws = {}
        log("看门狗启动 pid=%d（目标 %s）" % (os.getpid(), LABEL))
        if engine_path() is None:
            log("警告：找不到 monitor.py，自动恢复将不可用")
        cleanup_temp()
        while True:
            now = time.time()
            try:
                check_disk(ws, now)
                check_heartbeat(ws, now)
            except Exception as exc:  # 看门狗自身不能因单轮异常退出
                log("本轮异常：" + repr(exc))
            save_json(STATE, ws)
            time.sleep(POLL)


if __name__ == "__main__":
    if sys.argv[1:] == ["--pid"]:
        owner = verified_engine()
        print(owner.pid if owner else 0)
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        print("engine_path =", engine_path())
        print("已核实监控实例：", verified_engine() is not None)
        sys.exit(0)
    main()
