"""环境通的本机体检入口。只将名单内的 HTTPS 目标发给当前认可的单一代理。"""
import contextlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
from process_identity import process_identity

DATA = Path.home() / 'Library/Application Support/AIExitIPGuard'
CONFIG = Path.home() / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml'


def core_path():
    """从 macOS 的系统和用户应用目录定位正式内核，使用解析后的路径核对进程身份。"""
    relative = Path('Clash Verge.app/Contents/MacOS/verge-mihomo')
    paths = [Path('/Applications') / relative, Path.home() / 'Applications' / relative]
    return next((p.resolve() for p in paths if p.is_file() and os.access(p, os.X_OK)), paths[0])


CORE = core_path()
HOSTS = ('ipwho.is', 'www.cloudflare.com', 'api6.ipify.org', 'edns.ip-api.com', 'ip.net.coffee',
         'check.torproject.org', 'dns.google', 'proxycheck.io', 'speed.cloudflare.com')
READY_SECONDS = 65
ATTEST_EVERY = 30
LABEL = '环境通固定出口'
SELECT_NODE = """
require 'yaml'
require 'json'
config = YAML.safe_load(File.binread(ARGV.fetch(0)), permitted_classes: [], permitted_symbols: [], aliases: false)
name = STDIN.read.force_encoding('UTF-8')
items = (config['proxies'] || []).select { |item| item['name'] == name }
abort unless items.size == 1
STDOUT.write(JSON.generate(items.first))
"""


def permitted(host):
    return host in HOSTS or host.endswith('.edns.ip-api.com')


def private_read(path):
    st = path.stat()
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError('本机入口状态权限不正确')
    return json.loads(path.read_bytes())


def endpoint(data, route, hosts):
    """普通状态接口只返回经过验证的端口和凭据编号，口令留在用户私有文件中。"""
    blocked = {'hosts': [], 'host_nodes': {}, 'diagnostic_mode': 'dedicated', 'diagnostic_ready': False}
    try:
        item = private_read(data / 'diagnostic-state.json')
        if (item.get('state') != 'ready' or item.get('route_key') != route['route_key']
                or item.get('ip') != route['ip'] or not 0 <= time.time() - item['verified_at'] <= READY_SECONDS):
            return blocked
        owner = process_identity(item['pid'])
        if owner.uid != os.getuid() or owner.path != str(CORE) or owner.started != item['started_us']:
            return blocked
        auth = private_read(data / 'diagnostic-auth.json')
        if auth.get('id') != item['id'] or not auth.get('password'):
            return blocked
        allowed = [h for h in hosts if permitted(h)]
        return {'port': item['port'], 'hosts': allowed, 'host_nodes': {h: route['node'] for h in allowed},
                'diagnostic_mode': 'dedicated', 'diagnostic_ready': True, 'diagnostic_id': item['id']}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return blocked


def selected_proxy(name):
    # 原订阅由系统 Ruby 的安全 YAML 解析器本地读取，只有选中的节点进入匿名管道。
    result = subprocess.run(['/usr/bin/ruby', '-e', SELECT_NODE, str(CONFIG)], input=name.encode(),
                            capture_output=True, timeout=8)
    if result.returncode or len(result.stdout) > 128 * 1024:
        raise ValueError('无法从 Clash 当前配置读取已选节点')
    item = json.loads(result.stdout)
    if not item.get('server') or item.get('dialer-proxy'):
        raise ValueError('该节点依赖其他出站或缺少服务器参数')
    item['name'] = LABEL
    return item


def configuration(node, port, password):
    rules = []
    for host in HOSTS:
        kind = 'DOMAIN-SUFFIX' if host == 'edns.ip-api.com' else 'DOMAIN'
        rules.append('AND,((DST-PORT,443),(%s,%s)),%s' % (kind, host, LABEL))
    rules.append('MATCH,REJECT')
    return {'mode': 'rule', 'log-level': 'silent', 'allow-lan': False, 'bind-address': '127.0.0.1',
            'tun': {'enable': False}, 'ipv6': True, 'geodata-auto-update': False,
            'profile': {'store-selected': False, 'store-fake-ip': False},
            'listeners': [{'name': 'envguard', 'type': 'http', 'listen': '127.0.0.1', 'port': port,
                           'users': [{'username': 'envguard', 'password': password}]}],
            'proxies': [node], 'rules': rules}


def start_child(name, directory, port, password):
    cfg = configuration(selected_proxy(name), port, password)
    # 正式核心和此私有实例各有数据目录。新实例不接管系统代理、隧道或 DNS 监听。
    child = subprocess.Popen([str(CORE), '-d', str(directory), '-f', '/dev/stdin'],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={k: os.environ[k] for k in ('HOME', 'TMPDIR', 'PATH', 'LANG') if k in os.environ})
    try:
        child.stdin.write(json.dumps(cfg, ensure_ascii=False).encode())
        child.stdin.close()
        return child
    except Exception:
        stop_child(child)
        raise


def stop_child(child):
    # 仅回收本服务用 Popen 持有的专用代理子进程。
    if child is None or child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=2)


def port_number():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def owns_listener(pid, port):
    checked = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-p', str(pid), '-iTCP', '-sTCP:LISTEN', '-Fn'],
                             capture_output=True, timeout=4)
    names = {v[1:] for v in checked.stdout.decode().splitlines() if v.startswith('n')}
    return checked.returncode == 0 and names == {'127.0.0.1:%d' % port}


def echo(port, password):
    # 代理口令经标准输入交给 curl，避免出现在系统进程参数中。
    auth = ('proxy-user = "envguard:%s"\n' % password).encode()
    args = ['/usr/bin/curl', '--disable', '--config', '-', '--silent', '--fail', '--noproxy', '',
            '--proxy', 'http://127.0.0.1:%d' % port, '--proto', '=https', '--connect-timeout', '3',
            '--max-time', '6', '--max-filesize', '8192', '--header', 'Cache-Control: no-cache',
            '--write-out', '\n%{http_code}', 'https://www.cloudflare.com/cdn-cgi/trace?envguard=' + uuid.uuid4().hex]
    result = subprocess.run(args, input=auth, capture_output=True, timeout=8)
    body, _, status = result.stdout.rpartition(b'\n')
    if result.returncode or status != b'200':
        return None
    addresses = [line[3:] for line in body.decode('utf-8').splitlines() if line.startswith('ip=')]
    if len(addresses) == 1:
        ip = ipaddress.ip_address(addresses[0])
        if ip.is_global and not ip.is_multicast:
            return str(ip)
    return None


def serve():
    import monitor
    os.umask(0o077)
    directory = DATA / 'diagnostic-runtime'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    statefile = DATA / 'diagnostic-state.json'
    authfile = DATA / 'diagnostic-auth.json'
    lock = (DATA / 'diagnostic-service.lock').open('a+')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return
    stopped = False
    def ending(_signum, _frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, ending)
    child, binding, auth, port, last_attested = None, None, None, 0, 0.0
    previous = None
    def publish(value):
        nonlocal previous
        if previous != value:
            monitor.atomic_json(statefile, value)
            previous = value
    try:
        while not stopped:
            delay = 3
            try:
                if not (DATA / 'diagnostic-enabled').is_file():
                    raise ValueError('专用体检入口尚未启用')
                route = monitor.verified_route((), use_dedicated=False)
                candidate = (route['route_key'], route['ip'], CONFIG.stat().st_mtime_ns)
                if child is None or child.poll() is not None or binding != candidate:
                    publish({'state': 'starting', 'message': '正在建立本机专用入口'})
                    stop_child(child)
                    child = None
                    auth = {'id': uuid.uuid4().hex, 'username': 'envguard', 'password': secrets.token_hex(32)}
                    port = port_number()
                    child = start_child(route['node'], directory, port, auth['password'])
                    monitor.atomic_json(authfile, auth)
                    binding, last_attested = candidate, 0.0
                    for _ in range(36):
                        if child.poll() is not None:
                            raise ValueError('专用代理无法启动')
                        if monitor.listening_proxy(port):
                            break
                        time.sleep(0.15)
                    else:
                        raise ValueError('专用代理尚未就绪')
                if time.monotonic() - last_attested >= ATTEST_EVERY or last_attested == 0:
                    if not owns_listener(child.pid, port):
                        raise ValueError('专用入口的回环监听尚未核实')
                    ip = echo(port, auth['password'])
                    if ip != route['ip']:
                        publish({'state': 'unverified', 'message': '专用入口的 HTTPS 回显未能确认同一出口'})
                        delay = 6
                    else:
                        latest = monitor.verified_route((), use_dedicated=False)
                        if latest['ip'] != ip or latest['route_key'] != route['route_key']:
                            raise ValueError('核对期间认可线路发生变化')
                        ident = process_identity(child.pid)
                        if ident.path != str(CORE) or ident.uid != os.getuid():
                            raise ValueError('专用代理进程身份未核实')
                        publish({'state': 'ready', 'id': auth['id'], 'ip': ip, 'port': port,
                                 'pid': ident.pid, 'started_us': ident.started, 'route_key': route['route_key'],
                                 'verified_at': time.time()})
                        last_attested = time.monotonic()
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                # 下游错误和节点配置可能含敏感信息。状态仅保留固定分类。
                safe = str(exc) if type(exc) is ValueError and str(exc) in (
                    '专用体检入口尚未启用', '出口保护尚未完整核实', '专用代理无法启动',
                    '专用代理尚未就绪', '无法从 Clash 当前配置读取已选节点',
                    '该节点依赖其他出站或缺少服务器参数') else '等待核实守护状态及本机代理入口'
                publish({'state': 'waiting', 'message': safe})
                stop_child(child)
                child, binding = None, None
                delay = 5
            for _ in range(2 * delay):
                if stopped:
                    break
                time.sleep(0.5)
    finally:
        stop_child(child)
        with contextlib.suppress(OSError):
            authfile.unlink()
        publish({'state': 'waiting', 'message': '专用入口等待启动'})
        lock.close()


if __name__ == '__main__' and sys.argv[1:] == ['serve']:
    serve()
