"""更新环境通安装包。热备已在观测且旧引擎健康时才交接运行实例。"""
import argparse
import ctypes
import datetime
import json
import os
from pathlib import Path
import plistlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from process_identity import process_argv, process_identity, user_processes
from watchdog import verified_engine


DATA = Path.home() / "Library/Application Support/AIExitIPGuard"
JOB = "gui/%d/local.envguard.app" % os.getuid()


def read(path):
    try:
        value = json.loads(path.read_bytes())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def bundle_info(bundle):
    meta = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
    if meta.get("CFBundleIdentifier") != "local.envguard.app":
        raise ValueError("目标不是已登记的环境通应用")
    return meta


def same_guard_files(current, candidate):
    """运行中的引擎及其所有模块逐字节一致，才允许仅更新菜单栏。"""
    def sources(bundle):
        resource = bundle / "Contents/Resources"
        return {part.name: part.read_bytes() for part in resource.glob("*.py")
                if part.name != "update_app.py"}
    left = sources(current)
    return "monitor.py" in left and left == sources(candidate)


def swap(a, b):
    rename = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True).renamex_np
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    if rename(os.fsencode(a), os.fsencode(b), 2) != 0:
        code = ctypes.get_errno()
        raise OSError(code, "无法原子交换安装包：" + os.strerror(code))


def verify(bundle):
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)],
                   check=True, timeout=30)


def wait_for(callback, seconds, message):
    deadline = time.monotonic() + seconds
    while True:
        result = callback()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise RuntimeError(message)
        time.sleep(0.18)


def gui_processes(bundle):
    executable = {"环境通.app": "EnvGuard", "AI保护IP监控.app": "AIExitIPGuard"}.get(bundle.name)
    if not executable:
        raise ValueError("未知的监控应用")
    exe = str(bundle / "Contents/MacOS" / executable)
    result = []
    for pid, comm in user_processes():
        if comm != exe:
            continue
        try:
            ident = process_identity(pid)
            if ident.path == exe and ident.uid == os.getuid():
                result.append(ident)
        except ProcessLookupError:
            continue
    return result


def stop_menu(bundle):
    """仅在用户明确调用管理命令时，核对身份后关闭指定菜单栏进程。"""
    for sig, seconds in ((signal.SIGTERM, 3), (signal.SIGKILL, 2)):
        originals = gui_processes(bundle)
        if not originals:
            return
        for original in originals:
            try:
                if process_identity(original.pid) == original:
                    os.kill(original.pid, sig)
            except ProcessLookupError:
                continue
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not gui_processes(bundle):
                return
            time.sleep(0.2)
    if gui_processes(bundle):
        raise RuntimeError("菜单栏仍在运行")


def exact_engine(state, script):
    pid = state.get("engine_pid")
    if type(pid) != int or pid <= 1:
        return None
    try:
        ident = process_identity(pid)
        args = process_argv(pid, 8)[1:]
        if args[:1] == ["-B"]:
            args = args[1:]
        if (ident.uid == os.getuid() and ident.path == process_identity(os.getpid()).path
                and len(args) >= 2 and args[0] == str(script)
                and args[1:] in (["run"], ["run", "--handoff"])
                and process_identity(pid) == ident):
            return ident
    except ProcessLookupError:
        pass
    return None


def reload_gui(bundle, old, registered):
    if registered:
        subprocess.run(["/bin/launchctl", "kickstart", "-k", JOB], check=True, timeout=25,
                       stdout=subprocess.DEVNULL)
        return
    for ident in old:
        try:
            if process_identity(ident.pid) == ident:
                os.kill(ident.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    if old:
        wait_for(lambda: not any(i in old for i in gui_processes(bundle)), 15,
                 "先前的菜单栏进程还在运行")
    subprocess.run(["/usr/bin/open", "-g", str(bundle)], check=True, timeout=12)


def install(source, dest, *, menu_only_required=False):
    if dest.is_symlink():
        raise ValueError("应用安装位置不能是指向其他应用的符号链接")
    source, dest = source.resolve(), dest.resolve()
    valid_destinations = [folder.resolve() / "环境通.app"
                          for folder in (Path("/Applications"), Path.home() / "Applications")]
    if dest not in valid_destinations or source == dest:
        raise ValueError("请选择独立构建件与正式环境通安装位置")
    info = bundle_info(source)
    expected = info["CFBundleShortVersionString"]
    expected_engine = info.get("EnvGuardEngineVersion", expected)
    verify(source)
    dest.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".envguard-update-", dir=dest.parent))
    staged = temporary / "环境通.app"
    script = dest / "Contents/Resources/monitor.py"
    state_path = DATA / "state.json"
    child = None
    swapped = False
    switching = False
    saved = None
    try:
        subprocess.run(["/usr/bin/ditto", str(source), str(staged)], check=True, timeout=40)
        verify(staged)
        if not dest.exists():
            if menu_only_required:
                raise RuntimeError("仅更新面板需要已有安装和可核实的守护实例")
            os.rename(staged, dest)
            return {"version": expected, "fresh_install": True}
        bundle_info(dest)
        before = read(state_path)
        old = exact_engine(before, script)
        gui = gui_processes(dest)
        registered = subprocess.run(["/bin/launchctl", "print", JOB],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if gui and not old:
            raise RuntimeError("未能核对现有引擎身份，保留原安装")
        if old and not before.get("paused") and not 0 <= time.time() - before.get("heartbeat_at", 0) <= 45:
            raise RuntimeError("原引擎心跳尚未核实，保留原安装")
        backup_dir = DATA / "installation-backups"
        backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        saved = Path(tempfile.mkdtemp(prefix=datetime.datetime.now().strftime("%Y%m%d-%H%M%S-"),
                                      dir=backup_dir)) / "环境通.app"
        subprocess.run(["/usr/bin/ditto", str(dest), str(saved)], check=True, timeout=40)
        verify(saved)
        menu_only = (old and before.get("engine_version") == expected_engine and
                     old.started == before.get("engine_started_us") and before.get("engine_instance") and
                     all(item.pid != old.ppid for item in gui) and verified_engine() == old and
                     same_guard_files(dest, staged))
        if menu_only_required and not menu_only:
            raise RuntimeError("无法在保留原守护实例的前提下更新，仅面板更新已取消")
        swap(staged, dest)
        swapped = True
        if not old:
            return {"version": expected, "backup": str(saved), "running": False}
        if menu_only:
            switched_at = time.time()
            if gui:
                switching = True
                reload_gui(dest, gui, registered)
                wait_for(lambda: any(i not in gui for i in gui_processes(dest)), 20,
                         "新版菜单栏尚未出现")

            def continued():
                current = read(state_path)
                if (current.get("engine_instance") != before["engine_instance"] or
                        current.get("engine_started_us") != old.started or verified_engine() != old):
                    raise RuntimeError("原守护实例发生变化")
                if current.get("paused") != before.get("paused"):
                    raise RuntimeError("监控开关在更新期间发生变化")
                if current.get("heartbeat_at", 0) <= max(before.get("heartbeat_at", 0), switched_at):
                    return None
                if not current.get("paused") and current.get("checked_at", 0) <= switched_at:
                    return None
                return current

            after = wait_for(continued, 80, "尚未取得原守护实例更新后的心跳和观测")
            return {"version": expected, "engine_version": expected_engine, "mode": "menu_only",
                    "backup": str(saved), "old_pid": old.pid, "new_pid": after["engine_pid"],
                    "new_heartbeat": after["heartbeat_at"], "new_checked": after.get("checked_at"),
                    "same_baseline": before.get("baseline") == after.get("baseline"),
                    "status": after.get("status")}
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        child = subprocess.Popen(["/usr/bin/python3", str(script), "run", "--handoff"],
                                 start_new_session=True, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 cwd=DATA, env=env)
        ready_path = DATA / ("upgrade-%d.json" % child.pid)

        def verified_primary():
            current = read(state_path)
            if current.get("engine_version") != expected_engine or current.get("engine_pid") == old.pid:
                return None
            active = exact_engine(current, script)
            if not active or active.started != current.get("engine_started_us"):
                return None
            if current.get("paused") and before.get("paused"):
                return current
            checked = current.get("checked_at") or 0
            if (0 <= time.time() - current.get("heartbeat_at", 0) < 35 and
                    checked > before.get("checked_at", 0) and
                    current.get("sample", {}).get("route_key") and
                    not current.get("paused")):
                return current
            return None

        def ready():
            if verified_primary():
                return True
            if child.poll() is not None:
                raise RuntimeError("新版预备引擎未能启动")
            data = read(ready_path)
            return (data.get("ready") and data.get("pid") == child.pid and
                    data.get("primary_pid") == old.pid and 0 <= time.time() - data.get("time", 0) < 12)

        wait_for(ready, 145, "新版尚未取得与既有基准一致的完整观测")
        ready_at = time.time()
        latest = read(state_path)
        if not verified_primary() and (exact_engine(latest, script) != old or (
                not latest.get("paused") and (time.time() - latest.get("heartbeat_at", 0) > 45 or
                latest.get("active_alert") or latest.get("baseline") != before.get("baseline")))):
            raise RuntimeError("预热期间原状态发生变化，保留原引擎")
        switching = True
        if gui:
            reload_gui(dest, gui, registered)
        if not verified_primary():
            latest = read(state_path)
            # 老版引擎会跟随菜单栏父进程结束，新版独立引擎通过实例令牌自行交接。
            if latest.get("engine_instance") and exact_engine(latest, script) == old:
                previous_script = saved / "Contents/Resources/monitor.py"
                subprocess.run(["/usr/bin/python3", "-B", str(previous_script), "restart", "--expected-instance",
                                latest["engine_instance"]], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=12, check=True, env=env)
            elif not gui and exact_engine(latest, script) == old:
                # 旧部署也可能由看门狗直接托管。此处只交接经过双重身份校验的本应用引擎。
                if process_identity(old.pid) == old and exact_engine(latest, script) == old:
                    os.kill(old.pid, signal.SIGTERM)
        after = wait_for(verified_primary, 75, "新版尚未登记本轮正式观测")
        if gui:
            wait_for(lambda: any(i not in gui for i in gui_processes(dest)), 20,
                     "菜单栏新实例尚未出现")
        return {"version": expected, "backup": str(saved), "old_pid": old.pid,
                "new_pid": after["engine_pid"], "observer_pid": child.pid,
                "ready_at": ready_at, "new_heartbeat": after.get("heartbeat_at"),
                "new_checked": after.get("checked_at"), "status": after.get("status")}
    except Exception:
        if swapped:
            live = read(state_path)
            new_is_primary = bool(live.get("engine_version") == expected_engine and
                                  live.get("engine_pid") != (old.pid if old else None) and
                                  exact_engine(live, script))
            if not new_is_primary:
                if child is not None:
                    (DATA / ("cancel-upgrade-%d" % child.pid)).touch(mode=0o600)
                swap(staged, dest)
                if switching and gui:
                    reload_gui(dest, gui_processes(dest), registered)
        raise
    finally:
        shutil.rmtree(temporary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="更新环境通并保留连续监测")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--ui-pid", type=Path)
    action.add_argument("--stop-ui", type=Path)
    parser.add_argument("--menu-only", action="store_true", help="仅允许保留原守护实例的面板更新")
    parser.add_argument("source", type=Path, nargs="?")
    parser.add_argument("destination", type=Path, nargs="?")
    args = parser.parse_args()
    if args.ui_pid:
        found = gui_processes(args.ui_pid.resolve())
        print(found[0].pid if found else 0)
    elif args.stop_ui:
        stop_menu(args.stop_ui.resolve())
    elif args.source and args.destination:
        print(json.dumps(install(args.source, args.destination, menu_only_required=args.menu_only), ensure_ascii=False))
    else:
        parser.error("请选择构建件和目标路径")
