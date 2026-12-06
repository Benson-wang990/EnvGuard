"""升级时先并行观测，旧实例释放独占锁后再接管正式状态。"""
import fcntl
import os
import threading
import time


def acquire_for_upgrade(engine):
    pid = os.getpid()
    ready_file = engine.DATA / ("upgrade-%d.json" % pid)
    cancel_file = engine.DATA / ("cancel-upgrade-%d" % pid)
    with open(engine.DATA / "run.lock", "a+") as lock:
        locked = threading.Event()

        def wait_for_primary():
            fcntl.flock(lock, fcntl.LOCK_EX)
            locked.set()

        threading.Thread(target=wait_for_primary, daemon=True).start()
        warm = None
        deadline = time.monotonic() + 240
        try:
            while not locked.is_set():
                if cancel_file.exists() or time.monotonic() > deadline:
                    return
                with engine.state_lock():
                    state = engine.load_state()
                warm = None
                ready = False
                if state.get("paused") is True:
                    ready = True
                else:
                    route = engine.quick_check()
                    if route["kind"] == "ok":
                        warm = engine.probe_exit(route)
                        results = warm.get("results", {})
                        ips = [results.get(h, {}).get("ip") for h in engine.HOSTS]
                        baseline = (state.get("baseline") or {}).get("ip")
                        ready = bool(warm.get("kind") == "ok" and ips and all(ips)
                                     and len(set(ips)) == 1 and (not baseline or ips[0] == baseline))
                engine.atomic_json(ready_file, {
                    "pid": pid, "time": time.time(), "ready": ready,
                    "paused": state.get("paused") is True,
                    "primary_pid": state.get("engine_pid"), "role": "observer",
                })
                locked.wait(1 if not ready else engine.INTERVAL)
            if cancel_file.exists():
                return
            ready_file.unlink(missing_ok=True)
            engine.run_locked(lock, warm_sample=warm)
        finally:
            for path in (ready_file, cancel_file):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
