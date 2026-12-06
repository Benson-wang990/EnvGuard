"""只校验采样状态、通知去重和恢复文件。所有数据都在临时目录中。"""
import copy
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources"))
import monitor


def main():
    stamp = time.time() - 25
    origin, alternate = "8.8.4.4", "1.1.1.1"
    def example(index, omit=(), split=False):
        return {"kind": "ok", "time": stamp + index, "route_key": "测试路径", "node": "测试节点",
                "results": {h: {"ip": alternate if split and h == monitor.EXTRA_HOSTS[0] else origin}
                            for h in monitor.HOSTS if h not in omit}}

    def change(state, sample):
        return monitor.advance(json.loads(json.dumps(state)), sample)[0]

    state = change(monitor.initial(), example(0))
    assert state["status"] == "learning" and state["baseline_candidate"]["count"] == 1
    state = change(state, example(1))
    state = monitor.accept(state, origin)
    assert state["status"] == "stable" and state["coverage"]["successful"] == 4
    for i in range(2, 9):
        state = change(state, example(i, omit=monitor.EXTRA_HOSTS))
        assert state["status"] == "partial" and not state["quarantine"] and state["current_ip"] is None
    assert sum(e["kind"] == "coverage" for e in state["events"]) == 1
    assert state["host_last_valid_at"][monitor.EXTRA_HOSTS[0]] == stamp + 1
    try:
        monitor.accept(state, origin)
    except ValueError:
        pass
    else:
        raise AssertionError("缺样时接受了历史 IP")
    for i in range(9, 12):
        state = change(state, example(i, split=True))
    assert sum(e["kind"] == "inconsistent" for e in state["events"]) == 1
    state = change(state, example(12))
    assert state["quarantine"] and state["status"] == "alert"
    state = change(state, example(13))
    assert not state["quarantine"] and state["status"] == "stable"
    with patch.object(monitor, "last_system_wake", return_value=stamp + 14):
        assert not monitor.fresh(stamp + 13)
        state = change(state, example(15))
        assert state["baseline_candidate"]["count"] == 1
    miss = copy.deepcopy(state)
    for i in range(16, 21):
        miss = change(miss, example(i, omit=monitor.HOSTS))
        assert miss["quarantine"] == (i == 20)
    with tempfile.TemporaryDirectory() as folder, patch.object(monitor, "DATA", Path(folder)):
        identity = monitor.process_identity(os.getpid())
        with (Path(folder) / "run.lock").open("w+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            owner = {"pid": identity.pid, "instance": "临时测试", "started_us": identity.started}
            json.dump(owner, lock)
            lock.flush()
            assert monitor.save_state(state)
            (Path(folder) / "state.json").write_text("[")
            recovered = monitor.read_engine_state()
            assert recovered["baseline"] == state["baseline"] and recovered["status"] == "starting"
            assert not recovered.get("current_ip") and not recovered.get("last_valid_at")
            assert recovered["paused"] is False and len(list(Path(folder).glob("state.invalid-*"))) == 1
            with patch.object(monitor, "atomic_json", side_effect=OSError(28, "临时测试")):
                assert not monitor.save_state(recovered)
    print("已通过离线状态校验，覆盖四站、缺样、候选、告警去重、恢复、唤醒和写盘故障。")


if __name__ == "__main__":
    with patch.object(monitor, "last_system_wake", return_value=0):
        main()
