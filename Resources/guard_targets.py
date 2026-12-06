"""只处置身份已核实的本用户 AI 程序，并返回实际观察到的执行结果。"""
import os
import plistlib
import signal
import time
from pathlib import Path

from process_identity import process_argv, process_identity, user_processes


APP_IDS = {
    "Cursor": ("Cursor", {"com.todesktop.230313mzl4w4u92"}),
    "Antigravity": ("Antigravity", {"com.google.antigravity"}),
    "Antigravity IDE": ("Antigravity IDE", {"com.google.antigravity.ide",
                                            "com.google.antigravity-ide", "com.google.antigravity"}),
    "Claude": ("Claude", {"com.anthropic.claudefordesktop"}),
    "ChatGPT": ("Codex", {"com.openai.codex", "com.openai.chat"}),
    "Codex": ("Codex", {"com.openai.codex"}),
    "Grok": ("Grok", {"ai.x.grok", "com.xai.grok"}),
}
CLI_NAMES = {"codex": "Codex", "claude": "Claude Code", "cursor-agent": "Cursor Agent", "grok": "Grok"}
KILL_GRACE = 1.2


def _catalog():
    home = Path.home()
    apps, launchers = {}, {}
    for directory in (Path("/Applications"), home / "Applications"):
        for bundle, (label, ids) in APP_IDS.items():
            root = directory / (bundle + ".app") / "Contents"
            try:
                meta = plistlib.loads((root / "Info.plist").read_bytes())
                if meta.get("CFBundleIdentifier") in ids and meta.get("CFBundleExecutable"):
                    apps[str(root.resolve())] = (label, meta["CFBundleExecutable"])
            except (OSError, ValueError, plistlib.InvalidFileException):
                continue
    for binary, label in CLI_NAMES.items():
        for directory in (home / ".local/bin", home / ".grok/bin", home / "bin",
                          Path("/opt/homebrew/bin"), Path("/usr/local/bin")):
            path = directory / binary
            if path.is_file():
                launchers[str(path.resolve())] = label
    return apps, launchers


def _package_cli(path):
    """仅允许发行包的入口文件或原生可执行文件。"""
    name = os.path.basename(path)
    if path.endswith("/@openai/codex/bin/codex.js"):
        return "Codex"
    if name == "codex" and ("/@openai/codex/" in path or "/@openai/codex-" in path):
        return "Codex"
    if path.endswith("/@anthropic-ai/claude-code/cli.js") or (
            name == "claude" and "/@anthropic-ai/claude-code" in path):
        return "Claude Code"
    home = str(Path.home())
    if os.path.dirname(path) == home + "/.local/share/claude/versions":
        return "Claude Code"
    if name == "cursor-agent" and path.startswith(home + "/.local/share/cursor-agent/versions/"):
        return "Cursor Agent"
    return None


def _label(identity, apps, launchers):
    path = identity.path
    for root, (label, main) in apps.items():
        if path == root + "/MacOS/" + main:
            return label
        if path.startswith(root + "/Frameworks/") and " Helper" in os.path.basename(path) and "/Contents/MacOS/" in path:
            return label
        if label == "Codex" and path == root + "/Resources/codex":
            return label
    if os.path.basename(path) in ("node", "bun"):
        args = process_argv(identity.pid, limit=12)
        for arg in args[1:]:
            if arg in ("--no-warnings", "--enable-source-maps", "--experimental-strip-types"):
                continue
            if not arg.startswith("/"):
                return None
            script = os.path.realpath(arg)
            return launchers.get(script) or _package_cli(script)
        return None
    return launchers.get(path) or _package_cli(path)


def _scan():
    apps, launchers = _catalog()
    hits, uncertain = {}, set()
    skip = {1, os.getpid(), os.getppid()}
    for pid, comm in user_processes():
        if pid in skip:
            continue
        name = os.path.basename(comm)
        if not (comm in launchers or name in {"node", "bun", *CLI_NAMES} or
                "/@openai/" in comm or "/@anthropic-ai/" in comm or
                any(comm.startswith(root + "/") for root in apps) or
                comm.startswith(str(Path.home() / ".local/share/claude/versions") + "/")):
            continue
        try:
            ident = process_identity(pid)
            if ident.uid != os.getuid():
                continue
            label = _label(ident, apps, launchers)
            if label:
                hits[ident] = label
        except ProcessLookupError:
            continue
        except OSError:
            uncertain.add("候选进程身份不可读")
    return hits, uncertain, apps, launchers


def protected_processes():
    hits, uncertain, _, _ = _scan()
    if uncertain:
        raise OSError("部分候选进程无法核实")
    return [(ident.pid, label) for ident, label in hits.items()]


def _state(ident, label, apps, launchers):
    try:
        current = process_identity(ident.pid)
        if current != ident:
            return "gone"
        return "present" if _label(current, apps, launchers) == label else "unknown"
    except ProcessLookupError:
        return "gone"
    except OSError:
        return "unknown"


def _request(ident, label, apps, launchers, sig):
    state = _state(ident, label, apps, launchers)
    if state != "present":
        return state
    try:
        os.kill(ident.pid, sig)
        return "requested"
    except ProcessLookupError:
        return "gone"
    except OSError:
        return "unknown"


def _persist_receipt(receipt):
    path = Path.home() / "Library/Application Support/AIExitIPGuard/enforcement.log"
    try:
        if path.is_file() and path.stat().st_size > 1024 * 1024:
            os.replace(path, path.with_suffix(".previous.log"))
        with path.open("a") as log:
            log.write("%s [%s] %s 已退出=%s 仍运行=%s 未核实=%s\n" % (
                time.strftime("%Y-%m-%d %H:%M:%S"), receipt["reason"], receipt["status"],
                "、".join(receipt["programs"]), "、".join(receipt["remaining"]),
                "、".join(receipt["unverified"])))
    except OSError:
        pass


def enforce(reason):
    attempted, gone, remaining, uncertain = {}, set(), set(), set()
    eligible = None
    for turn in range(3):
        try:
            found, errors, apps, launchers = _scan()
        except OSError:
            uncertain.add("进程列表不可读")
            break
        uncertain.update(errors)
        targets = {i: n for i, n in found.items() if eligible is None or n in eligible}
        if not targets:
            break
        if eligible is None:
            eligible = set(targets.values())
        for ident, name in targets.items():
            result = _request(ident, name, apps, launchers, signal.SIGTERM)
            if result == "requested":
                attempted[ident] = name
            elif result == "unknown":
                uncertain.add(name)
        deadline = time.monotonic() + KILL_GRACE
        while time.monotonic() < deadline:
            if not any(_state(i, n, apps, launchers) == "present" for i, n in targets.items()):
                break
            time.sleep(0.1)
        for ident, name in targets.items():
            result = _request(ident, name, apps, launchers, signal.SIGKILL)
            if result == "requested":
                attempted[ident] = name
            elif result == "unknown":
                uncertain.add(name)
        time.sleep(1.6 if turn < 2 else 0.12)
    try:
        current, errors, apps, launchers = _scan()
        uncertain.update(errors)
        remaining.update(current.values())
        for ident, name in attempted.items():
            state = _state(ident, name, apps, launchers)
            if state == "gone":
                gone.add(name)
            elif state == "present":
                remaining.add(name)
            else:
                uncertain.add(name)
    except OSError:
        uncertain.update(attempted.values())
        uncertain.add("进程列表不可读")
    confirmed = gone - remaining - uncertain
    if uncertain or remaining:
        status = "partial" if confirmed or remaining else "unverified"
    else:
        status = "confirmed" if confirmed else "no_targets"
    receipt = {"time": time.time(), "reason": reason, "status": status,
               "programs": sorted(confirmed), "remaining": sorted(remaining),
               "unverified": sorted(uncertain), "attempted": sorted(set(attempted.values()))}
    if attempted or uncertain or remaining:
        _persist_receipt(receipt)
    return receipt
