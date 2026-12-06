#!/bin/zsh
# 环境通（EnvGuard）启动与管理命令
# 用法：envguard [start|stop|restart|status|install|notify|logs|autostart|takeover|rollback|help]

set -u
APP_NAME="环境通"
OLD_NAME="AI保护IP监控"
EXE="EnvGuard"
MARK="Contents/MacOS/$EXE"
SCRIPT_DIR="${0:A:h}"
DIST="$SCRIPT_DIR/dist/$APP_NAME.app"
STATE="$HOME/Library/Application Support/AIExitIPGuard/state.json"
PLIST="$HOME/Library/LaunchAgents/local.envguard.app.plist"
OLD_AGENTS=(local.ai-exit-ip-guard local.ai-exit-ip-guard-watchdog)
# 仅在用户显式执行旧版回滚时使用其已有备份。
stashes=("$HOME"/AI保护IP监控-已停用*(N))
STASH=${stashes[1]:-}
WD_PLIST="$HOME/Library/LaunchAgents/local.envguard.watchdog.plist"
DATA="$HOME/Library/Application Support/AIExitIPGuard"

find_app() {
  for p in "/Applications/$APP_NAME.app" "$HOME/Applications/$APP_NAME.app" "$DIST"; do
    [[ -d "$p" ]] && { print -r -- "$p"; return 0; }
  done
  return 1
}

gui_pid() {
  local app
  app=$(find_app) || { print 0; return; }
  /usr/bin/python3 -B "$app/Contents/Resources/update_app.py" --ui-pid "$app"
}

is_running() { local pid; pid=$(gui_pid) && [[ "$pid" == <1-> ]] }

engine_pid() {
  local app
  app=$(find_app) || { print 0; return; }
  /usr/bin/python3 -B "$app/Contents/Resources/watchdog.py" --pid
}

engine_alive() {
  local p; p=$(engine_pid)
  [[ "$p" == <1-> ]]
}

do_start() {
  local app
  app=$(find_app) || { print "找不到 $APP_NAME.app，请先运行：envguard install"; return 1; }
  if is_running; then
    print "已在运行（pid $(gui_pid)）· 图标在菜单栏右侧"
    return 0
  fi
  open "$app" || return 1
  for _ in {1..20}; do
    sleep 0.3
    is_running && { print "已启动：$app（pid $(gui_pid)）"; return 0; }
  done
  print "启动超时，请查看：envguard logs"
  return 1
}

do_stop() {
  local app
  app=$(find_app) || { print "找不到菜单栏应用"; return 1; }
  /usr/bin/python3 -B "$app/Contents/Resources/update_app.py" --stop-ui "$app" || return 1
  print "菜单栏已关闭"
}

do_status() {
  if is_running; then
    print "应用：运行中（pid $(gui_pid)）· $(find_app)"
  else
    print "应用：未运行"
  fi
  local ep; ep=$(engine_pid)
  if [[ "$ep" == <1-> ]]; then
    print "引擎：运行中（pid $ep）"
  else
    print "引擎：未核实"
  fi
  [[ -f "$STATE" ]] && /usr/bin/python3 - "$STATE" <<'PY'
import json,sys,time
d=json.load(open(sys.argv[1]))
hb=d.get("heartbeat_at") or 0
print("状态：%s · 心跳 %.0fs 前 · 基准 %s · 当前 %s" % (
    d.get("status"), time.time()-hb,
    (d.get("baseline") or {}).get("ip"), d.get("current_ip")))
PY
  [[ -f "$HOME/Library/Logs/EnvGuard-notify.log" ]] && print "通知：$(tail -1 "$HOME/Library/Logs/EnvGuard-notify.log")"
}

do_install() {
  local src="${1:-$DIST}" dst
  if [[ -z "${1:-}" && ! -d "$src" ]]; then src="$PWD/dist/$APP_NAME.app"; fi
  [[ -d "$src" ]] || { print "请先在源码目录构建，或运行 envguard install /路径/环境通.app"; return 1; }
  if [[ -d "/Applications/$APP_NAME.app" ]]; then
    dst="/Applications/$APP_NAME.app"
  elif [[ -d "$HOME/Applications/$APP_NAME.app" || ! -w /Applications ]]; then
    dst="$HOME/Applications/$APP_NAME.app"
  else
    dst="/Applications/$APP_NAME.app"
  fi
  /usr/bin/python3 -B "$src/Contents/Resources/update_app.py" "$src" "$dst" || return 1
  sync_registered_watchdog || return 1
  do_diagnostics refresh || return 1
  print "已安装到 $dst"
}

copy_watchdog_files() {
  local app part file scratch mode
  app=$(find_app) || return 1
  mkdir -p "$DATA" || return 1
  for part in process_identity watchdog; do
    file="$DATA/$part.py"
    mode=644
    [[ "$part" == watchdog ]] && mode=755
    scratch=$(mktemp "$DATA/.envguard-component.XXXXXX") || return 1
    install -m "$mode" "$app/Contents/Resources/$part.py" "$scratch" && mv -f "$scratch" "$file" || return 1
  done
}

sync_registered_watchdog() {
  [[ -f "$WD_PLIST" ]] || return 0
  copy_watchdog_files || return 1
  local job="gui/$(id -u)/local.envguard.watchdog"
  if launchctl print "$job" >/dev/null 2>&1; then
    launchctl kickstart -k "$job" || return 1
  fi
}

do_diagnostics() {
  local mode="${1:-on}" app plist scratch job
  plist="$HOME/Library/LaunchAgents/local.envguard.diagnostics.plist"
  job="gui/$(id -u)/local.envguard.diagnostics"
  if [[ "$mode" == off ]]; then
    if launchctl print "$job" >/dev/null 2>&1; then launchctl bootout "$job" || return 1; fi
    /bin/rm -f "$DATA/diagnostic-enabled" "$plist"
    return
  fi
  [[ "$mode" == on || "$mode" == refresh ]] || { print "用法：envguard diagnostics on|off"; return 2; }
  [[ "$mode" == on || -f "$DATA/diagnostic-enabled" ]] || return 0
  app=$(find_app) || return 1
  [[ -r "$app/Contents/Resources/diagnostic_proxy.py" ]] || { print "当前构建缺少专用体检入口"; return 1; }
  mkdir -p "$DATA" "$HOME/Library/LaunchAgents" || return 1
  scratch=$(mktemp "$HOME/Library/LaunchAgents/.envguard-diagnostics.XXXXXX") || return 1
  /usr/bin/python3 -B - "$app/Contents/Resources/diagnostic_proxy.py" "$scratch" <<'PY' || return 1
import plistlib, sys
with open(sys.argv[2], "wb") as handle:
    plistlib.dump({"Label": "local.envguard.diagnostics", "ProgramArguments": ["/usr/bin/python3", "-B", sys.argv[1], "serve"],
                   "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 5, "ProcessType": "Background"}, handle)
PY
  mv -f "$scratch" "$plist" || return 1
  (umask 077 && touch "$DATA/diagnostic-enabled") || return 1
  if launchctl print "$job" >/dev/null 2>&1; then
    if [[ "$mode" == refresh ]]; then launchctl kickstart -k "$job"; else launchctl kickstart "$job"; fi
  else
    launchctl bootstrap "gui/$(id -u)" "$plist"
  fi
}

do_notify() {
  local app; app=$(find_app) || return 1
  "$app/$MARK" --notify-test
}

register_agent() {
  local kind="$1" plist="$2" label="$3" program="$4" mode="$5" job changed
  job="gui/$(id -u)/$label"
  mkdir -p "$HOME/Library/LaunchAgents" || return 1
  changed=$(/usr/bin/python3 -B - "$kind" "$plist" "$label" "$program" "$mode" "$DATA" <<'PY'
import os, plistlib, sys, tempfile
from pathlib import Path
kind, filename, label, program, mode, data = sys.argv[1:]
f = Path(filename)
config = {'Label': label, 'RunAtLoad': True, 'LimitLoadToSessionType': 'Aqua'}
if kind == 'watchdog':
    config.update(ProgramArguments=['/usr/bin/python3', '-B', program], KeepAlive=True,
                  ThrottleInterval=10, ProcessType='Background',
                  StandardOutPath=str(Path(data) / 'watchdog.out.log'), StandardErrorPath=str(Path(data) / 'watchdog.err.log'))
else:
    config.update(ProgramArguments=[program], ThrottleInterval=10, ProcessType='Interactive',
                  KeepAlive=True if mode == 'all' else {'SuccessfulExit': False})
try:
    existing = plistlib.loads(f.read_bytes())
except (FileNotFoundError, plistlib.InvalidFileException, ValueError):
    existing = None
if existing == config:
    print('same')
else:
    fd, tmp = tempfile.mkstemp(prefix='.envguard-agent-', dir=f.parent)
    try:
        with os.fdopen(fd, 'wb') as writer:
            plistlib.dump(config, writer)
        os.replace(tmp, f)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)
    print('changed')
PY
  ) || return 1
  if launchctl print "$job" >/dev/null 2>&1; then
    if [[ "$changed" == same ]]; then return 0; fi
    launchctl bootout "$job" || return 1
  fi
  launchctl bootstrap "gui/$(id -u)" "$plist"
}

write_agent() {
  register_agent app "$PLIST" local.envguard.app "$1/$MARK" "$2"
}

write_watchdog() {
  copy_watchdog_files || return 1
  register_agent watchdog "$WD_PLIST" local.envguard.watchdog "$DATA/watchdog.py" all
}

do_autostart() {
  local mode="${1:-on}"
  case "$mode" in
    off)
      launchctl bootout "gui/$(id -u)/local.envguard.watchdog" 2>/dev/null
      rm -f "$WD_PLIST"
      launchctl bootout "gui/$(id -u)/local.envguard.app" 2>/dev/null
      rm -f "$PLIST"
      print "已关闭登录自启与看门狗"
      ;;
    keepalive|all)
      local app; app=$(find_app) || return 1
      write_agent "$app" all || return 1
      write_watchdog || return 1
      print "已开启登录自启 + 强保活（主动退出也会被拉回来）+ 看门狗"
      ;;
    *)
      local app; app=$(find_app) || return 1
      write_agent "$app" true || return 1
      write_watchdog || return 1
      print "已开启登录自启 + 崩溃保活 + 看门狗（主动退出不强拉）"
      ;;
  esac
}

do_takeover() {
  # 旧版升级时保留历史启动项，供用户恢复。
  local BK="$HOME/Library/Application Support/EnvGuard/backup-$(date +%Y%m%d-%H%M%S)"
  local found=0 l
  for l in $OLD_AGENTS; do
    if [[ -f "$HOME/Library/LaunchAgents/$l.plist" ]]; then
      found=1
      mkdir -p "$BK"
      cp "$HOME/Library/LaunchAgents/$l.plist" "$BK/"
      launchctl bootout "gui/$(id -u)/$l" 2>/dev/null
      mv "$HOME/Library/LaunchAgents/$l.plist" "$BK/"
      print "    已停用旧 agent $l（备份 $BK）"
    fi
  done
  (( found )) || print "==> 旧 agent 已不在，无需清理"

  local app legacy
  app=$(find_app) || return 1
  for legacy in "/Applications/$OLD_NAME.app" "$HOME/Applications/$OLD_NAME.app"; do
    [[ -d "$legacy" ]] || continue
    /usr/bin/python3 -B "$app/Contents/Resources/update_app.py" --stop-ui "$legacy" || return 1
  done
  print "==> 环境通接管引擎"
  do_start >/dev/null 2>&1
  local ep=""
  for _ in {1..30}; do
    sleep 1
    if engine_alive; then ep=$(engine_pid); break; fi
  done
  if [[ -z "$ep" ]]; then
    print "！引擎没能自动拉起，请运行 envguard logs 排查"
    return 1
  fi
  print "    引擎已接管（pid $ep）"
  # 默认语义：崩溃/被杀才重启，主动「退出」不强拉（与 install.sh --login 一致）
  do_autostart on
  print "==> 完成。旧壳若要从盘上彻底消失，把 $HOME/$OLD_NAME.app 与「启动 $OLD_NAME.app」一并删掉即可。"
}

do_rollback() {
  local BK="${1:-}"
  [[ -n "$BK" ]] || { [[ -n "$STASH" && -d "$STASH/LaunchAgents" ]] && BK="$STASH/LaunchAgents"; }
  [[ -n "$BK" && -d "$BK" ]] || { print "用法：envguard rollback <备份目录>（默认取「$OLD_NAME-已停用*」里的 LaunchAgents）"; return 1; }

  do_autostart off >/dev/null 2>&1
  do_stop >/dev/null 2>&1

  # 旧壳二进制得先放回原位，否则 launchd 拉不起来
  local base; base=$(dirname "$BK")
  if [[ -d "$base/$OLD_NAME.app" && ! -d "$HOME/Applications/$OLD_NAME.app" ]]; then
    mkdir -p "$HOME/Applications"
    mv "$base/$OLD_NAME.app" "$HOME/Applications/"
    print "已把 $OLD_NAME.app 放回 ~/Applications"
  fi

  local f
  for f in "$BK"/*.plist; do
    [[ -f "$f" ]] || continue
    cp "$f" "$HOME/Library/LaunchAgents/"
    launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$(basename "$f")" 2>/dev/null
    print "已恢复 $(basename "$f")"
  done
  print "已回滚到旧壳（引擎会由旧壳重新拉起）。要切回来：envguard takeover"
}

case "${1:-start}" in
  start)     do_start ;;
  stop)      do_stop ;;
  restart)   do_stop; do_start ;;
  status)    do_status ;;
  install)   do_install "${2:-}" ;;
  doctor)
    if [[ -f "$SCRIPT_DIR/Resources/monitor.py" ]]; then
      engine="$SCRIPT_DIR/Resources/monitor.py"
    else
      app=$(find_app) || { print "请从源码目录运行 ./envguard.sh doctor，或先安装环境通。"; exit 1; }
      engine="$app/Contents/Resources/monitor.py"
    fi
    /usr/bin/python3 -B "$engine" doctor ;;
  notify)    do_notify ;;
  sync-watchdog) sync_registered_watchdog ;;
  diagnostics) do_diagnostics "${2:-on}" ;;
  autostart) do_autostart "${2:-on}" ;;
  takeover)  do_takeover ;;
  rollback)  do_rollback "${2:-}" ;;
  logs)      log show --predicate "process == \"$EXE\"" --last 10m --style compact | tail -40 ;;
  help|--help|-h) print "用法：envguard start | stop | restart | status | doctor | install [应用路径] | notify | diagnostics on/off | autostart on/keepalive/off | takeover | rollback <备份目录> | logs" ;;
  *) print -u2 "未知命令，请使用 envguard help。"; exit 2 ;;
esac
