#!/bin/zsh
# 双击即可启动「环境通」。已在运行时弹一条短提示，告诉你图标在菜单栏哪里。

NAME="环境通"
MARK="Contents/MacOS/EnvGuard"
LOG="$HOME/Library/Logs/EnvGuard-launcher.log"

APP=""
for p in "/Applications/$NAME.app" "$HOME/Applications/$NAME.app" "${0:A:h}/dist/$NAME.app"; do
  if [[ -d "$p" ]]; then APP="$p"; break; fi
done

running() {
  [[ -n "$APP" ]] || return 1
  local pid
  pid=$(/usr/bin/python3 -B "$APP/Contents/Resources/update_app.py" --ui-pid "$APP") &&
    [[ "$pid" == <1-> ]]
}

if running; then
  /usr/bin/osascript -e 'display dialog "环境通已经在运行了。

图标在屏幕右上角菜单栏（盾牌形状），点一下就能展开面板。
如果菜单栏太挤看不到它，先退出几个别的图标，或用命令 envguard restart 重新挂载。" buttons {"知道了"} default button 1 with title "环境通" giving up after 12' >/dev/null 2>&1
  exit 0
fi

if [[ -z "$APP" ]]; then
  /usr/bin/osascript -e 'display alert "找不到「环境通」" message "没有在 ~/Applications、/Applications 或构建目录里找到它。请先在项目目录运行 ./install.sh。" as critical' >/dev/null 2>&1
  exit 1
fi

mkdir -p "$(dirname "$LOG")"

# 刚被退出时进程可能还在收尾，给两次机会
for attempt in 1 2; do
  echo "[$(date '+%F %T')] try#$attempt open $APP" >> "$LOG"
  open "$APP" >> "$LOG" 2>&1
  for i in {1..20}; do
    sleep 0.3
    running && exit 0
  done
  sleep 2
done

/usr/bin/osascript -e 'display alert "「环境通」没能启动" message "请查看日志：~/Library/Logs/EnvGuard-launcher.log" as critical' >/dev/null 2>&1
exit 1
