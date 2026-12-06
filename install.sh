#!/bin/bash
# 安装到既有应用位置，或按当前账户权限选择系统或用户应用目录。
set -euo pipefail
cd -- "$(dirname -- "$0")"
mode="${1:---start}"
case "$mode" in
  -h|--help) echo '用法：./install.sh [--login | --no-start]。默认安装并启动，--login 同时启用登录自启和看门狗，--no-start 仅用于首次安装。'; exit 0 ;;
  --start|--login|--no-start) ;;
  *) echo '未知参数，请使用 ./install.sh --help。' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
app='环境通.app'
src="dist/$app"
if [[ -d "/Applications/$app" ]]; then
  dst="/Applications/$app"
elif [[ -d "$HOME/Applications/$app" || ! -w /Applications ]]; then
  dst="$HOME/Applications/$app"
else
  dst="/Applications/$app"
fi
[[ -d "$src" ]] || { echo '请先运行 ./build.sh'; exit 1; }
if [[ "$mode" == --no-start && -e "$dst" ]]; then
  echo '此位置已有安装。升级请执行 ./install.sh，让现有引擎完成交接。' >&2
  exit 1
fi
/usr/bin/python3 -B "$src/Contents/Resources/update_app.py" "$src" "$dst"
mkdir -p "$HOME/.local/bin"
install -m 755 envguard.sh "$HOME/.local/bin/envguard"
install -m 755 envguard-launch.sh "$HOME/.local/bin/envguard-launch"
if [[ -d "$HOME/Desktop" && ! -e "$HOME/Desktop/$app" && ! -L "$HOME/Desktop/$app" ]]; then
  ln -s "$dst" "$HOME/Desktop/$app"
fi
cli="$HOME/.local/bin/envguard"
if [[ "$mode" == --no-start ]]; then
  echo "已安装。完成规则配置后运行 $cli doctor，然后启动环境通。"
  exit 0
fi
"$cli" diagnostics refresh
if [[ "$mode" == --login ]]; then
  "$cli" autostart on
else
  "$cli" sync-watchdog
fi
"$cli" start
echo "已安装到 $dst"
