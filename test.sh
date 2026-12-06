#!/bin/bash
# 离线校验使用示例数据和临时目录。界面交互测试只在明确选用时启动独立的测试面板。
set -euo pipefail
cd -- "$(dirname -- "$0")"
mode="${1:---offline}"
case "$mode" in --offline|--panel) ;; -h|--help) echo '用法：./test.sh [--offline | --panel]'; exit 0 ;; *) echo '未知测试模式' >&2; exit 2 ;; esac
[[ $# -le 1 ]] || exit 2
work=$(mktemp -d "${TMPDIR:-/tmp}/envguard-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
sources=()
for src in Sources/*.swift; do
  [[ "$src" == Sources/Main.swift ]] || sources+=("$src")
done
sdk=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
compiler=(/usr/bin/xcrun swiftc -swift-version 5 -parse-as-library -sdk "$sdk" -module-cache-path "${SWIFT_MODULECACHE_PATH:-$work/modules}")
if [[ "$mode" == --panel ]]; then
  app="$work/面板验收.app/Contents"
  mkdir -p "$app/MacOS"
  /usr/bin/python3 -B - "$app/Info.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], 'wb') as f:
    plistlib.dump({'CFBundleIdentifier': 'local.envguard.tests.panel', 'CFBundleExecutable': 'PanelTests',
                   'CFBundlePackageType': 'APPL', 'CFBundleName': '面板验收', 'LSUIElement': True}, f)
PY
  "${compiler[@]}" "${sources[@]}" Tests/PanelInteractionTests.swift -o "$app/MacOS/PanelTests"
  /usr/bin/codesign --force --sign - "$work/面板验收.app"
  ENVGUARD_PRIVACY_TRIAL=0 "$app/MacOS/PanelTests"
  ENVGUARD_PRIVACY_TRIAL=1 "$app/MacOS/PanelTests"
else
  /usr/bin/python3 -B Tests/MonitorObservations.py
  /usr/bin/python3 -B Tests/PortableSetup.py
  "${compiler[@]}" "${sources[@]}" Tests/NetworkDiagnosticsTests.swift -o "$work/EnvGuardOfflineTests"
  "$work/EnvGuardOfflineTests"
fi
