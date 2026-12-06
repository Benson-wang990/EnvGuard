#!/bin/bash
# 构建并校验本地签名的 macOS 应用。默认同时包含 Apple 芯片与 Intel 版本。
set -euo pipefail
cd -- "$(dirname -- "$0")"
case "${1:---universal}" in
  --universal) arches=(arm64 x86_64) ;;
  --native) arches=("$(uname -m)") ;;
  -h|--help) echo '用法：./build.sh [--universal | --native]'; exit 0 ;;
  *) echo '未知参数。使用 ./build.sh --help 查看用法。' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo '只接受一个构建模式。' >&2; exit 2; }
mkdir -p dist
stage=$(mktemp -d "$PWD/dist/.envguard-build.XXXXXX")
trap 'rm -rf "$stage"' EXIT
bundle="$stage/环境通.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"
cache="${SWIFT_MODULECACHE_PATH:-$stage/modules}"
sdk=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
version=$(/usr/libexec/PlistBuddy -c 'Print LSMinimumSystemVersion' Info.plist)
slices=()
for arch in "${arches[@]}"; do
  echo "正在编译 $arch"
  /usr/bin/xcrun swiftc -O -swift-version 5 -parse-as-library -sdk "$sdk" \
    -target "${arch}-apple-macosx${version}" -module-cache-path "$cache" \
    Sources/*.swift -o "$stage/EnvGuard-$arch"
  slices+=("$stage/EnvGuard-$arch")
done
if [[ ${#slices[@]} -eq 1 ]]; then
  cp "${slices[0]}" "$bundle/Contents/MacOS/EnvGuard"
else
  /usr/bin/xcrun lipo -create "${slices[@]}" -output "$bundle/Contents/MacOS/EnvGuard"
fi
cp Info.plist "$bundle/Contents/Info.plist"
cp Resources/AppIcon.icns "$bundle/Contents/Resources/"
for part in monitor guard_targets process_identity guard_handoff update_app watchdog diagnostic_proxy; do
  install -m 644 "Resources/$part.py" "$bundle/Contents/Resources/$part.py"
done
# 拖入应用程序文件夹时，用户也能从应用包内运行管理命令。
install -m 755 envguard.sh "$bundle/Contents/Resources/envguard"
printf 'APPL????' > "$bundle/Contents/PkgInfo"
/usr/bin/codesign --force --sign - "$bundle"
/usr/bin/codesign --verify --deep --strict --all-architectures "$bundle"
# 编译和签名均成功后，再在同一文件系统原子发布。其他同时构建的任务也遵守此锁。
output="$PWD/dist/环境通.app"
/usr/bin/python3 -B - "$bundle" "$output" <<'PY'
import fcntl
import os
from pathlib import Path
import sys
sys.path.insert(0, 'Resources')
from update_app import swap

source, dest = map(Path, sys.argv[1:])
with (dest.parent / '.build.lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
        raise SystemExit('构建目标已有其他类型的文件，请检查 dist 目录。')
    if dest.exists():
        swap(source, dest)
    else:
        os.rename(source, dest)
PY
printf '构建完成：%s\n' "$output"
