#!/bin/bash
# 将已经构建的双架构应用制成只读安装镜像，挂载复核后才输出发布附件。
set -euo pipefail
cd -- "$(dirname -- "$0")"
app="$PWD/dist/环境通.app"
version=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' Info.plist)
[[ -d "$app" ]] || { echo '请先运行 ./build.sh 构建双架构应用。' >&2; exit 1; }
cmp Info.plist "$app/Contents/Info.plist"
cmp envguard.sh "$app/Contents/Resources/envguard"
[[ -x "$app/Contents/Resources/envguard" ]]
/usr/bin/lipo "$app/Contents/MacOS/EnvGuard" -verify_arch arm64 x86_64
/usr/bin/codesign --verify --deep --strict --all-architectures "$app"

asset="EnvGuard-${version}-macOS-universal.dmg"
work=$(mktemp -d "$PWD/dist/.envguard-dmg.XXXXXX")
mountpoint="$work/mount"
mounted=0
cleanup() {
    if [[ "$mounted" == 1 ]]; then
        /usr/bin/hdiutil detach "$mountpoint" || return 1
    fi
    /bin/rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/image" "$mountpoint"
/usr/bin/ditto "$app" "$work/image/环境通.app"
ln -s /Applications "$work/image/Applications"
/usr/bin/hdiutil create -volname "EnvGuard $version" -fs HFS+ -format UDZO \
    -srcfolder "$work/image" "$work/$asset"
/usr/bin/hdiutil verify "$work/$asset"
/usr/bin/hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$mountpoint" "$work/$asset"
mounted=1
installed="$mountpoint/环境通.app"
[[ "$(readlink "$mountpoint/Applications")" == /Applications ]]
/usr/bin/diff -qr "$app" "$installed"
[[ -x "$installed/Contents/Resources/envguard" ]]
/usr/bin/lipo "$installed/Contents/MacOS/EnvGuard" -verify_arch arm64 x86_64
/usr/bin/codesign --verify --deep --strict --all-architectures "$installed"
/usr/bin/hdiutil detach "$mountpoint"
mounted=0
(cd "$work" && /usr/bin/shasum -a 256 "$asset" > "$asset.sha256")
mv -f "$work/$asset" "$PWD/dist/$asset"
mv -f "$work/$asset.sha256" "$PWD/dist/$asset.sha256"
printf '已输出 %s 及 SHA-256 校验文件。\n' "$asset"
