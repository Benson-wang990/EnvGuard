#!/bin/bash
# 检查已安装整包的引擎组件。明确选择导入时，保存当前源码以供恢复。
set -euo pipefail
cd "$(dirname "$0")"
mode="${1:---check}"
case "$mode" in --check|--from-installed) ;; *) echo '用法：bash sync-engine.sh [--check|--from-installed]' >&2; exit 2 ;; esac
bundle='/Applications/环境通.app'
[[ -d "$bundle" ]] || bundle="$HOME/Applications/环境通.app"
/usr/bin/codesign --verify --deep --strict "$bundle"
/usr/bin/python3 -B - "$bundle" "$mode" <<'PY'
import ast
import os
from pathlib import Path
import plistlib
import shutil
import sys
import tempfile

bundle, mode = Path(sys.argv[1]), sys.argv[2]
source = Path('Resources')
parts = ('monitor.py', 'guard_targets.py', 'process_identity.py', 'guard_handoff.py', 'update_app.py', 'watchdog.py', 'diagnostic_proxy.py')

def version(path):
    with path.open('rb') as handle:
        return plistlib.load(handle)['CFBundleShortVersionString']

if version(Path('Info.plist')) != version(bundle / 'Contents/Info.plist'):
    raise SystemExit('源码与已安装版本不同，请更新或构建整个应用。')
shipped = bundle / 'Contents/Resources'
changed = []
for name in parts:
    raw = (shipped / name).read_bytes()
    ast.parse(raw, filename=name)
    if not (source / name).is_file() or (source / name).read_bytes() != raw:
        changed.append(name)
if not changed:
    print('全部引擎组件与已安装包一致。')
    raise SystemExit(0)
print('与安装包不同的文件：' + '、'.join(changed))
if mode == '--check':
    raise SystemExit('请核对源码。需要从同版安装包导入时，使用 --from-installed。')
backup = Path(tempfile.mkdtemp(prefix='引擎同步备份-', dir='.'))
applied = []
with tempfile.TemporaryDirectory(dir=source) as staging:
    staged = Path(staging)
    for name in changed:
        if (source / name).exists():
            shutil.copy2(source / name, backup / name)
        shutil.copy2(shipped / name, staged / name)
    try:
        for name in changed:
            os.replace(staged / name, source / name)
            applied.append(name)
    except OSError:
        for name in reversed(applied):
            if (backup / name).exists():
                shutil.copy2(backup / name, source / name)
            else:
                (source / name).unlink()
        raise
print('组件已同步，原文件保存在 ' + str(backup))
PY
