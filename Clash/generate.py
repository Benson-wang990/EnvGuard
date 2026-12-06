"""将通用分流标准与用户在本机选择的节点名合并，生成 Clash Verge 订阅扩展。"""
import argparse
import json
import os
from pathlib import Path
import re
import tempfile

HERE = Path(__file__).resolve().parent
TYPES = ['ss', 'ssr', 'trojan', 'vmess', 'vless', 'hysteria', 'hysteria2', 'tuic', 'wireguard', 'socks5', 'http', 'snell', 'ssh', 'anytls', 'mieru']
RESERVED = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'GLOBAL', 'COMPATIBLE', '🛡️ AI保护', '环境通·GOOGLE', '环境通·通用', '环境通·广告', '环境通·直连', '环境通·默认'}


def render(ai, google=(), general=()):
    choices = {'ai': [ai], 'google': list(google) or [ai], 'general': list(general) or [ai]}
    for names in choices.values():
        if len(set(names)) != len(names) or any(not n.strip() or n.upper() in RESERVED or
                                                any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in n) for n in names):
            raise ValueError('请填写订阅中的独立节点全名，每组内不能重名或使用内置策略名。')
    values = {'POLICY': json.loads((HERE / 'policy.json').read_text()), 'CHOICES': choices, 'TYPES': TYPES}
    return re.sub(r'__ENVGUARD_(POLICY|CHOICES|TYPES)__',
                  lambda m: json.dumps(values[m[1]], ensure_ascii=True, separators=(',', ':')),
                  (HERE / 'profile.template.js').read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ai', required=True, help='AI 保护组的一个独立节点全名')
    parser.add_argument('--google', action='append', default=[], help='Google 节点，可重复指定，默认沿用 AI 节点')
    parser.add_argument('--general', action='append', default=[], help='通用节点，可重复指定，默认沿用 AI 节点')
    args = parser.parse_args()
    try:
        text = render(args.ai, args.google, args.general)
    except ValueError as exc:
        parser.error(str(exc))
    path = HERE.parent / 'dist' / 'envguard-profile.js'
    path.parent.mkdir(exist_ok=True)
    # 临时文件仅本用户可读，同目录替换可避免留下写了一半的脚本。
    fd, temporary = tempfile.mkstemp(prefix='.profile-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    print('已生成本地订阅扩展：' + str(path))


if __name__ == '__main__':
    main()
