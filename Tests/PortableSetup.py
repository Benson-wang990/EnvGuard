"""用临时用户目录、示例节点和本机签名器核验源码包的迁移入口。"""
import contextlib
import io
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'Resources'), str(ROOT / 'Clash')]
import diagnostic_proxy
import generate
import monitor
import update_app


def test_local_checks(directory):
    core = directory / 'Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'
    core.parent.mkdir(parents=True)
    core.touch(mode=0o700)
    system_core = Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo')
    original = Path.is_file
    with patch.object(Path, 'home', return_value=directory), patch.object(Path, 'is_file', lambda path: path != system_core and original(path)):
        assert diagnostic_proxy.core_path() == core.resolve()
    data = directory / '新用户数据'
    routes = {'kind': 'ok', 'host_nodes': dict.fromkeys(monitor.REQUIRED_HOSTS, '示例')}
    with patch.object(monitor, 'DATA', data), patch.object(sys, 'argv', ['monitor.py', 'doctor']), \
            patch.object(monitor, 'quick_check', return_value=routes), contextlib.redirect_stdout(io.StringIO()):
        monitor.main()
        routes['host_nodes'].pop(monitor.EXTRA_HOSTS[0])
        try:
            monitor.main()
        except ValueError:
            pass
        else:
            raise AssertionError('缺少 OpenAI 路径时预检错误放行')
        assert not data.exists(), '只读预检不应写入数据目录'
    print('迁移预检通过：用户应用目录、四站完整性与零状态写入。')


def test_rules(directory):
    ai = '示例机场·AI'
    script = generate.render(ai, ['示例 Google'], ['示例通用'])
    # 使用纯 JavaScript 和本地假数据检查生成的扩展，不访问 Clash 或外网。
    program = r'''
function run() {
    var names = ["示例机场·AI", "示例 Google", "示例通用"];
    function config(list) {
        return {proxies: list.map(function(n) { return {name:n,type:"socks5",server:"127.0.0.1",port:12345}; }),rules:["MATCH,DIRECT"]};
    }
    var good = main(config(names), "样例");
    var missing = main(config(names.slice(1)), "样例");
    return JSON.stringify([good.rules,good["proxy-groups"].slice(0,3).map(function(g){return g.proxies;}),missing["proxy-groups"][0].proxies]);
}
'''
    file = directory / 'sample.js'
    file.write_text(script + program, encoding='utf-8')
    result = subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', str(file)], check=True,
                            capture_output=True, timeout=20)
    rules, groups, missing = json.loads(result.stdout)
    expected = json.loads((ROOT / 'Clash/policy.json').read_text())['rules']
    assert len(rules) == 126 and rules == expected
    assert groups == [[ai], ['示例 Google'], ['示例通用']] and missing == ['REJECT']
    try:
        generate.render('DIRECT')
    except ValueError:
        pass
    else:
        raise AssertionError('内置直连策略不应被列作 AI 节点')
    print('Clash 扩展通过：126 条规则、三路节点映射及缺失节点拒绝。')


def test_install(directory):
    source = ROOT / 'dist/环境通.app'
    if not source.is_dir():
        print('应用复制验收未执行。先运行 ./build.sh 可一并核验。')
        return
    account = directory / '独立用户 & 测试'
    dest = account / 'Applications/环境通.app'
    with patch.object(Path, 'home', return_value=account), patch.object(update_app, 'DATA', account / '测试数据'):
        result = update_app.install(source, dest)
        assert result.get('fresh_install') and dest.is_dir() and not (account / '测试数据').exists()
        link = directory / '间接安装目标.app'
        link.symlink_to(dest)
        try:
            update_app.install(source, link)
        except ValueError:
            pass
        else:
            raise AssertionError('安装器应拒绝符号链接目标')
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '--deep', '--all-architectures', str(dest)], check=True)
    info = plistlib.loads((dest / 'Contents/Info.plist').read_bytes())
    assert info['EnvGuardEngineVersion'] == monitor.ENGINE_VERSION
    for p in (ROOT / 'Resources').glob('*.py'):
        assert p.read_bytes() == (dest / 'Contents/Resources' / p.name).read_bytes()
    print('签名应用首次安装通过：临时用户目录中的整包、引擎版本及资源均已复核。')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='环境通迁移验收-') as tmp:
        folder = Path(tmp)
        test_local_checks(folder)
        test_rules(folder)
        test_install(folder)
