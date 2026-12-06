# 环境通 EnvGuard

环境通是配合 Clash Verge Rev 使用的 macOS 菜单栏应用。它观察四个 AI 服务实际看到的公网出口，并与用户认可的 IP 比对。点菜单栏盾牌可以查看出口时区、信誉评分、DNS、WebRTC、IPv6 和各站观测，也可以用眼睛按钮遮住 IP 和 DNS 地址。

源码版本 **1.0.8（构建 9）**，守护引擎 **1.0.3**。支持 macOS 14 及以上。默认构建同时包含 Apple 芯片和 Intel 两种架构。

## 在另一台 Mac 上安装

从 [GitHub Releases](https://github.com/Benson-wang990/EnvGuard/releases) 下载 `EnvGuard-1.0.8-macOS-universal.dmg`。Apple 芯片和 Intel Mac 使用同一份镜像。双击 DMG，把「环境通」拖入旁边的「Applications」，然后推出磁盘镜像。

首次启动前，先在 Clash Verge Rev 中导入自己的订阅，启用规则模式与 TUN，并保存正在运行的 AI 工作。守护使用 Apple 命令行工具提供的 Python 3。新机在终端运行 `/usr/bin/python3 --version`，如果系统提示安装开发者工具，请完成安装后继续。

在终端运行下列预检。看到「四站分流已核实」后，从「应用程序」打开环境通，在「AI 保护」里确认首次出口基准。固定体检线路或设置自启时，同一条命令的最后一个参数可以换为 `diagnostics on` 或 `autostart on`。

```bash
/Applications/环境通.app/Contents/Resources/envguard doctor
```

本版采用本地临时签名，未经过 Apple 公证。可将 Release 中的 `.dmg.sha256` 与 DMG 下载到同一目录，运行 `shasum -a 256 -c EnvGuard-1.0.8-macOS-universal.dmg.sha256` 核对下载内容。有关首次打开时的系统提示，请参阅 [Apple 的说明](https://support.apple.com/zh-cn/102445)。

## 从源码构建或升级

1. 安装 Xcode 命令行工具，可在终端运行 `xcode-select --install`。项目使用系统的 Swift、Python 3、Ruby 和 macOS 框架，无需安装第三方 Python 包。
2. 安装 Clash Verge Rev，导入自己的订阅，选择**规则模式**并开启 **TUN**。将 Claude 的三个站点分配给同一个手动选择组，组内选中实际代理节点。OpenAI 的路径也要能确定到具体节点。需要现成规则时，可使用下方的可选模板。
3. 在源码目录执行以下命令。第一条只检查本机控制接口、路由、TUN 和代理监听。看到“四站分流已核实”再继续。

```bash
./envguard.sh doctor
./build.sh
./install.sh --no-start
```

4. 新机首次启用前，先保存正在运行的 AI 工作。环境通启动后即开始核验。如果代理路径不安全、站点出口冲突或持续缺测，守护可以关闭已识别的本用户 AI 应用及命令行进程。需要附加体检固定走 AI 节点时，启用专用入口，再启动菜单栏应用。

```bash
~/.local/bin/envguard diagnostics on
~/.local/bin/envguard start
```

5. 展开「AI 保护」，等四站连续两轮回显同一公网 IP。核对确实为预期出口，再点「确认首次基准」。后续换机场或节点时按同样流程确认新的基准。需要登录自启和看门狗时，运行 `~/.local/bin/envguard autostart on`。

构建产物位于 `dist/环境通.app`。`./build.sh --native` 可只构建本机架构。`./install.sh --no-start` 适合首次安装。已有版本使用 `./install.sh` 升级，安装器会核对应用与正在运行的引擎，保留已有状态与备份。`./install.sh --login` 同时设置自启。安装器优先沿用现有位置，新机使用可写的系统或用户应用目录。

## 可选的 Clash 分流模板

已有符合要求的 Clash 分流时，可以直接使用环境通。需要复刻整套分流时，运行本地生成器，将下列示例名改成新订阅中的**独立节点全名**。

```bash
/usr/bin/python3 -B Clash/generate.py \
  --ai '示例 AI 节点' --google '示例 Google 节点' --general '示例通用节点'
```

在 Clash Verge 的订阅页找到**目标订阅自己的扩展脚本**，将 `dist/envguard-profile.js` 的内容复制进去。保留已有自定义脚本的备份，然后在准备好换线时启用该订阅。普通订阅更新会重新应用绑定的扩展。Google 和通用节点省略时沿用 AI 节点，也可重复传入 `--google` 或 `--general` 指定多个候选。[Clash Verge 扩展脚本说明](https://www.clashverge.dev/guide/script.html)

模板接管该订阅的整张规则表，另设本地 DNS、Fake-IP、STUN 端口防护及嗅探参数。规则按下表从上往下匹配，完整列表见 [Clash/policy.json](Clash/policy.json)。

| 顺序 | 用途 |
| --- | --- |
| 1–11 | 拒绝指定 STUN 目的端口的 UDP |
| 12–44 | Codex、OpenAI 和 Claude 相关域名与地址段走 AI 节点 |
| 45–89 | Google、Gemini 和 Antigravity 相关域名走 Google 组 |
| 90–121 | 其他指定工具及服务走通用组 |
| 122–126 | 广告、私有地址、国内域名、国内 IP 与其余流量 |

模板要求目标订阅在 `proxies` 中列出独立节点。节点消失、重名或变成链式代理后，对应组只使用尚有效的已选候选，全缺时拒绝流量。原始订阅若占用模板的保留组名，或使用与模板相反的 Fake-IP 筛选模式，扩展会拒绝该配置的流量。换线后重新运行 `doctor`，并从面板核对四站的真实回显。客户端单独启用的 DNS 覆盖可能改变最终生效的 DNS 设置。

## 各项结果怎样看

| 项目 | 范围 |
| --- | --- |
| AI 出口 | `api.anthropic.com`、`claude.ai`、`platform.claude.com`、`api.openai.com`。规则模式、实际隧道、代理监听、选中的节点及回显共同参与判断。宿主机默认约每 5 秒检查本地条件，建立基准后约每 15 秒采样出口。 |
| IP 信誉 | 汇总 Net.Coffee 和其他核实来源。分开标示本 IP 评分、网段参考及估算，逐项展示 VPN、代理、Tor、机器人、滥用和机房的证据与分歧。 |
| DNS、UDP、IPv6 | DNS 显示本次测试域观察到的解析器。面板自动核对本机路径，手动 UDP 检测需要先确认。浏览器的 WebRTC 候选需要在相应浏览器内检查。IPv6 分别显示本机路径和代理端回显。 |
| 专用体检入口 | 从本机 Clash 当前配置读取已确认的单节点，启动带认证的本地回环代理，仅允许九个体检域名及指定 DNS 测试子域通过 HTTPS 访问。开启后会在后台验证出口。仅有远程节点集合或链式节点的配置不适用这一入口。 |
| 时区与隐私 | 菜单栏按当前出口时区显示偏移与评分。切换系统时区需要 macOS 授权，恢复使用本机保存的原始记录。眼睛按钮只遮盖界面中的 IP 和 DNS，城市、运营商、评分及其他状态仍可见。 |

## 命令和本机数据

- `envguard doctor` 只读核对四站本地路径，可在启动守护前使用。`envguard status` 显示当前引擎和出口状态，其输出可能带有真实 IP。
- `envguard diagnostics on` 和 `envguard diagnostics off` 管理九域专用入口。`envguard autostart on` 管理登录项和看门狗。终端找不到 `envguard` 时，使用 `~/.local/bin/envguard`。
- 本机基准、采样、日志、专用代理口令与升级备份保存在当前账户的 `~/Library/Application Support/AIExitIPGuard/`。新机首次运行会建立自己的状态。
- 默认控制套接字按当前用户 UID 定位，守护会从生效规则识别手动保护组。需要显式指定组时，将准确的组名独占一行写入该数据目录的 `group.txt`。
- 本项目范围是环境通应用、看门狗、专用体检与可选分流模板。另行部署的系统级 PAC、`/etc/resolver` 和 PF 防火墙属于独立配置，需要在目标机器单独管理。

## 开发与验证

| 目录或入口 | 内容 |
| --- | --- |
| `Sources/` | SwiftUI 菜单栏、隐私显示、网络体检、系统时区、通知和引擎控制 |
| `Resources/` | 图标、四站监测、进程身份核验、看门狗、专用入口和升级交接 |
| `Tests/` | 离线观测、迁移、网络判定及独立测试面板 |
| `Clash/` | 可复用规则、订阅扩展模板和本地生成器 |
| `build.sh`、`install.sh`、`test.sh` | 构建、安装和测试入口 |

```bash
./build.sh
./test.sh
```

默认测试使用临时目录和示例数据。存在构建产物时，还会将签名后的应用复制到临时用户应用目录，验证首次安装。`./test.sh --panel` 单独运行原生菜单交互测试，需要已登录的图形会话。GitHub Actions 提供可手动运行的 Apple 芯片与 Intel 验证任务。[GitHub 托管的 macOS 运行环境](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

本地构建使用临时签名。源码库只收录项目输入，`dist/` 中的应用与绑定实际节点后的扩展、个人订阅和监测数据都属于本机产物。发布前可用 `git ls-files` 检查将进入仓库的文件。
