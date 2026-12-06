import Foundation
import Network

/// 全部样本均在内存中生成。只构造会话配置，不建立连接，也不启动应用、守护或诊断进程。
@main
struct NetworkDiagnosticsTests {
    @MainActor static func main() throws {
        var checks = 0
        func verify(_ condition: @autoclosure () -> Bool, _ name: String) {
            precondition(condition(), name)
            checks += 1
        }

        let v4 = "8.8.4.4"
        let v6 = "2606:4700:4700::1111"
        verify(PublicIP.canonical(v4) == v4, "识别 IPv4")
        verify(PublicIP.canonical(" 2606:4700:4700:0:0:0:0:1111 ") == v6, "归一化 IPv6")
        verify(PublicIP.canonical("127.0.0.1") == nil, "拒绝环回地址")
        verify(PublicIP.canonical("2001:db8::1") == nil, "拒绝文档地址")
        verify(PublicIP.reverseName(v6)?.hasSuffix(".ip6.arpa") == true, "IPv6 反查格式")

        func routeJSON(_ age: Double, key: String = "样本链", echo: String = v4, latency: Double = 0.2) throws -> Data {
            let json: [String: Any] = ["ip": v4, "node": "测试节点", "port": 1234, "device": "示例设备", "socket": "示例套接字",
                                       "route_key": key, "checked_at": 1000 - age, "hosts": ["ipwho.is"],
                                       "claude": ["ip": echo, "country": "US", "elapsed": latency]]
            return try JSONSerialization.data(withJSONObject: json)
        }
        let now = Date(timeIntervalSince1970: 1000)
        let active = try routeJSON(1)
        let changed = try routeJSON(1, key: "其他链")
        let old = try routeJSON(91)
        let future = try routeJSON(-1)
        let invalidEcho = try routeJSON(1, echo: "未知地址")
        let differentEcho = try routeJSON(1, echo: "8.8.8.8")
        let badTime = try routeJSON(1, latency: -1)
        let slow = try routeJSON(1, latency: 3)
        let route = Net.decodeRoute(active, at: now)!
        verify(!route.matches(Net.decodeRoute(changed, at: now)!), "同名节点切换链路必须作废")
        verify(Net.decodeRoute(old, at: now) == nil, "拒绝过期回显")
        verify(Net.decodeRoute(future, at: now) == nil, "拒绝未来回显")
        verify(EnvModel.claudeRow(route).status == .ok, "一致的有效 Claude 回显")
        let invalid = try JSONDecoder().decode(ProtectedRoute.self, from: invalidEcho)
        let different = try JSONDecoder().decode(ProtectedRoute.self, from: differentEcho)
        verify(EnvModel.claudeRow(invalid).status == .warn && Net.decodeRoute(invalidEcho, at: now) == nil, "无有效回显地址")
        verify(EnvModel.claudeRow(different).status == .bad && Net.decodeRoute(differentEcho, at: now) == nil, "同地区不同出口仍告警")
        verify(EnvModel.claudeRow(Net.decodeRoute(badTime, at: now)!).status == .warn, "坏延时不能显示顺畅")
        verify(EnvModel.claudeRow(Net.decodeRoute(slow, at: now)!).status == .bad, "严重延迟的状态不会被地区信息降级")
        var rejected = GuardSnapshot()
        rejected.engineVersion = Guard.engineVersion
        rejected.engineInstance = "离线样本"
        rejected.engineAlive = true
        rejected.heartbeatAt = Date()
        rejected.sampleTime = Date()
        rejected.sampleKind = "ok"
        rejected.points = [GuardPoint(host: "claude.ai", ip: nil, error: "HTTP 403", lastValidAt: nil)]
        verify(EnvModel.unconfirmedClaude(rejected).text.contains("端点拒绝"), "区分回显端点拒绝和账号状态")
        rejected.paused = true
        verify(EnvModel.unconfirmedClaude(rejected).text.contains("已暂停"), "暂停时旧错误不是新结果")
        verify(Net.allowed(URL(string: "https://ipwho.is/")!), "允许 HTTPS 诊断域")
        verify(!Net.allowed(URL(string: "http://ipwho.is/")!), "拒绝明文访问")
        verify(!Net.allowed(URL(string: "https://claude.ai/")!), "面板不会发出 AI 请求")
        verify(!Net.allowed(URL(string: "https://edns.ip-api.com.example.invalid/")!), "拒绝未知跳转域")
        let cfg = try Net.configuration(port: 1234, timeout: 1)
        verify(cfg.proxyConfigurations.count == 1 && !cfg.proxyConfigurations[0].allowFailover, "代理断开时禁止自动直连")

        let transaction = [UInt8](0..<12)
        let header: [UInt8] = [1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42] + transaction
        let ordinary: [UInt8] = [0, 1, 0, 8, 0, 1, 0, 1, 8, 8, 4, 4]
        if case .mapped(let found) = STUNProbe.decode(header + ordinary, transaction: transaction) {
            verify(found == v4, "解析正常 STUN 映射")
        } else { preconditionFailure("有效回包被作废") }
        verify(STUNProbe.decode(header + ordinary, transaction: Array(transaction.reversed())) == nil, "不接受其他事务的回包")
        verify(STUNProbe.decode(Array((header + ordinary).dropLast()), transaction: transaction) == nil, "截断结果保留未知")
        verify(STUNOutcome(total: 2).row(approvedIP: v4).status == .warn, "全部超时保持未核实")
        verify(STUNOutcome(responded: 1, total: 2).row(approvedIP: v4).status == .warn, "应答无可用映射不能证明阻断")
        verify(STUNOutcome(addresses: [v4], responded: 2, mappedCount: 2, total: 2).row(approvedIP: v4).status == .ok, "认可出口的映射")
        verify(STUNOutcome(addresses: [v4], responded: 1, mappedCount: 1, total: 2).row(approvedIP: v4).status == .warn, "单个已认可映射不覆盖其他站点")
        verify(STUNOutcome(addresses: [v4, "8.8.8.8"], responded: 2, mappedCount: 2, total: 2).row(approvedIP: v4).status == .bad, "采纳所有映射结果")
        func rule(_ payload: String, _ target: String = "REJECT", _ disabled: Bool = false) -> [String: Any] {
            ["type": "AND", "payload": payload, "proxy": target, "extra": ["disabled": disabled]]
        }
        let first = rule("((Network,udp) && (DstPort,3478))")
        let second = rule("((DstPort,19302) && (Network,UDP))", "REJECT-DROP")
        verify(STUNProbe.portsRejected(in: [first, second]), "按当前运行规则语法覆盖两个探测端口")
        verify(!STUNProbe.portsRejected(in: [first]), "只拒绝一个端口不能通过")
        verify(!STUNProbe.portsRejected(in: [rule("((Network,udp) && (DstPort,3478))", "DIRECT"), first, second]), "更早直连优先")
        verify(!STUNProbe.portsRejected(in: [rule("((Network,udp) && (DstPort,3478))", "REJECT", true), second]), "停用的拒绝规则不计")
        verify(!STUNProbe.portsRejected(in: [["type": "RuleSet", "payload": "未知", "proxy": "DIRECT"], first, second]), "无法排除的前置规则保持待核")
        verify(STUNOutcome.idle(portsRejected: true).status == .ok && STUNOutcome.idle(portsRejected: true).text.contains("浏览器未测"), "自动检查显示规则核实范围")
        let timedOut = STUNOutcome(total: 2, unanswered: 2, unansweredOnTunnel: 2)
        verify(timedOut.row(approvedIP: v4, portsRejected: true).status == .ok, "两次发送均在保护路由上无应答且规则明确拒绝")
        verify(timedOut.row(approvedIP: v4).status == .warn, "只有超时不报安全")
        verify(STUNOutcome(total: 2, unanswered: 2, unansweredOnTunnel: 1).row(approvedIP: v4, portsRejected: true).status == .warn, "有一路绕开隧道时不报已拦截")
        verify(STUNOutcome(total: 2).row(approvedIP: v4, portsRejected: true).status == .warn, "DNS、套接字或解码失败不能充作拦截")
        verify(STUNOutcome(addresses: ["8.8.8.8"], responded: 1, mappedCount: 1, total: 2).row(approvedIP: v4, portsRejected: true).status == .bad, "其他地址的实测证据优先于规则")

        verify(EnvModel.ipv6Row(inventory: nil, echo: .unavailable, approved: v4).status == .warn, "枚举失败不能变成没有 IPv6")
        verify(EnvModel.ipv6Row(inventory: IPv6Inventory(), echo: .address(v6), approved: v4).status == .warn, "双栈需要独立的 IPv6 基准")
        verify(EnvModel.ipv6Row(inventory: IPv6Inventory(approvedTunnel: 1), echo: .address(v6), approved: v6).status == .ok, "IPv6 实测与同族基准匹配")
        let noV6 = IPv6Inventory(publicPath: .unavailable)
        let localClean = EnvModel.ipv6Row(inventory: noV6, echo: .unavailable, approved: v4)
        verify(localClean.status == .ok && localClean.text.contains("本机无公网") && localClean.text.contains("代理未取得回显"), "本地无路径与远端无回显分别呈现")
        verify(EnvModel.ipv6Row(inventory: noV6, echo: .notTested, approved: "").text.contains("代理端未测"), "未发起远端检查须保留范围")
        verify(EnvModel.ipv6Row(inventory: noV6, echo: .invalid, approved: v4).status == .warn, "无效回包仍提示")
        verify(EnvModel.ipv6Row(inventory: noV6, echo: .unavailable, approved: v6).status == .warn, "认可 IPv6 时必须复核远端")
        verify(EnvModel.ipv6Row(inventory: IPv6Inventory(uniqueLocal: 1, publicPath: .unavailable), echo: .unavailable, approved: v4).status == .warn, "唯一本地地址可能经翻译出站")
        verify(EnvModel.ipv6Row(inventory: IPv6Inventory(publicPath: .available), echo: .unavailable, approved: v4).status == .warn, "有路由时不推断无公网路径")
        verify(EnvModel.ipv6Row(inventory: IPv6Inventory(), echo: .unavailable, approved: v4).status == .warn, "路由查询异常不报正常")
        verify(EnvModel.ipv6Row(inventory: nil, echo: .address(v6), approved: "2606:4700:4700::1001").status == .bad, "枚举失败也保留真实 IPv6 出口差异")
        verify(EnvModel.dnsRow(DNSExit(), comparedCountry: "US").status == .warn, "没有 DNS 数据")
        verify(EnvModel.dnsRow(DNSExit(ip: v4, cc: "DE"), comparedCountry: "US").text.contains("异国"), "DNS 只报告地区观测")

        func zen(_ address: String) -> EnvModel.ZenResult {
            EnvModel.zenResult(["Status": 0, "Answer": [["type": 1, "data": address]]], resolverVerified: true)
        }
        verify(zen("127.255.255.254") == .unknown, "拒绝查询的响应不能算滥用")
        verify(zen("127.0.0.10") == .policy, "邮件策略单独显示")
        verify(zen("127.0.0.2") == .listed, "真实名单记录")
        verify(EnvModel.zenResult(["Status": 3], resolverVerified: false) == .unknown, "未验证解析器的阴性保持未知")
        verify(EnvModel.zenResult(["Status": 3], resolverVerified: true) == .clear, "有阳性对照的阴性")
        let unknown = (0..<6).map { PurityFlag(name: String($0), verdict: .unknown) }
        let clean = (0..<6).map { PurityFlag(name: String($0), verdict: .no) }
        verify(EnvModel.rating(unknown, trust: nil).0 == -1, "无覆盖不能打满分")
        verify(EnvModel.rating(unknown, trust: 100).0 == -1, "缺少分项也要公开未核实")
        verify(EnvModel.rating(clean, trust: 81).0 == 81, "准确对象和充分字段保留上游分数")
        let fast = "Net.Coffee Claude 页", full = "Net.Coffee 评分页"
        var snapshot: [String: Any] = ["ip": "8.8.4.19", "cidr": "8.8.4.0/24", "trust_score": 81,
                                      "is_abuser": false, "is_datacenter": true, "is_crawler": false]
        let neighbor = CoffeeRisk(snapshot, requested: v4, source: fast)
        verify(neighbor?.scope == .network(24) && neighbor?.trust == 81, "保留明确的同段参考及分数")
        verify(Reputation.addressSource(neighbor) == nil, "同段标记不会进入当前地址结论")
        verify(RiskScope.validated(requested: v4, returned: "8.8.8.8", cidr: "8.8.4.0/24") == nil, "拒绝网段外的响应地址")
        verify(RiskScope.validated(requested: "1.1.1.1", returned: v4, cidr: "8.8.4.0/24") == nil, "查询地址也必须位于网段中")
        verify(RiskScope.validated(requested: v4, returned: "8.8.4.19", cidr: nil) == nil, "缺少明确范围不能猜测同段")
        verify(RiskScope.validated(requested: v4, returned: "8.8.4.19", cidr: "8.8.4.99/24") == nil, "拒绝带主机位的网段说明")
        verify(RiskScope.validated(requested: v6, returned: "2606:4700:4700::2001", cidr: "2606:4700:4700::/64") == .network(64), "支持 IPv6 网段")
        verify(RiskScope.validated(requested: v6, returned: v4, cidr: "0.0.0.0/0") == nil, "地址族不同不能作参考")
        verify(RiskScope.validated(requested: v4, returned: "8.8.4.9", cidr: "8.8.4.0/28") == .network(28), "支持非字节对齐的网段")
        verify(RiskScope.validated(requested: v4, returned: "8.8.4.19", cidr: "8.8.4.0/28") == nil, "网段边界不可越过")
        snapshot["ip"] = v4
        snapshot["trust_score"] = true
        snapshot["is_crawler"] = 0
        let sparse = CoffeeRisk(snapshot, requested: v4, source: fast)!
        verify(sparse.trust == nil && sparse.flags[.abuse] == false, "分数错误仍保留合法单项")
        verify(sparse.flags[.crawler] == nil && sparse.flags[.vpn] == nil && !sparse.completeAddress, "缺项和数字都不能充当布尔值")
        snapshot["trust_score"] = 81
        for k in RiskItem.allCases { snapshot[k.coffeeKey] = false }
        snapshot["is_datacenter"] = true
        let complete = CoffeeRisk(snapshot, requested: v4, source: full)!
        verify(complete.completeAddress && complete.trust == 81, "评分页返回本 IP 和六项明确标记")
        verify(CoffeeRisk(["error": "暂不可用", "ip": v4, "is_abuser": false], requested: v4, source: full) == nil, "错误回包不作结论")
        func proxy(_ ip: String, _ data: [String: Any], requested: String = "8.8.4.4", status: String = "ok") -> ProxyRisk? {
            ProxyRisk(["status": status, ip: data], requested: requested)
        }
        var record: [String: Any] = ["detections": ["scraper": false, "hosting": false, "risk": 99, "compromised": true] as [String: Any], "attack_history": NSNull()]
        let pc = proxy(v4, record)!
        verify(pc.flags[.crawler] == false && pc.flags[.hosting] == false, "按当前地址读取抓取与机房字段")
        verify(pc.flags[.abuse] == nil, "高风险、设备被滥用标签和空历史不能作为滥用证据")
        record["attack_history"] = ["login_attempt": 2]
        verify(proxy(v4, record)?.flags[.abuse] == true, "服务报告明确的攻击次数")
        record["attack_history"] = ["login_attempt": 0]
        verify(proxy(v4, record)?.flags[.abuse] == false, "有明确计数且全零才表示此库未记录")
        record["attack_history"] = ["login_attempt": false]
        verify(proxy(v4, record)?.flags[.abuse] == nil, "有误的计数保留未知")
        verify(proxy("8.8.8.8", record) == nil && proxy(v4, record, status: "denied") == nil, "错误对象或拒绝响应不能参与判定")
        verify(proxy(v4, record, status: "warning") != nil, "服务附带提醒时只采纳仍然有效的逐 IP 字段")
        verify(proxy("2606:4700:4700:0:0:0:0:1111", record, requested: v6) != nil, "逐地址数据库接受等价 IPv6 拼写")
        let sources = [Reputation.addressSource(complete)!, RiskObservation(source: "ProxyCheck", flags: pc.flags)]
        let hosting = Reputation.flag(.hosting, from: sources, missing: "缺少机房资料")
        verify(hosting.verdict == .mixed && hosting.evidence.contains(full) && hosting.evidence.contains("ProxyCheck"), "机房分歧保留两边的证据")
        verify(Reputation.flag(.crawler, from: sources, missing: "").verdict == .no, "两个来源都未标记机器人")
        verify(Reputation.flag(.abuse, from: sources, missing: "").verdict == .no, "当前地址的明确滥用标记可补齐空历史")
        verify(Reputation.flag(.abuse, from: [RiskObservation(source: "ProxyCheck", flags: pc.flags)], missing: "未返回攻击历史").verdict == .unknown, "只有空历史时仍然未核实")
        verify(EnvModel.rating(Array(clean.prefix(5)) + [hosting], trust: 81).0 == -1, "网站分数不得替分歧项背书")
        let partial = [Reputation.addressSource(sparse)!, RiskObservation(source: "ProxyCheck", flags: pc.flags)]
        verify(Reputation.flag(.crawler, from: partial, missing: "").verdict == .no, "部分可用的首选来源能由其他逐地址证据补齐")
        var stable = GuardSnapshot()
        let stamp = Date()
        stable.loaded = true
        stable.status = "stable"
        stable.engineVersion = Guard.engineVersion
        stable.engineInstance = "面板测试"
        stable.engineAlive = true
        stable.heartbeatAt = stamp
        stable.sampleTime = stamp
        stable.lastValidAt = stamp
        stable.checkedAt = stamp
        stable.sampleKind = "ok"
        stable.completeCoverage = true
        stable.currentIP = v4
        stable.baselineIP = v4
        stable.requiredHosts = ["api.anthropic.com", "claude.ai", "platform.claude.com", "api.openai.com"]
        stable.points = stable.requiredHosts.map { GuardPoint(host: $0, ip: v4, error: nil, lastValidAt: stamp) }
        let allOK = ["DNS", "WebRTC", "IPv6", "Claude", "Clash"].map { CheckRow(title: $0, text: "正常", status: .ok) }
        var rows = allOK
        rows[1] = .untestedUDP
        rows[2] = EnvModel.ipv6Row(inventory: IPv6Inventory(), echo: .unavailable, approved: v4)
        let disputed = Array(clean.prefix(5)) + [hosting]
        func panelTitle(_ g: GuardSnapshot, _ flags: [PurityFlag], _ rows: [CheckRow],
                    ip: String = "8.8.4.4", at: Date? = Date(), critical: Bool = false, summary: String = "") -> PanelHeadline {
            PanelHeadline.current(guard: g, exitIP: ip, lastCheck: at, flags: flags, checks: rows, critical: critical, ipSummary: summary)
        }
        let observed = panelTitle(stable, disputed, rows)
        var verifiedRows = rows
        verifiedRows[1] = timedOut.row(approvedIP: v4, portsRejected: true)
        verifiedRows[2] = localClean
        verify(panelTitle(stable, disputed, verifiedRows).note == "机房分歧", "两项结果更新后只移除对应的头部待核")
        verify(observed.kind == .stable && observed.title == "AI 出口稳定", "四站稳定时头部说明守护结论")
        verify(observed.note == "机房分歧 · 本机 UDP 未测 · IPv6 出口待核", "列出截图中三个独立原因")
        verify(panelTitle(stable, clean, allOK).note.isEmpty, "全部已核实时没有待核说明")
        verify(panelTitle(stable, disputed, rows, critical: true).kind == .alert, "严重环境异常优先于稳定标题")
        verify(panelTitle(stable, disputed, rows, ip: "1.1.1.1").note.contains("当前出口"), "其他出口的部分资料不能沿用")
        verify(panelTitle(stable, clean, allOK, at: Date(timeIntervalSinceNow: -500)).note.contains("待更新"), "过期体检只提示更新")
        verify(panelTitle(stable, [], [], at: nil).note.contains("首次"), "守护先就绪时显示等待体检")
        verify(panelTitle(stable, clean, allOK, ip: "—").note.contains("线路"), "体检线路尚未通过时保留原因")
        let loading = [CheckRow(title: "DNS", text: "检测中…", status: .loading)]
        verify(panelTitle(stable, disputed, loading).note == "网络体检中", "刷新期间不沿用旧分歧")
        var guardState = stable
        guardState.completeCoverage = false
        verify(panelTitle(guardState, clean, allOK).kind == .pending, "四站缺样不能宣称稳定")
        guardState = stable
        guardState.quarantine = true
        verify(panelTitle(guardState, clean, allOK).kind == .alert, "真实守护告警优先")
        guardState = stable
        guardState.paused = true
        verify(panelTitle(guardState, disputed, rows).kind == .paused, "暂停时优先显示暂停")
        verify(CheckRow.untestedUDP.id == rows[1].id, "刷新体检信息不会替换 UDP 行身份")
        let winter = Date(timeIntervalSince1970: 1_705_320_000)
        let summer = Date(timeIntervalSince1970: 1_721_044_800)
        verify(TZStore.statusName(for: "America/Los_Angeles", at: winter) == "洛杉矶 UTC−8", "出口冬季偏移")
        verify(TZStore.statusName(for: "America/Los_Angeles", at: summer) == "洛杉矶 UTC−7", "出口夏季偏移")
        verify(TZStore.statusName(for: "Asia/Kathmandu", at: winter).hasSuffix("UTC+5:45"), "保留四十五分钟偏移")
        verify(TZStore.statusName(for: "America/St_Johns", at: winter).hasSuffix("UTC−3:30"), "保留负半小时时区")
        verify(TZStore.statusName(for: "Etc/GMT+5", at: winter) == "UTC−5", "固定偏移不重复显示相反符号的别名")
        verify(TZStore.statusName(for: "Etc/UTC", at: winter) == "UTC", "零偏移")
        verify(TZStore.statusName(for: "无效时区", at: winter) == "时区待核", "无效标识不回落到系统时区")
        let model = EnvModel(skipRefresh: true)
        verify(TZStore.validSystemZone("Europe/Paris") && TZStore.validSystemZone("Etc/GMT+5"), "支持迁移后的系统时区")
        verify(!TZStore.validSystemZone("未配置的时区"), "未知时区不会交给系统修改")
        // 命令行测试有独立偏好域，没有原始记录时恢复操作必须停在本地。
        let preferences = UserDefaults.standard
        let savedZone = preferences.object(forKey: "originalTZ")
        preferences.removeObject(forKey: "originalTZ")
        defer { preferences.set(savedZone, forKey: "originalTZ") }
        verify(!model.canRestoreTimeZone, "新用户尚无可以恢复的时区")
        model.restoreTimeZone()
        verify(model.tzError != nil && !model.canRestoreTimeZone, "不指定某个地区作为新用户的原始时区")
        model.now = winter
        model.ipTZ = "America/Los_Angeles"
        model.systemTZ = "Asia/Shanghai"
        model.selectedCity = TZStore.city(forTimeZone: "Asia/Tokyo")
        model.score = -1
        model.websiteRating = complete
        model.header = panelTitle(stable, disputed, rows, summary: model.ipSummary)
        verify(model.headline == "洛杉矶 UTC−8 · 81分 · AI 出口稳定", "头部用出口时区、逐 IP 网站分与状态")
        verify(model.menuBarText == "洛杉矶 UTC−8 · 81分 · 出口稳定", "待核项不遮掉菜单栏的时区和分数")
        let previousPrivacy = DisplayPrivacy.enabled
        defer { DisplayPrivacy.enabled = previousPrivacy }
        if !model.hidesSensitiveInfo { model.toggleDisplayPrivacy() }
        let mask = "〔已隐藏〕"
        verify(model.headline == "洛杉矶 UTC−8 · 81分 · AI 出口稳定" && model.menuBarText == "洛杉矶 UTC−8 · 81分 · 出口稳定",
               "隐藏地址时保留头部和菜单栏的城市、时区与评分")
        verify(EnvModel(skipRefresh: true).hidesSensitiveInfo, "重新打开界面沿用遮罩开关")
        for address in ["203.0.113.42", "192.168.1.1", "127.0.0.1", "0.0.0.0", "255.255.255.255",
                        "::", "::1", "2001:db8::", "2001:db8:0:1::2", "2001:db8:1:2:3:4:5:6",
                        "2001:db8:1:2:3:4:5::", "::ffff:192.0.2.7", "2001:db8:1:2:3:4:192.0.2.7",
                        "::1111:2222:3333:4444:5555:6666:7777", "FE80::ABCD"] {
            verify(DisplayPrivacy.text(address) == mask, "完整遮住地址 " + address)
        }
        verify(DisplayPrivacy.text("节点 SEA-[2001:db8::1]:443 · 203.0.113.42/24") == "节点 SEA-[" + mask + "]:443 · " + mask + "/24",
               "仅遮地址，保留节点标签、端口与前缀长度")
        verify(DisplayPrivacy.text("fe80::1%en0 · UTC−8 · 12:34:56 · AS64496") == mask + "%en0 · UTC−8 · 12:34:56 · AS64496",
               "保留接口、时区、时间和自治系统")
        verify(DisplayPrivacy.text("解析器 198.51.100.53 · 美国 · Google · 同国") == "解析器 " + mask + " · 美国 · Google · 同国",
               "DNS 行保留地区、服务商与比较结论")
        verify(DisplayPrivacy.text("DNS server: https://dns.sample.example/query · api.openai.com") == "DNS server: https://" + mask + "/query · api.openai.com",
               "遮住 DNS 主机名，保留普通站点")
        verify(DisplayPrivacy.text("PTR 单元.EXAMPLE · Node SEA", dnsNames: ["单元.example"]) == "PTR " + mask + " · Node SEA",
               "对已知 DNS 数据按值遮盖")
        verify(DisplayPrivacy.text("42.113.0.203.in-addr.arpa") == mask, "反查名整体遮盖")
        verify(DisplayPrivacy.text("版本 1.18.4 · API 429 · 5/6 · Google LLC") == "版本 1.18.4 · API 429 · 5/6 · Google LLC",
               "普通版本、计数、错误码和供应商原样显示")
        model.toggleDisplayPrivacy()
        verify(!EnvModel(skipRefresh: true).hidesSensitiveInfo && DisplayPrivacy.text("203.0.113.42") == "203.0.113.42",
               "再次点击恢复原文并保存选择")
        model.header = panelTitle(stable, clean, allOK, summary: model.ipSummary)
        verify(model.menuBarText.hasSuffix("81分 · 出口稳定"), "五项体检全部完成时仍有稳定状态")
        model.websiteRating = neighbor
        verify(model.ipSummary.hasSuffix("网段参考81分"), "邻居的网段评分始终标明范围")
        model.websiteRating = nil
        model.score = 0
        verify(model.ipSummary.hasSuffix("估算0分"), "保留有效零分并标明本机估算")
        model.score = -1
        verify(model.ipSummary.hasSuffix("未评分"), "缺失数据不作为零分")
        model.header = panelTitle(stable, clean, allOK, ip: "1.1.1.1", summary: "旧时区 · 99分")
        verify(model.menuBarText == "时区待核 · 未评分 · 出口稳定", "切换 IP 后不沿用上一地址的资料")
        model.header = panelTitle(stable, clean, allOK, at: Date(timeIntervalSinceNow: -500), summary: "旧时区 · 99分")
        verify(!model.headline.contains("99分"), "过期资料从头部移除")
        model.header = panelTitle(guardState, clean, allOK, summary: "此前状态")
        verify(model.menuBarText == "已暂停", "暂停状态保持可见")
        model.header = panelTitle(stable, clean, rows, critical: true, summary: "此前状态")
        verify(model.menuBarText == "告警" && model.headline == "环境需要处理", "告警优先显示")
        print("网络体检离线校验通过，共 \(checks) 项")
    }
}
