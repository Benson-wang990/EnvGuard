import Foundation
import SwiftUI
import Darwin

enum SpeedMode: String, CaseIterable, Identifiable {
    case residential = "静态家宽"
    case airport = "机场"
    case direct = "直达"
    var id: String { rawValue }
}

struct PanelHeadline: Equatable {
    enum Kind { case stable, pending, paused, alert }
    var title: String
    var kind: Kind
    var note = ""
    var ipSummary = ""

    func text(ending status: String) -> String {
        ipSummary.isEmpty ? status : ipSummary + " · " + status
    }

    static func current(guard g: GuardSnapshot, exitIP: String, lastCheck: Date?, flags: [PurityFlag],
                        checks: [CheckRow], critical: Bool, ipSummary: String) -> Self {
        let severity = g.severity
        if g.loaded && g.paused { return Self(title: g.statusText, kind: .paused) }
        if severity >= 3 { return Self(title: g.statusText, kind: .alert) }
        let fresh = (0...360).contains(GuardSnapshot.age(lastCheck))
        if critical && fresh && (g.sampleIP == nil || exitIP == g.sampleIP) {
            return Self(title: "环境需要处理", kind: .alert)
        }
        guard severity == 0 else { return Self(title: g.statusText, kind: .pending) }

        let note: String
        if checks.contains(where: { $0.status == .loading }) { note = "网络体检中" }
        else if lastCheck == nil { note = "等待首次网络体检" }
        else if !fresh { note = "网络体检结果待更新" }
        else if exitIP == "—" { note = "体检线路待核实" }
        else if exitIP != g.sampleIP { note = "等待当前出口的网络体检" }
        else {
            var reasons = flags.filter { $0.verdict == .mixed }.map { $0.name + "分歧" }
            let missing = flags.filter { $0.verdict == .unknown }
            if let only = missing.first, missing.count == 1 { reasons.append(only.name + "待核") }
            else if !missing.isEmpty { reasons.append("信誉 " + String(missing.count) + " 项待核") }
            if flags.count != RiskItem.allCases.count { reasons.append("信誉资料待补全") }
            reasons += checks.filter { $0.status == .warn }.map { $0.summary ?? ($0.title + "待核") }
            if checks.count != 5 { reasons.append("体检资料待补全") }
            note = reasons.joined(separator: " · ")
        }
        let sameIP = fresh && exitIP == g.sampleIP
        return Self(title: "AI 出口稳定", kind: .stable, note: note,
                    ipSummary: sameIP ? ipSummary : "时区待核 · 未评分")
    }
}

@MainActor
final class EnvModel: ObservableObject {
    @Published private(set) var hidesSensitiveInfo = DisplayPrivacy.enabled
    var dnsNames: [String] { checks.flatMap(\.dnsNames) + details.flatMap(\.dnsNames) }

    func toggleDisplayPrivacy() {
        let hidden = !hidesSensitiveInfo
        DisplayPrivacy.enabled = hidden
        hidesSensitiveInfo = hidden
        AlertWindow.shared.refreshAddressDisplay()
    }

    // 头部
    @Published var header = PanelHeadline(title: "检测中…", kind: .pending)
    var headline: String { header.text(ending: header.title) }
    var menuBarText: String {
        switch header.kind {
        case .stable: return header.text(ending: "出口稳定")
        case .alert: return "告警"
        case .paused: return "已暂停"
        case .pending: return "待核实"
        }
    }
    var headlineOK: Bool { header.kind == .stable }
    var headlineUnverified: Bool { header.kind == .pending }
    var headlinePaused: Bool { header.kind == .paused }
    @Published var exitIP = "—"
    @Published var headCity = "—"
    @Published var refreshing = false

    // IP 与纯净度
    @Published var score = -1
    @Published var scoreLabel = "—"
    @Published var websiteRating: CoffeeRisk?
    var websiteScore: Int? { websiteRating?.trust }
    var websiteScoreLabel: String {
        guard let rating = websiteRating, rating.trust != nil else { return "" }
        switch rating.scope {
        case .address: return rating.source + " · 本 IP"
        case .network(let prefix): return "Net.Coffee · /" + String(prefix) + " 网段参考"
        }
    }
    var ipSummary: String {
        let points: String
        if let rating = websiteRating, let value = rating.trust {
            switch rating.scope {
            case .address: points = String(value) + "分"
            case .network: points = "网段参考" + String(value) + "分"
            }
        } else {
            points = score < 0 ? "未评分" : "估算" + String(score) + "分"
        }
        return TZStore.statusName(for: ipTZ, at: now) + " · " + points
    }
    var displayedScore: Int { websiteScore ?? score }
    var displayedScoreLabel: String { websiteScore == nil ? scoreLabel : websiteScoreLabel }
    @Published var residential = false
    @Published var placeLine = "—"
    @Published var ispLine = "—"
    @Published var asnLine = ""
    @Published var flags: [PurityFlag] = []
    @Published var checks: [CheckRow] = []
    @Published var details: [DetailRow] = []
    @Published var showDetails = false

    // 时区
    @Published var systemTZ = TZStore.current()
    @Published var ipTZ = ""
    @Published var selectedCity: CityTZ = TZStore.city(forTimeZone: TZStore.current())
    /// 出口 IP 所在时区若不在预设列表里，就现造一个追加到按钮末尾，方便一键切换
    @Published var ipCity: CityTZ?
    @Published var autoTZ = false
    @Published var locked = false
    @Published var tzError: String?
    @Published var now = Date()

    // 测速
    @Published var speedMode: SpeedMode = .residential
    @Published var speedRunning = false
    @Published var speedProgress: Double = 0
    @Published var speedMbps: Double = 0
    @Published var speedText = ""
    @Published var speedLatency = -1

    // AI 保护监控
    @Published var guardSnapshot = GuardSnapshot()
    @Published var guardTargets: Int?
    @Published var guardBusy = false
    /// 暂停/恢复失败时的可见提示（原来失败是静默吞掉的）
    @Published var guardError: String?
    @Published var notifyText = "—"
    @Published var notifyAllowed = false
    private var guardTimer: Timer?
    private var lastEngineSpawn = Date.distantPast
    private var lastAlertReminder = Date.distantPast
    private var lastStallNotice = Date.distantPast
    private var lastTargetScan = Date.distantPast
    private var scanningTargets = false
    private var hadFreshCoverage = false
    private var lastCoverageNotice = Date.distantPast
    private var readyRoute: [String]?
    private var retryNetworkRefresh = false
    private var lastNetworkRetry = -Double.infinity
    private var stateWatcher: DispatchSourceFileSystemObject?
    private var wakeObserver: NSObjectProtocol?
    private var pendingGuardRefresh = false

    // 底栏
    @Published var lastCheck: Date?
    @Published var report = ""

    private var timer: Timer?
    private var clock: Timer?
    private var torCache: (date: Date, list: Set<String>)?
    private var repCache: (ip: String, date: Date, value: ProxyRisk)?
    private var lookupCache: (ip: String, date: Date, value: CoffeeRisk)?

    init(skipRefresh: Bool = false) {
        locked = UserDefaults.standard.string(forKey: "lockedTZ") != nil
        if let tz = UserDefaults.standard.string(forKey: "lockedTZ") {
            // 上次锁定的可能正是「动态追加」的城市（不在预设里），不能因此丢掉选择
            selectedCity = TZStore.city(forTimeZone: tz)
        }
        notifyText = Notifier.shared.statusText
        notifyAllowed = Notifier.shared.allowed
        // 快照模式下 App 自身的 model 不要抢跑：否则会和 Snapshot 的 model 同时体检，
        // 主线程串行化导致计时被放大、日志双份
        guard !skipRefresh, !CommandLine.arguments.contains("--snapshot") else { return }
        guardSnapshot = Guard.load()
        _ = Guard.ensureEngine()
        refreshTargetCount()
        syncHeadline()
        Notifier.shared.bootstrap()
        notifyAllowed = Notifier.shared.allowed
        notifyText = Notifier.shared.statusText
        guardTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refreshGuard() }
        }
        startStateWatch()
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refreshGuard() }
        }
        startTimers()
        Task { await refresh() }
    }

    // MARK: - 定时器

    /// 盯住引擎的状态目录，`state.json` 一被替换就立刻刷新。
    ///
    /// 原来只靠 5 秒轮询：引擎那边 0.5 秒就写了新状态，面板要等下一次 tick，
    /// 实测比旧壳慢 2–3 秒。文件事件把这段延迟压到 120ms 级。
    private func startStateWatch() {
        let fd = open(Guard.dir, O_EVTONLY)
        guard fd >= 0 else { return }
        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .extend],
            queue: .main)
        src.setEventHandler { [weak self] in
            guard let self = self, !self.pendingGuardRefresh else { return }
            self.pendingGuardRefresh = true
            if ProcessInfo.processInfo.environment["ENVGUARD_DEBUG_WATCH"] != nil {
                Notifier.shared.trace(String(format: "watch fired at %.3f", Date().timeIntervalSince1970))
            }
            Task { @MainActor in
                // 引擎是「临时文件 + rename」写入，一次会触发多个事件，稍等一下合并
                try? await Task.sleep(nanoseconds: 120_000_000)
                self.pendingGuardRefresh = false
                self.refreshGuard()
            }
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        stateWatcher = src
    }

    private func startTimers() {
        timer = Timer.scheduledTimer(withTimeInterval: 300, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.refresh() }
        }
        clock = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.now = Date() }
        }
    }

    func shutdown() {
        if let wakeObserver { NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver) }
        wakeObserver = nil
        timer?.invalidate()
        clock?.invalidate()
        guardTimer?.invalidate()
        stateWatcher?.cancel()
        stateWatcher = nil
    }

    // MARK: - 一键刷新（体检 + 让引擎立刻探一次）

    /// 右上角圆形箭头：一次按键干两件事。
    /// 引擎那一步是同步 CLI（waitUntilExit），必须扔到后台线程，否则面板会卡 3–5 秒。
    func refreshAll() {
        guard !refreshing, !guardBusy else { return }
        refreshing = true
        guardBusy = true
        Task { @MainActor in
            defer { guardBusy = false; refreshing = false }
            async let engineProbe = Self.engineCheckDetached(paused: guardSnapshot.paused)
            await refresh(force: true)
            guardError = await engineProbe
            guardSnapshot = Guard.load()
            syncHeadline()
        }
    }

    /// 把同步阻塞的活儿（curl 子进程、socket 等）扔出主线程
    private static func offMain<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
        await Task.detached(priority: .userInitiated, operation: body).value
    }

    private static func engineCheckDetached(paused: Bool) async -> String? {
        guard !paused else { return nil }
        return await offMain { Guard.run(.check) }
    }

    // MARK: - AI 保护监控

    func refreshGuard(readOnly: Bool = false) {
        let snap = Guard.load()
        guardSnapshot = snap
        if let lastUDP, (snap.severity != 0 || snap.sampleIP != lastUDP.route.ip || snap.node != lastUDP.route.node ||
                        !(0...300).contains(Date().timeIntervalSince(lastUDP.time))) {
            clearUDP(.untestedUDP)
        }
        if readOnly { syncHeadline(); return }
        refreshTargetCount()
        if !snap.engineAlive && !snap.paused && Date().timeIntervalSince(lastEngineSpawn) > 60 {
            lastEngineSpawn = Date()
            _ = Guard.ensureEngine()
            Notifier.shared.engineOffline()
        }
        // 引擎进程在、心跳停了：pid 判活看不出来，靠心跳兜住。
        // 不自动杀（可能只是探测慢），只提醒一次，并给面板上的「重启引擎」用。
        if snap.engineAlive && !snap.paused && snap.heartbeatAge > 90,
           Date().timeIntervalSince(lastStallNotice) > 900 {
            lastStallNotice = Date()
            Notifier.shared.stall(pid: snap.enginePID, age: snap.heartbeatAge)
        }
        Notifier.shared.dispatch(Guard.loadEvents())
        notifyCoverageLoss(snap)
        remindIfAlerting(snap)
        notifyAllowed = Notifier.shared.allowed
        notifyText = Notifier.shared.statusText
        syncHeadline()
        refreshWhenRouteReturns(snap)
    }

    /// 首次建立基准或恢复路由后尽快体检。并行中的刷新结束后由下一次本地轮询接续。
    private func refreshWhenRouteReturns(_ snap: GuardSnapshot) {
        guard snap.severity == 0, let instance = snap.engineInstance, let ip = snap.sampleIP else {
            readyRoute = nil
            retryNetworkRefresh = false
            return
        }
        let route = [instance, ip, snap.node ?? ""]
        if readyRoute != route {
            readyRoute = route
            retryNetworkRefresh = true
        }
        let uptime = ProcessInfo.processInfo.systemUptime
        guard retryNetworkRefresh, !refreshing, uptime - lastNetworkRetry >= 15 else { return }
        lastNetworkRetry = uptime
        retryNetworkRefresh = false
        Task { [weak self] in await self?.refresh() }
    }

    private func refreshTargetCount() {
        guard !scanningTargets, Date().timeIntervalSince(lastTargetScan) > 15 else { return }
        scanningTargets = true
        lastTargetScan = Date()
        Task { [weak self] in
            let count = await Self.offMain { Guard.runningTargets() }
            self?.guardTargets = count
            self?.scanningTargets = false
        }
    }

    private func notifyCoverageLoss(_ snap: GuardSnapshot) {
        if snap.paused { hadFreshCoverage = false; return }
        if snap.engineAlive && snap.heartbeatLevel == 0 && snap.freshSample {
            hadFreshCoverage = true
            return
        }
        guard hadFreshCoverage else { return }
        hadFreshCoverage = false
        // 离线、卡死和引擎已记录的告警都有各自的通知。仅补充从可核实变为缺测的场景。
        guard snap.loaded, snap.engineAlive, !snap.alertActive, snap.heartbeatLevel < 3,
              Date().timeIntervalSince(lastCoverageNotice) >= 300 else { return }
        lastCoverageNotice = Date()
        Notifier.shared.alert(title: "AI 保护：当前出口待核实",
                              body: snap.statusText + "。上次全站一致为" + snap.lastValidText + "。",
                              key: "guard-coverage-loss")
    }

    /// 告警没被处理就一直提醒。
    /// 引擎只在「状态刚变化」时推一次事件，横幅错过就再也不会出现——
    /// 这里对持续存在的告警做启动即弹 + 每 30 分钟复述一次。
    private func remindIfAlerting(_ snap: GuardSnapshot) {
        guard snap.loaded, !snap.paused, snap.severity >= 3 else { return }
        guard Date().timeIntervalSince(lastAlertReminder) > 1800 else { return }
        lastAlertReminder = Date()
        let isDrift = snap.status == "alert" || snap.quarantine || snap.alertActive
        Notifier.shared.alert(
            title: isDrift ? "AI保护：告警仍未处理" : "AI保护：监控异常仍未恢复",
            body: "基准 \(snap.baselineIP ?? "—") · 当前 \(snap.currentIP ?? "—") · \(snap.node ?? "—")",
            key: "reminder-\(snap.status)-\(snap.currentIP ?? "-")")
    }

    func enableNotifications() {
        Notifier.shared.enable()
        notifyAllowed = Notifier.shared.allowed
        notifyText = Notifier.shared.statusText
    }

    /// 面板上的「测试」：横幅 + 右上角悬浮卡，两条通道一起验
    func testAlert() {
        Notifier.shared.alert(title: "环境通：告警通知自检",
                              body: "这条同时出现在系统横幅和屏幕右上角卡片里，说明告警通道正常。",
                              key: "test-alert-\(Int(Date().timeIntervalSince1970))")
    }

    func guardAction(_ action: Guard.Action, expectedIP: String? = nil) {
        guard !guardBusy else { return }
        guardBusy = true
        guardError = nil
        Task { @MainActor in
            guardError = await Self.offMain { Guard.run(action, expectedIP: expectedIP) }
            guardSnapshot = Guard.load()
            guardBusy = false
            syncHeadline()
        }
    }

    func guardTogglePause() {
        guardAction(guardSnapshot.paused ? .resume : .pause)
    }

    func guardAccept(_ ip: String) {
        guardSnapshot = Guard.load()
        guard guardCanAccept, guardSnapshot.candidateIP == ip else {
            guardError = "待确认的出口已变化，请重新检查。"
            return
        }
        guardAction(.accept, expectedIP: ip)
    }

    /// 经实例握手请求引擎自行退出。用户界面不向状态文件中的进程号发送信号。
    func restartEngine() {
        guard !guardBusy else { return }
        guardBusy = true
        guardError = nil
        Task { @MainActor in
            defer { guardBusy = false; syncHeadline() }
            let old = Guard.load()
            if old.engineAlive, let instance = old.engineInstance {
                guardError = await Self.offMain { Guard.run(.restart, instance: instance) }
                if guardError != nil { return }
            }
            let deadline = ProcessInfo.processInfo.systemUptime + 25
            var launchRequested = false
            repeat {
                guardSnapshot = Guard.load()
                if guardSnapshot.engineAlive, guardSnapshot.engineInstance != old.engineInstance,
                   guardSnapshot.heartbeatLevel == 0 { return }
                if !guardSnapshot.engineAlive && !launchRequested {
                    launchRequested = Guard.ensureEngine()
                    if !launchRequested { break }
                }
                try? await Task.sleep(nanoseconds: 400_000_000)
            } while ProcessInfo.processInfo.systemUptime < deadline
            guardSnapshot = Guard.load()
            guardError = "尚未收到新版引擎的新心跳，请检查引擎或外部看门狗。"
        }
    }

    var guardCanAccept: Bool { guardSnapshot.canAccept }

    /// 头部结论：本地体检 + AI 保护告警共同决定
    private var reputationAlert = false
    private var criticalCore = false

    private func syncHeadline() {
        let next = PanelHeadline.current(guard: guardSnapshot, exitIP: exitIP, lastCheck: lastCheck,
                                         flags: flags, checks: checks, critical: criticalCore, ipSummary: ipSummary)
        if header != next { header = next }
    }

    var guardPaused: Bool { guardSnapshot.loaded && guardSnapshot.paused }

    // MARK: - 主检测流程

    @Published private(set) var nativeUDPBusy = false
    private var lastUDP: (time: Date, route: ProtectedRoute, result: STUNOutcome, rejectedDuringTest: Bool)?

    func refresh(force: Bool = false) async {
        guard force || !refreshing else { return }
        let ownsFlag = !refreshing
        if ownsFlag { refreshing = true }
        defer { if ownsFlag { refreshing = false } }
        checks = ["DNS", "WebRTC", "IPv6", "Claude", "Clash"].map { CheckRow(title: $0, text: "检测中…", status: .loading) }
        syncHeadline()
        async let localInfo = Self.offMain { Clash.detect() }
        let route = await Self.offMain { Net.protectedRoute() }
        let clash = await localInfo
        guardSnapshot = Guard.load()
        guard let route else { showLocalOnly(clash); return }

        let address = route.ip
        async let profileTask = Self.profile(route: route)
        async let dnsTask = dnsExit(route)
        async let v6Task = Self.ipv6Check(route)
        async let pcTask = proxyCheck(address, route: route, force: force)
        let quick = await coffeeRisk(address, route: route, detailed: false, force: force)
        let lookup = quick?.completeAddress == true ? nil : await coffeeRisk(address, route: route, detailed: true, force: force)
        let exacts = [quick?.exact, lookup?.exact].compactMap { $0 }
        let (pc, pcStatus) = await pcTask
        var sources = [quick, lookup].compactMap(Reputation.addressSource)
        if let pc { sources.append(RiskObservation(source: "ProxyCheck", flags: pc.flags)) }
        // 网站缺项时保留旧版的独立交叉检查，避免仅凭备用库的阴性忽略真实名单记录。
        func missingFromWebsite(_ item: RiskItem) -> Bool { !exacts.contains { $0.flags[item] != nil } }
        let needTor = missingFromWebsite(.tor), needCrawler = missingFromWebsite(.crawler), needAbuse = missingFromWebsite(.abuse)
        async let tor = needTor ? torHit(address, route: route) : nil
        async let zen = needAbuse ? blacklisted(address, route: route) : nil
        async let ptr = needCrawler ? Self.crawlerEvidence(address, route: route) : ("", FlagVerdict.unknown)
        let (torResult, listed, crawler) = await (tor, zen, ptr)
        if let torResult { sources.append(RiskObservation(source: "Tor 出口表", flags: [.tor: torResult])) }
        if listed == .listed || listed == .clear {
            sources.append(RiskObservation(source: "Spamhaus ZEN", flags: [.abuse: listed == .listed]))
        }
        if crawler.1 == .yes { sources.append(RiskObservation(source: "爬虫域名双向解析", flags: [.crawler: true])) }
        let (genericProfile, genericIP) = await profileTask
        var profile = genericProfile.ip == address ? genericProfile : IPProfile(ip: address)
        if let hosting = profile.isHosting { sources.append(RiskObservation(source: "ipwho.is", flags: [.hosting: hosting])) }
        for exact in exacts {
            if profile.city == "—", !exact.city.isEmpty { profile.city = exact.city }
            if profile.countryCode.isEmpty { profile.countryCode = exact.countryCode }
            if profile.country.isEmpty { profile.country = exact.country }
            if profile.timezone.isEmpty { profile.timezone = exact.timezone }
            if profile.isp == "—", !exact.org.isEmpty { profile.isp = exact.org }
        }
        let dns = await dnsTask
        let v6 = await v6Task
        let portsRejected = await Self.offMain { STUNProbe.portsRejected(on: route) }
        guard let current = await Self.offMain({ Net.protectedRoute() }), current.matches(route) else {
            guardSnapshot = Guard.load()
            showLocalOnly(clash)
            return
        }

        flags = RiskItem.allCases.map { item in
            var reason = "逐 IP 数据源未返回此项"
            if item == .abuse { reason = "未取得逐 IP 滥用标记或攻击记录" + (listed.map { "；Spamhaus ZEN " + $0.text } ?? "") }
            if item == .crawler { reason = "未取得爬虫标记，反查也未证实爬虫身份" }
            return Reputation.flag(item, from: sources, missing: reason)
        }
        let known = flags.filter { $0.verdict == .yes || $0.verdict == .no }.count
        let mixed = flags.filter { $0.verdict == .mixed }.count
        let exactScore = exacts.first { $0.trust != nil }
        let network = [quick, lookup].compactMap { $0 }.first { if case .network = $0.scope { return true }; return false }
        (score, scoreLabel) = Self.rating(flags, trust: exactScore?.trust)
        if score >= 0, exactScore == nil { scoreLabel = "本机估算 · " + scoreLabel }
        websiteRating = exactScore ?? network
        residential = exacts.first(where: { $0.residential != nil })?.residential == true
            && flags.first(where: { $0.name == RiskItem.hosting.rawValue })?.verdict == .no
        let coverage = "本 IP " + String(known) + "/" + String(flags.count) + " 项有结论" + (mixed == 0 ? "" : " · " + String(mixed) + " 项分歧")

        exitIP = address
        headCity = profile.city
        placeLine = [profile.city, profile.country].filter { !$0.isEmpty && $0 != "—" }.joined(separator: " · ")
        if placeLine.isEmpty { placeLine = "地区未核实" }
        ispLine = profile.isp
        asnLine = profile.asn.isEmpty ? profile.org : profile.asn
        let dnsRow = Self.dnsRow(dns, comparedCountry: profile.countryCode)
        let udp = currentUDP(route: current)
        let udpRow = udp.map { $0.result.row(approvedIP: current.ip, portsRejected: portsRejected && $0.rejectedDuringTest) }
            ?? STUNOutcome.idle(portsRejected: portsRejected)
        let claude = Self.claudeRow(current)
        let clashRow = CheckRow(title: "Clash", text: "规则、监听端口及隧道已核实", status: .ok)
        checks = [dnsRow, udpRow, v6, claude, clashRow]
        details = [
            DetailRow(key: "本次评分对象", value: address),
            DetailRow(key: "通用探测出口", value: genericIP ?? "未取到 · 本轮评价已核实的 AI 出口"),
            DetailRow(key: "AI 守护出口", value: current.ip),
            DetailRow(key: "AI 守护节点", value: current.node),
            DetailRow(key: "体检线路", value: current.diagnostic_ready.map { $0 ? "本机专用入口 · 出口与基准一致" : "专用入口待核实" } ?? "按当前域名分流核实"),
            DetailRow(key: "保护隧道", value: current.device),
            DetailRow(key: "信誉核实", value: coverage),
            DetailRow(key: "DNS 范围", value: "代理访问测试域所用的解析器；其他应用及浏览器 DNS 未测"),
            DetailRow(key: "UDP 范围", value: "自动核对保护隧道内的 3478、19302 两个 UDP 端口。手动测试采样本机 IPv4 UDP。浏览器 ICE 候选及其他端口未测。"),
            DetailRow(key: "IPv6 范围", value: "本机检查接口和公网路由。远端通过指定代理单独取回显。"),
            DetailRow(key: "Claude 范围", value: "守护回显端点；账户登录和模型调用未测")
        ]
        for (key, value) in [("地区", placeLine), ("ASN", profile.asn), ("组织", profile.org),
                             ("IP 时区", profile.timezone), ("内核版本", clash.version)] where !value.isEmpty && value != "—" {
            details.append(DetailRow(key: key, value: value))
        }
        if let exactScore, let value = exactScore.trust {
            details.append(DetailRow(key: "网站评分", value: exactScore.source + " · 本 IP " + String(value) + " 分"))
        }
        if let network, case .network(let prefix) = network.scope {
            let value = network.trust.map { String($0) + " 分" } ?? "未给分"
            let summary = RiskItem.allCases.compactMap { item in network.flags[item].map { item.rawValue + ($0 ? "是" : "否") } }.joined(separator: "、")
            details.append(DetailRow(key: "网段参考", value: network.source + " 回传同一 /" + String(prefix) + " 的另一地址 · " + value + " · " + summary))
        }
        if let genericIP, genericIP != current.ip {
            details.insert(DetailRow(key: "出口差异", value: "通用探测和 AI 的出口不同，本轮信誉对应 Claude 回显地址"), at: 3)
        }
        details.append(DetailRow(key: "ProxyCheck", value: pcStatus))
        details += flags.map { DetailRow(key: $0.name + " · " + $0.verdict.text, value: $0.evidence) }
        if let listed { details.append(DetailRow(key: "Spamhaus ZEN", value: listed.text)) }
        if !crawler.0.isEmpty { details.append(DetailRow(key: "反查 PTR", value: crawler.0, dnsNames: [crawler.0])) }
        if let udp, !udp.result.addresses.isEmpty {
            details.append(DetailRow(key: "本机 UDP 映射", value: udp.result.addresses.sorted().joined(separator: "、")))
        }
        reputationAlert = (exactScore?.trust ?? (score >= 0 ? score : 100)) < 50 || sources.contains { $0.flags[.abuse] == true }
        criticalCore = reputationAlert || checks.contains { $0.status == .bad }
        guardSnapshot = Guard.load()
        if guardSnapshot.severity == 0, let instance = guardSnapshot.engineInstance,
           guardSnapshot.sampleIP == current.ip, guardSnapshot.node == current.node {
            readyRoute = [instance, current.ip, current.node]
            retryNetworkRefresh = false
        }
        ipTZ = profile.timezone
        lastCheck = Date()
        syncHeadline()
        systemTZ = TZStore.current()
        autoTZ = TZStore.autoEnabled()
        let preset = TZStore.cities.first(where: { $0.tz == ipTZ })
        ipCity = preset == nil && !ipTZ.isEmpty
            ? TZStore.dynamicCity(tz: ipTZ, name: profile.city, countryCode: profile.countryCode) : nil
        if let lock = UserDefaults.standard.string(forKey: "lockedTZ"), locked { selectedCity = TZStore.city(forTimeZone: lock) }
        else if let city = preset ?? ipCity { selectedCity = city }
        report = [coverage, websiteScore.map { displayedScoreLabel + " " + String($0) + " 分" } ?? scoreLabel].joined(separator: " · ")
        if genericIP != nil { notifyExitChange(genericProfile, node: current.node) }
    }

    private func showLocalOnly(_ info: ClashInfo) {
        let reason = guardSnapshot.paused ? "监控已暂停" : "保护路由暂未核实"
        let tun = info.tunEnabled && LocalNet.tunOnline(device: info.tunDevice)
        let localOK = info.running && info.mode == "rule" && info.mixedPort > 0 && tun
        let localIPv6 = LocalNet.globalIPv6(approvedDevice: tun ? info.tunDevice : "")
        checks = [
            CheckRow(title: "DNS", text: reason, status: .warn),
            CheckRow.untestedUDP,
            Self.ipv6Row(inventory: localIPv6, echo: .notTested, approved: ""),
            Self.unconfirmedClaude(guardSnapshot),
            CheckRow(title: "Clash", text: localOK ? "本地内核、监听端口及隧道在线" : "内核、规则、端口或隧道未核实",
                     status: localOK ? .ok : .warn)
        ]
        flags = RiskItem.allCases.map { PurityFlag(name: $0.rawValue, verdict: .unknown, evidence: reason) }
        details = [DetailRow(key: "外部体检", value: reason)]
        lastUDP = nil
        score = -1
        scoreLabel = "未评分"
        websiteRating = nil
        exitIP = "—"
        headCity = "—"
        placeLine = "—"
        ispLine = "—"
        asnLine = ""
        residential = false
        ipTZ = ""
        ipCity = nil
        reputationAlert = false
        criticalCore = false
        lastCheck = Date()
        report = reason
        syncHeadline()
    }

    private func currentUDP(route: ProtectedRoute) -> (result: STUNOutcome, rejectedDuringTest: Bool)? {
        guard let lastUDP, lastUDP.route.matches(route),
              (0...300).contains(Date().timeIntervalSince(lastUDP.time)) else { return nil }
        return (lastUDP.result, lastUDP.rejectedDuringTest)
    }

    /// 用户在面板确认后才发送原生 UDP，受保护域名不会参与这项测试。
    func runNativeUDPCheck() async {
        guard !nativeUDPBusy else { return }
        nativeUDPBusy = true
        defer { nativeUDPBusy = false }
        guard let route = await Self.offMain({ Net.protectedRoute() }) else {
            clearUDP(CheckRow(title: "WebRTC", text: "保护路由暂未核实 · 本机 UDP 未测", status: .warn))
            return
        }
        let (outcome, rejected) = await Self.offMain {
            let before = STUNProbe.portsRejected(on: route)
            let result = STUNProbe.test(device: route.device)
            return (result, before && STUNProbe.portsRejected(on: route))
        }
        guard let current = await Self.offMain({ Net.protectedRoute() }), current.matches(route) else {
            clearUDP(CheckRow(title: "WebRTC", text: "测试期间路由变化 · 结果已作废", status: .warn))
            return
        }
        lastUDP = (Date(), route, outcome, rejected)
        setUDPRow(outcome.row(approvedIP: route.ip, portsRejected: rejected))
        details.removeAll { $0.key == "本机 UDP 映射" }
        if !outcome.addresses.isEmpty {
            details.append(DetailRow(key: "本机 UDP 映射", value: outcome.addresses.sorted().joined(separator: "、")))
        }
    }

    private func setUDPRow(_ row: CheckRow) {
        if let i = checks.firstIndex(where: { $0.title == "WebRTC" }) { checks[i] = row }
        criticalCore = reputationAlert || checks.contains { $0.status == .bad }
        syncHeadline()
    }

    private func clearUDP(_ row: CheckRow) {
        lastUDP = nil
        details.removeAll { $0.key == "本机 UDP 映射" }
        setUDPRow(row)
    }

    // MARK: - 出口 IP 变化通知（面板兜底）

    /// 比较两次经保护路径取得的通用出口。缺少新回显时由覆盖状态单独提示。
    private func notifyExitChange(_ profile: IPProfile, node: String) {
        let newIP = profile.ip
        guard !newIP.isEmpty, newIP != "—" else { return }
        let key = "lastExitIP"
        let stored = UserDefaults.standard.string(forKey: key) ?? ""
        UserDefaults.standard.set(newIP, forKey: key)
        guard !stored.isEmpty, stored != newIP else { return }

        let g = guardSnapshot
        guard !g.paused else { return }
        // 仅当同一地址已有守护漂移告警时去重，普通配置故障无法代替出口实测。
        if g.engineAlive && g.heartbeatLevel == 0 && g.freshSample && g.sampleIP == newIP
            && g.alertActive && g.alertKind == "drift" { return }

        var parts = ["\(stored) → \(newIP)"]
        if !profile.city.isEmpty, profile.city != "—" { parts.append(profile.city) }
        if !node.isEmpty { parts.append(node) }
        Notifier.shared.alert(title: "体检出口 IP 已变化",
                              body: parts.joined(separator: " · "),
                              key: "exit-change-\(newIP)")
    }

    // MARK: - 子检测

    nonisolated private static func profile(route: ProtectedRoute) async -> (IPProfile, String?) {
        var p = IPProfile()
        if let obj = try? await Net.json("https://ipwho.is/", route: route),
           (obj["success"] as? Bool) == true, let value = obj["ip"] as? String, let ip = PublicIP.canonical(value) {
            p.ip = ip
            p.city = obj["city"] as? String ?? "—"
            p.region = obj["region"] as? String ?? ""
            p.country = obj["country"] as? String ?? ""
            p.countryCode = (obj["country_code"] as? String ?? "").uppercased()
            p.timezone = (obj["timezone"] as? [String: Any])?["id"] as? String ?? ""
            let conn = obj["connection"] as? [String: Any]
            p.isp = conn?["isp"] as? String ?? "—"
            p.org = conn?["org"] as? String ?? ""
            if let asn = conn?["asn"] as? Int { p.asn = "AS\(asn)" }
            p.isHosting = RiskJSON.bool((obj["security"] as? [String: Any])?["hosting"])
            return (p, ip)
        }
        if let (data, status) = try? await Net.data("https://www.cloudflare.com/cdn-cgi/trace", route: route),
           status == 200, let text = String(data: data, encoding: .utf8) {
            let ips = text.split(whereSeparator: \.isNewline).filter { $0.hasPrefix("ip=") }
            if ips.count == 1, let ip = PublicIP.canonical(String(ips[0].dropFirst(3))) {
                p.ip = ip
                return (p, ip)
            }
        }
        p.ip = route.ip
        return (p, nil)
    }

    nonisolated static func claudeRow(_ route: ProtectedRoute) -> CheckRow {
        guard let ip = PublicIP.canonical(route.claude.ip) else {
            return CheckRow(title: "Claude", text: "回显缺少有效公网地址", status: .warn)
        }
        guard ip == route.ip else { return CheckRow(title: "Claude", text: "回显 \(ip) 与认可出口不同", status: .bad) }
        guard let seconds = route.claude.elapsed, seconds.isFinite, (0...120).contains(seconds) else {
            return CheckRow(title: "Claude", text: "回显 \(ip) · 延迟未核实", status: .warn)
        }
        let ms = Int(seconds * 1000)
        let location = route.claude.country.flatMap { $0.isEmpty ? nil : " · \($0)" } ?? ""
        let level: CheckStatus = ms < 800 ? .ok : (ms < 2000 ? .warn : .bad)
        return CheckRow(title: "Claude", text: "回显 \(ip)\(location) · \(ms) ms", status: level,
                        summary: level == .warn ? "Claude 延迟偏高" : nil)
    }

    nonisolated static func unconfirmedClaude(_ snapshot: GuardSnapshot) -> CheckRow {
        func unknown(_ text: String) -> CheckRow { CheckRow(title: "Claude", text: text, status: .warn) }
        guard !snapshot.paused else { return unknown("已暂停 · 未发起新探测") }
        guard snapshot.currentEngine, snapshot.engineAlive, (0...45).contains(snapshot.heartbeatAge),
              (0...90).contains(GuardSnapshot.age(snapshot.sampleTime)), snapshot.sampleKind == "ok",
              let point = snapshot.points.first(where: { $0.host == "claude.ai" }) else {
            return unknown("等待守护提供新鲜回显")
        }
        if let error = point.error {
            if error == "HTTP 429" { return unknown("回显端点限流 · HTTP 429") }
            if error == "HTTP 401" || error == "HTTP 403" { return unknown("回显端点拒绝请求 · \(error)") }
            return unknown("守护回显未核实 · \(error)")
        }
        if let raw = point.ip, let ip = PublicIP.canonical(raw) {
            if let expected = snapshot.baselineIP, expected != ip {
                return CheckRow(title: "Claude", text: "回显 \(ip) 与认可出口不同", status: .bad)
            }
            return unknown("站点回显 \(ip) · 整体保护待核")
        }
        return unknown("守护回显缺少有效公网地址")
    }

    enum IPv6Echo: Sendable { case address(String), ipv4, unavailable, invalid, notTested }

    nonisolated private static func ipv6Check(_ route: ProtectedRoute) async -> CheckRow {
        let response = try? await Net.data("https://api6.ipify.org/?format=json", route: route, timeout: 7)
        let echo: IPv6Echo
        if let (data, status) = response, status == 200 {
            if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let raw = obj["ip"] as? String, let ip = PublicIP.canonical(raw) {
                echo = ip.contains(":") ? .address(ip) : .ipv4
            } else { echo = .invalid }
        } else { echo = .unavailable }
        return ipv6Row(inventory: LocalNet.globalIPv6(approvedDevice: route.device), echo: echo, approved: route.ip)
    }

    nonisolated static func ipv6Row(inventory: IPv6Inventory?, echo: IPv6Echo, approved: String) -> CheckRow {
        let mapped: String?
        if case .address(let address) = echo { mapped = address } else { mapped = nil }
        if let mapped, approved.contains(":"), approved != mapped {
            return CheckRow(title: "IPv6", text: "代理回显 \(mapped) · 与认可 IPv6 不同", status: .bad)
        }
        guard let inv = inventory else { return CheckRow(title: "IPv6", text: "接口枚举失败" + (mapped.map { " · 代理回显 \($0)" } ?? ""), status: .warn, summary: "IPv6 接口待核") }
        let local = "物理接口 \(inv.physical) · 保护隧道 \(inv.approvedTunnel) · 其他隧道 \(inv.otherTunnels)"
        if let mapped {
            var text = "代理回显 \(mapped)"
            if !approved.contains(":") { text += " · 独立 IPv6 基准待核" }
            let other = inv.physical + inv.otherTunnels + inv.uniqueLocal > 0 || inv.publicPath == .available
            if other { text += " · 其他接口路径未测" }
            return CheckRow(title: "IPv6", text: text, status: approved == mapped && !other ? .ok : .warn)
        }
        let remote: String
        switch echo {
        case .ipv4: remote = "代理仅回显 IPv4"
        case .invalid: return CheckRow(title: "IPv6", text: "代理回显无效 · " + local, status: .warn, summary: "IPv6 回显无效")
        case .notTested: remote = "代理端未测"
        default: remote = "代理未取得回显"
        }
        if inv.noLocalPublicPath && !approved.contains(":") {
            return CheckRow(title: "IPv6", text: "本机无公网 IPv6 路径 · " + remote, status: .ok)
        }
        let localText = inv.uniqueLocal > 0 ? local + " · 唯一本地地址 \(inv.uniqueLocal)" : local
        return CheckRow(title: "IPv6", text: localText + " · " + remote, status: .warn, summary: "IPv6 出口待核")
    }

    private func dnsExit(_ route: ProtectedRoute) async -> DNSExit {
        guard let obj = try? await Net.json("https://edns.ip-api.com/json", route: route),
              let dns = obj["dns"] as? [String: Any], let raw = dns["ip"] as? String,
              let ip = PublicIP.canonical(raw) else { return DNSExit() }
        let parts = (dns["geo"] as? String ?? "").components(separatedBy: " - ")
        return DNSExit(ip: ip, cc: DNSGeo.code(forName: parts.first ?? ""), place: parts.first ?? "",
                       isp: parts.dropFirst().joined(separator: " - "))
    }

    nonisolated static func dnsRow(_ dns: DNSExit, comparedCountry: String) -> CheckRow {
        guard !dns.ip.isEmpty else { return CheckRow(title: "DNS", text: "测试域解析器未核实", status: .warn) }
        let region = DNSGeo.normalizePlace(dns.place, code: dns.cc)
        var text = ["测试域解析器 " + dns.ip, region, DNSGeo.shortISP(dns.isp)].filter { !$0.isEmpty }.joined(separator: " · ")
        if DNSGeo.isAnycast(dns.isp) { text += " · 公共解析商" }
        if !dns.cc.isEmpty && !comparedCountry.isEmpty {
            text += dns.cc == comparedCountry ? " · 同国" : " · 异国"
        }
        return CheckRow(title: "DNS", text: text, status: .ok, dnsNames: [dns.ip])
    }

    private func torHit(_ ip: String, route: ProtectedRoute) async -> Bool? {
        if let cache = torCache, (0..<3600).contains(Date().timeIntervalSince(cache.date)) { return cache.list.contains(ip) }
        guard let (data, code) = try? await Net.data("https://check.torproject.org/torbulkexitlist", route: route,
                                                     timeout: 10, limit: 3 * 1024 * 1024),
              code == 200, let text = String(data: data, encoding: .utf8) else { return nil }
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        let valid = lines.compactMap(PublicIP.canonical)
        guard !valid.isEmpty && valid.count == lines.count else { return nil }
        let set = Set(valid)
        torCache = (Date(), set)
        return set.contains(ip)
    }

    enum ZenResult: Equatable {
        case listed, policy, clear, unknown
        var text: String {
            switch self {
            case .listed: return "命中滥用相关记录"
            case .policy: return "仅邮件发送策略名单"
            case .clear: return "本轮查询无记录"
            case .unknown: return "解析服务未能核实"
            }
        }
    }

    /// 错误返回码、策略名单、有效命中分别处理。阴性响应须先确认该解析器可以查询此名单。
    nonisolated static func zenResult(_ object: [String: Any], resolverVerified: Bool) -> ZenResult {
        guard let status = object["Status"] as? Int else { return .unknown }
        if status == 3 { return resolverVerified ? .clear : .unknown }
        guard status == 0 else { return .unknown }
        let addresses = (object["Answer"] as? [[String: Any]] ?? []).compactMap {
            ($0["type"] as? Int) == 1 ? $0["data"] as? String : nil
        }
        let abuse = Set(["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.9"])
        let policy = Set(["127.0.0.10", "127.0.0.11"])
        guard !addresses.isEmpty, addresses.allSatisfy({ abuse.contains($0) || policy.contains($0) }) else { return .unknown }
        return addresses.contains(where: abuse.contains) ? .listed : .policy
    }

    nonisolated private static func dnsQuery(_ name: String, type: String, route: ProtectedRoute) async -> [String: Any]? {
        var url = URLComponents(string: "https://dns.google/resolve")
        url?.queryItems = [URLQueryItem(name: "name", value: name), URLQueryItem(name: "type", value: type)]
        guard let text = url?.url?.absoluteString else { return nil }
        guard let answer = try? await Net.json(text, route: route), answer["TC"] as? Bool != true,
              let question = (answer["Question"] as? [[String: Any]])?.first,
              let reported = question["name"] as? String,
              reported.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased() == name.lowercased(),
              question["type"] as? Int == ["A": 1, "AAAA": 28, "PTR": 12][type] else { return nil }
        return answer
    }

    private func blacklisted(_ ip: String, route: ProtectedRoute) async -> ZenResult {
        // 当前的阳性对照只验证 IPv4 接口，IPv6 缺少同族对照时保留未知。
        guard !ip.contains(":"), let reverse = PublicIP.reverseName(ip) else { return .unknown }
        let prefix = reverse.replacingOccurrences(of: ".in-addr.arpa", with: "").replacingOccurrences(of: ".ip6.arpa", with: "")
        guard let record = await Self.dnsQuery(prefix + ".zen.spamhaus.org", type: "A", route: route) else { return .unknown }
        if record["Status"] as? Int != 3 { return Self.zenResult(record, resolverVerified: false) }
        guard let test = await Self.dnsQuery("2.0.0.127.zen.spamhaus.org", type: "A", route: route) else { return .unknown }
        return Self.zenResult(record, resolverVerified: Self.zenResult(test, resolverVerified: false) == .listed)
    }

    nonisolated private static func crawlerEvidence(_ ip: String, route: ProtectedRoute) async -> (String, FlagVerdict) {
        guard let name = PublicIP.reverseName(ip), let obj = await dnsQuery(name, type: "PTR", route: route),
              obj["Status"] as? Int == 0, let answers = obj["Answer"] as? [[String: Any]] else { return ("", .unknown) }
        let ptrs = answers.compactMap { ($0["type"] as? Int == 12 ? $0["data"] as? String : nil)?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) }
        let domains = ["googlebot.com", "search.msn.com", "crawl.baidu.com", "crawl.baidu.jp", "applebot.apple.com"]
        let kind = ip.contains(":") ? "AAAA" : "A"
        for ptr in ptrs where domains.contains(where: { ptr == $0 || ptr.hasSuffix("." + $0) }) {
            if let forward = await dnsQuery(ptr, type: kind, route: route), forward["Status"] as? Int == 0,
               let addresses = forward["Answer"] as? [[String: Any]], addresses.contains(where: {
                   ($0["type"] as? Int) == (kind == "A" ? 1 : 28) && ($0["data"] as? String).flatMap(PublicIP.canonical) == ip
               }) { return (ptr, .yes) }
        }
        return (ptrs.first ?? "", .unknown)
    }

    private func proxyCheck(_ ip: String, route: ProtectedRoute, force: Bool) async -> (ProxyRisk?, String) {
        if !force, let c = repCache, c.ip == ip, (0..<1800).contains(Date().timeIntervalSince(c.date)) {
            return (c.value, "本 IP · " + c.date.formatted(date: .omitted, time: .standard) + " 查询")
        }
        var reason = "本轮未取得逐 IP 数据"
        for attempt in 0...1 {
            do {
                let (body, status) = try await Net.data("https://proxycheck.io/v3/" + ip, route: route)
                if status == 200 {
                    guard let obj = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
                          let info = ProxyRisk(obj, requested: ip) else { return (nil, "未返回可用的当前 IP 分类") }
                    if [.vpn, .proxy, .tor, .crawler, .hosting].allSatisfy({ info.flags[$0] != nil }) {
                        repCache = (ip, Date(), info)
                    }
                    return (info, info.flags[.abuse] == nil ? "本轮已查询本 IP · 无可核实的攻击次数" : "本轮已查询本 IP 及攻击次数")
                }
                reason = "本轮查询返回 HTTP " + String(status)
                if !(500...599).contains(status) { break }
            } catch {
                let failure = error as NSError
                reason = "本轮查询失败 · 网络错误 " + String(failure.code)
                let transient: [URLError.Code] = [.timedOut, .cannotConnectToHost, .networkConnectionLost, .cannotFindHost, .dnsLookupFailed]
                if failure.domain != NSURLErrorDomain || !transient.contains(where: { $0.rawValue == failure.code }) { break }
            }
            if attempt == 0 { try? await Task.sleep(nanoseconds: 350_000_000) }
        }
        return (nil, reason)
    }

    private func coffeeRisk(_ ip: String, route: ProtectedRoute, detailed: Bool, force: Bool) async -> CoffeeRisk? {
        guard ProcessInfo.processInfo.environment["ENVGUARD_NO_UPSTREAM"] == nil else { return nil }
        if detailed, !force, let c = lookupCache, c.ip == ip, (0..<900).contains(Date().timeIntervalSince(c.date)) { return c.value }
        let path = detailed ? "ip/lookup/" : "iprisk/"
        guard let obj = try? await Net.json("https://ip.net.coffee/api/" + path + ip, route: route, timeout: detailed ? 15 : 8),
              let value = CoffeeRisk(obj, requested: ip, source: detailed ? "Net.Coffee 评分页" : "Net.Coffee Claude 页") else { return nil }
        if detailed && value.completeAddress { lookupCache = (ip, Date(), value) }
        return value
    }

    nonisolated static func upstreamLabel(_ score: Int) -> String {
        switch score {
        case 95...: return "极度纯净"
        case 80...: return "纯净"
        case 50...: return "良好"
        case 25...: return "中性"
        default: return "有风险"
        }
    }

    nonisolated static func rating(_ flags: [PurityFlag], trust: Int?) -> (Int, String) {
        guard flags.count == 6, flags.allSatisfy({ $0.verdict == .yes || $0.verdict == .no }) else { return (-1, "资料不足") }
        let weights = [18, 18, 45, 15, 25, 55]
        let penalty = zip(flags, weights).reduce(0) { $0 + ($1.0.verdict == .yes ? $1.1 : 0) }
        let value = trust ?? max(0, 100 - penalty)
        return (value, upstreamLabel(value))
    }

    // MARK: - 时区操作

    var ipMatchesSystem: Bool { !ipTZ.isEmpty && systemTZ == ipTZ }
    var selectedMatchesIP: Bool { !ipTZ.isEmpty && selectedCity.tz == ipTZ }

    /// 预设城市 + （必要时）出口 IP 所在城市，追加在末尾
    var cityOptions: [CityTZ] {
        guard let d = ipCity, !TZStore.cities.contains(where: { $0.tz == d.tz }) else {
            return TZStore.cities
        }
        return TZStore.cities + [d]
    }

    /// 该按钮是否为「按当前出口动态补充」的城市
    func isDynamicCity(_ c: CityTZ) -> Bool {
        guard let d = ipCity, d.tz == c.tz else { return false }
        return !TZStore.cities.contains(where: { $0.tz == c.tz })
    }

    var timeInSelected: String {
        let f = DateFormatter()
        f.timeZone = TimeZone(identifier: selectedCity.tz)
        f.dateFormat = "HH:mm"
        return f.string(from: now)
    }

    var consistencyText: String {
        if ipTZ.isEmpty { return "IP 时区未知" }
        let title = ipCity?.name ?? TZStore.name(for: ipTZ)
        if selectedCity.tz == ipTZ {
            return "已和 IP 时区一致：\(title)（\(ipTZ)）"
        }
        return "当前选择 \(selectedCity.name)，与 IP 时区不一致（IP：\(title)）"
    }

    func switchTimeZone(to city: CityTZ) {
        let previous = TZStore.current()
        guard TZStore.validSystemZone(previous), TZStore.validSystemZone(city.tz) else {
            tzError = "无法核实系统或目标时区"
            return
        }
        let previousAuto = TZStore.autoEnabled()
        selectedCity = city
        tzError = nil
        let ok = TZStore.setSystem(city.tz)
        systemTZ = TZStore.current()
        autoTZ = TZStore.autoEnabled()
        if ok {
            UserDefaults.standard.set(city.tz, forKey: "lockedTZ")
            locked = true
            if UserDefaults.standard.string(forKey: "originalTZ") == nil {
                UserDefaults.standard.set(previous, forKey: "originalTZ")
                UserDefaults.standard.set(previousAuto, forKey: "originalTZAutomatic")
            }
        } else {
            tzError = "切换失败：已取消授权或 systemsetup 被拦截"
        }
    }

    var canRestoreTimeZone: Bool {
        guard let saved = UserDefaults.standard.string(forKey: "originalTZ") else { return false }
        return TZStore.validSystemZone(saved)
    }

    func restoreTimeZone() {
        guard let original = UserDefaults.standard.string(forKey: "originalTZ"),
              TZStore.validSystemZone(original) else {
            tzError = "尚无这台 Mac 的原始时区记录"
            return
        }
        tzError = nil
        let automatic = UserDefaults.standard.object(forKey: "originalTZAutomatic") as? Bool
        let ok = TZStore.setSystem(original, automatic: automatic)
        systemTZ = TZStore.current()
        autoTZ = TZStore.autoEnabled()
        guard ok else { tzError = "恢复失败，可检查授权后重试"; return }
        selectedCity = TZStore.city(forTimeZone: original)
        UserDefaults.standard.removeObject(forKey: "lockedTZ")
        UserDefaults.standard.removeObject(forKey: "originalTZ")
        UserDefaults.standard.removeObject(forKey: "originalTZAutomatic")
        locked = false
    }

    func toggleLock(_ on: Bool) {
        if on {
            if systemTZ != selectedCity.tz {
                switchTimeZone(to: selectedCity)
            } else {
                UserDefaults.standard.set(selectedCity.tz, forKey: "lockedTZ")
                locked = true
            }
        } else {
            locked = false
            UserDefaults.standard.removeObject(forKey: "lockedTZ")
        }
    }

    // MARK: - 测速

    func runSpeedTest(allowSystemPath: Bool = false) async {
        guard !speedRunning else { return }
        let mode = speedMode
        guard mode != .direct || allowSystemPath else { speedText = "直达测速需确认使用系统网络"; return }
        speedRunning = true
        defer { speedRunning = false }
        speedProgress = 0
        speedMbps = 0
        speedLatency = -1
        speedText = "核实测速路由…"
        guard let route = await Self.offMain({ Net.protectedRoute() }),
              let url = URL(string: "https://speed.cloudflare.com/__down?bytes=10000000") else {
            speedText = "保护路由暂未核实"
            return
        }
        let config: URLSessionConfiguration
        if mode == .direct {
            config = .ephemeral
            config.urlCredentialStorage = nil
            config.httpCookieStorage = nil
            config.urlCache = nil
        } else {
            guard await Net.verified(route, for: "speed.cloudflare.com"),
                  let protected = try? Net.configuration(port: route.port, timeout: 60, credentialID: route.diagnostic_id) else {
                speedText = "测速站的代理路径未核实"
                return
            }
            config = protected
        }
        config.timeoutIntervalForRequest = 60
        config.timeoutIntervalForResource = 65
        let probe = SpeedProbe()
        probe.onProgress = { [weak self] p, mbps in
            Task { @MainActor in
                guard let self, self.speedRunning else { return }
                self.speedProgress = min(0.99, p)
                self.speedText = String(format: "%.1f Mbps · %.0f%%", mbps, p * 100)
            }
        }
        let start = Date()
        let (received, latency, error) = await probe.download(url, configuration: config)
        let elapsed = max(0.001, Date().timeIntervalSince(start))
        guard let current = await Self.offMain({ Net.protectedRoute() }), current.matches(route) else {
            speedText = "测速期间保护路由变化，结果已作废"
            speedProgress = 0
            return
        }
        guard error == nil, received == 10_000_000 else {
            speedText = "测速未完成 · " + (error?.localizedDescription ?? "下载不完整")
            return
        }
        speedMbps = Double(received) * 8 / elapsed / 1_000_000
        speedProgress = 1
        speedLatency = latency
        let path = mode == .direct ? "系统路径" : "已核实代理"
        let delay = mode == .airport && latency >= 0 ? " · 首字节 \(latency) ms" : ""
        speedText = String(format: "↓ %.1f Mbps · %.1fs · %@%@", speedMbps, elapsed, path, delay)
    }
}

final class SpeedProbe: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private var continuation: CheckedContinuation<Void, Never>?
    private var written = 0
    private var latency = -1
    private var failure: Error?
    private var startTime = Date()
    var onProgress: ((Double, Double) -> Void)?

    func download(_ url: URL, configuration: URLSessionConfiguration) async -> (Int, Int, Error?) {
        guard url.scheme == "https", url.host == "speed.cloudflare.com" else { return (0, -1, URLError(.badURL)) }
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("EnvGuard", forHTTPHeaderField: "User-Agent")
        startTime = Date()
        await withCheckedContinuation { c in
            continuation = c
            session.downloadTask(with: request).resume()
        }
        return (written, latency, failure)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                    didWriteData bytesWritten: Int64, totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
        guard totalBytesWritten <= 10_000_000 else { downloadTask.cancel(); return }
        written = Int(totalBytesWritten)
        let elapsed = max(0.001, Date().timeIntervalSince(startTime))
        onProgress?(Double(written) / 10_000_000, Double(written) * 8 / elapsed / 1_000_000)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        if let item = metrics.transactionMetrics.last, let start = item.requestStartDate, let end = item.responseStartDate {
            latency = max(0, Int(end.timeIntervalSince(start) * 1000))
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {}

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        failure = error
        if (task.response as? HTTPURLResponse)?.statusCode != 200, failure == nil { failure = URLError(.badServerResponse) }
        continuation?.resume()
        continuation = nil
    }
}
