import SwiftUI
import AppKit
import UserNotifications

// MARK: - 命令行模式判定

/// 参数校验放在最前面：旧版对「参数写错」不做任何拦截，会静默进入 GUI，
/// 于是 `EnvGuard --menubar`（少了 --snapshot）就变成第二个 App 实例。
enum CLI {
    static let args = Array(CommandLine.arguments.dropFirst())
    /// 需要 `--snapshot <png>` 前置的模式开关：它们自己不渲染，单独给出时必然写错。
    static let snapshotModes: Set<String> = [
        "--live", "--details", "--menubar", "--refreshall", "--speed",
        "--probe-node", "--alert-show"
    ]
    /// 自带一个输出路径的开关。
    static let pathModes: Set<String> = ["--badge", "--alert-shot"]
    static let known: Set<String> = snapshotModes
        .union(pathModes)
        .union(["--snapshot", "--notify-test"])

    /// 有任何 `--` 参数即视作命令行模式：GUI 模式由 launchd/访达启动，不带参数。
    static var isCommandLine: Bool { args.contains { $0.hasPrefix("--") } }

    static var snapshotPath: String? {
        guard let i = args.firstIndex(of: "--snapshot"), i + 1 < args.count,
              !args[i + 1].hasPrefix("--") else { return nil }
        return args[i + 1]
    }

    static let usage = """
    用法：
      EnvGuard                                        启动菜单栏 App
      EnvGuard --snapshot <png> [--live] [--details]  渲染面板截图
      EnvGuard --snapshot <png> --menubar             打印菜单栏派生状态
      EnvGuard --snapshot <png> --refreshall          打印刷新耗时与结果
      EnvGuard --snapshot <png> --badge <png>         单独渲染告警图标
      EnvGuard --snapshot <png> --alert-shot <png> [--alert-show]
      EnvGuard --snapshot <png> --speed | --probe-node
      EnvGuard --notify-test                          打印通知设置并投递测试

    --menubar / --refreshall / --speed / --probe-node / --badge / --alert-shot
    / --alert-show 必须配合 --snapshot 使用；单独给出会退化成第二个 App 实例。
    """

    /// 返回 nil 表示参数合法（空参数 = GUI 模式）。
    static func validationError() -> String? {
        guard !args.isEmpty else { return nil }
        let unknown = args.filter { $0.hasPrefix("--") && !known.contains($0) }
        if !unknown.isEmpty { return "未知参数：" + unknown.joined(separator: " ") }
        if args.contains("--notify-test") {
            return args.count == 1 ? nil : "--notify-test 不能与其它参数一起使用"
        }
        for flag in pathModes {
            if let i = args.firstIndex(of: flag) {
                guard i + 1 < args.count, !args[i + 1].hasPrefix("--") else {
                    return "\(flag) 后面需要一个输出路径"
                }
            }
        }
        guard snapshotPath != nil else {
            let modes = args.filter { snapshotModes.contains($0) || $0 == "--snapshot" }
            return modes.isEmpty ? "参数无法识别"
                                 : "\(modes.joined(separator: " ")) 必须配合 --snapshot <png> 使用"
        }
        return nil
    }
}

// MARK: - 单实例保护

/// 菜单栏常驻 App 只能有一份：两份实例会各自刷新状态、各自发通知，
/// 告警卡与系统通知都会重复（2026-11-22 实测过）。
/// 命令行模式不加锁，它们本就要与常驻实例并存。
enum SingleInstance {
    private static var fd: Int32 = -1

    /// 拿到锁返回 true；已被别的实例占用返回 false。
    static func claim() -> Bool {
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AIExitIPGuard")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let path = dir.appendingPathComponent("app.lock").path
        let handle = open(path, O_CREAT | O_RDWR, 0o600)
        guard handle >= 0 else { return true }   // 锁文件不可用时不阻挡启动
        if flock(handle, LOCK_EX | LOCK_NB) == 0 {
            fd = handle
            return true
        }
        close(handle)
        return false
    }

    static func activateExisting() {
        guard let id = Bundle.main.bundleIdentifier else { return }
        NSRunningApplication.runningApplications(withBundleIdentifier: id)
            .first { $0.processIdentifier != getpid() }?
            .activate(options: [.activateAllWindows])
    }
}

// MARK: - 预览快照（仅用于开发期视觉校验）

enum Snapshot {
    static var requestedPath: String? {
        guard let i = CommandLine.arguments.firstIndex(of: "--snapshot"), i + 1 < CommandLine.arguments.count else { return nil }
        return CommandLine.arguments[i + 1]
    }
    static var live: Bool { CommandLine.arguments.contains("--live") }

    @MainActor
    static func run(_ path: String) {
        let m = EnvModel(skipRefresh: true)
        // 单独渲染菜单栏告警图标，便于在深/浅色菜单栏下核对对比度
        if let i = CommandLine.arguments.firstIndex(of: "--badge"), i + 1 < CommandLine.arguments.count {
            let out = CommandLine.arguments[i + 1]
            let w = 320, h = 288
            if let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h,
                                          bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                          isPlanar: false, colorSpaceName: .deviceRGB,
                                          bytesPerRow: 0, bitsPerPixel: 0) {
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
                NSColor.darkGray.setFill()
                NSRect(x: 0, y: 0, width: w, height: h).fill()
                StatusBadge.alert.draw(in: NSRect(x: 0, y: 0, width: w, height: h))
                NSGraphicsContext.restoreGraphicsState()
                try? rep.representation(using: .png, properties: [:])?
                    .write(to: URL(fileURLWithPath: out))
                print("badge saved \(out)")
            }
            NSApp.terminate(nil)
            return
        }
        if CommandLine.arguments.contains("--alert-show") {
            // 真弹一次悬浮卡片，3 秒后把窗口状态打出来（无截屏权限时的替代核对）
            Task { @MainActor in
                Notifier.shared.bootstrap()
                AlertWindow.shared.show(title: "AI保护：出口 IP 已变化",
                                        body: "示例基准 192.0.2.10，当前观测 198.51.100.20。",
                                        key: "debug-\(UUID().uuidString)", cooldown: 0, autoDismiss: 8)
                try? await Task.sleep(nanoseconds: 2_500_000_000)
                let w = NSApp.windows.first(where: { $0 is AlertPanel })
                let meta = NSScreen.screens.map { "\($0.localizedName)=\(NSStringFromRect($0.visibleFrame))" }
                print("ALERT windows=\(NSApp.windows.filter { $0 is AlertPanel }.count) "
                      + "visible=\(w?.isVisible ?? false) frame=\(NSStringFromRect(w?.frame ?? .zero)) "
                      + "level=\(w?.level.rawValue ?? -1) screens=\(meta)")
                NSApp.terminate(nil)
            }
            return
        }
        if let i = CommandLine.arguments.firstIndex(of: "--alert-shot"), i + 1 < CommandLine.arguments.count {
            let out = CommandLine.arguments[i + 1]
            let img = AlertWindow.shared.previewImage(
                title: "AI保护：出口 IP 已变化",
                body: "示例基准 192.0.2.10，各站点本轮观测为 198.51.100.20。")
            if let tiff = img?.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
               let png = rep.representation(using: .png, properties: [:]) {
                try? png.write(to: URL(fileURLWithPath: out))
                print("alert card saved \(out)")
            } else {
                print("alert card render failed")
            }
            NSApp.terminate(nil)
            return
        }
        if CommandLine.arguments.contains("--speed") {
            Task { @MainActor in
                await m.refresh()
                print("ip=\(DisplayPrivacy.text(m.exitIP)) score=\(m.score) clash=\(DisplayPrivacy.text(m.checks.last?.text ?? ""))")
                await m.runSpeedTest()
                print("speedtest: \(DisplayPrivacy.text(m.speedText, dnsNames: m.dnsNames))")
                NSApp.terminate(nil)
            }
            return
        }
        if CommandLine.arguments.contains("--probe-node") {
            Task.detached {
                print(Net.protectedRoute() == nil ? "受保护路由未核实" : "已核实本机受保护路由")
                await MainActor.run { NSApp.terminate(nil) }
            }
            return
        }
        if CommandLine.arguments.contains("--menubar") {
            // 菜单栏文字/图标无法截屏复核，这里把派生结果打出来
            Task { @MainActor in
                m.refreshGuard(readOnly: true)
                print("MENUBAR paused=\(m.guardPaused) alerting=\(m.isAlerting) symbol=\(m.menuBarSymbol) text=\(m.menuBarText) headline=\(m.headline)")
                NSApp.terminate(nil)
            }
            return
        }
        if CommandLine.arguments.contains("--refreshall") {
            Task { @MainActor in
                print("before: guard_status=\(m.guardSnapshot.status) guard_ip=\(DisplayPrivacy.text(m.guardSnapshot.currentIP ?? "-"))")
                let t0 = Date()
                m.refreshAll()
                var waited = 0.0
                while (m.refreshing || m.guardBusy) && waited < 90 {
                    try? await Task.sleep(nanoseconds: 200_000_000)
                    waited += 0.2
                }
                let el = Date().timeIntervalSince(t0)
                let node = m.details.first(where: { $0.key == "Clash 节点" })?.value ?? "—"
                let checkedAge = m.guardSnapshot.checkedAt.map { Date().timeIntervalSince($0) } ?? -1
                print(String(format: "elapsed=%.1fs ip=%@ city=%@ score=%d node=%@",
                             el, DisplayPrivacy.text(m.exitIP), m.headCity, m.score, DisplayPrivacy.text(node)))
                print(String(format: "after: guard_status=%@ guard_ip=%@ checkedAgo=%.0fs targets=%@",
                             m.guardSnapshot.status, DisplayPrivacy.text(m.guardSnapshot.currentIP ?? "-"), checkedAge, m.guardTargets.map(String.init) ?? "未核实"))
                NSApp.terminate(nil)
            }
            return
        }
        if live {
            Task { @MainActor in
                await m.refresh()
                Notifier.shared.bootstrap()
                try? await Task.sleep(nanoseconds: 1_200_000_000)
                m.notifyAllowed = Notifier.shared.allowed
                m.notifyText = Notifier.shared.statusText
                if CommandLine.arguments.contains("--details") { m.showDetails = true }
                render(m, path)
                NSApp.terminate(nil)
            }
        } else {
            m.loadSample()
            render(m, path)
            NSApp.terminate(nil)
        }
    }

    @MainActor
    static func render(_ m: EnvModel, _ path: String) {
        let view = ContentView(m: m, scrollable: false)
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        guard let img = renderer.nsImage,
              let tiff = img.tiffRepresentation,
              let rep = NSBitmapImageRep(data: tiff),
              let png = rep.representation(using: .png, properties: [:]) else {
            print("render failed")
            return
        }
        try? png.write(to: URL(fileURLWithPath: path))
        print("saved \(path)")
        print("report: \(DisplayPrivacy.text(m.report, dnsNames: m.dnsNames))")
        for c in m.checks { print("  [\(c.status)] \(c.title) — \(DisplayPrivacy.text(c.text, dnsNames: m.dnsNames))") }
        print("  flags: " + m.flags.map { "\($0.name)=\($0.verdict.text)" }.joined(separator: " "))
        // 细节区文字无法从截图逐行核对，直接打出来
        if CommandLine.arguments.contains("--details") {
            for d in m.details { print("  · \(d.key) — \(DisplayPrivacy.text(d.value, dnsNames: m.dnsNames))") }
        }
    }
}

extension EnvModel {
    convenience init(preview: Bool) {
        self.init(skipRefresh: true)
        if preview { loadSample() }
    }
    func loadSample() {
        exitIP = "203.0.113.30"
        headCity = "纽约"
        score = 100
        scoreLabel = "极度纯净"
        residential = true
        placeLine = "纽约 · 美国"
        ispLine = "示例运营商"
        asnLine = "AS64496 示例网络"
        flags = [
            PurityFlag(name: "VPN", verdict: .no), PurityFlag(name: "代理", verdict: .no),
            PurityFlag(name: "Tor", verdict: .no), PurityFlag(name: "机器人", verdict: .no),
            PurityFlag(name: "滥用", verdict: .unknown), PurityFlag(name: "机房", verdict: .no)
        ]
        checks = [
            CheckRow(title: "DNS", text: "出口 —", status: .warn),
            CheckRow(title: "WebRTC", text: "无映射地址 · 已阻断", status: .ok),
            CheckRow(title: "IPv6", text: "没有公网 IPv6", status: .ok),
            CheckRow(title: "Claude", text: "较慢 · 1553 ms · 看到 US", status: .warn),
            CheckRow(title: "Clash", text: "端口 7897 正常 · TUN 已开", status: .ok)
        ]
        details = [
            DetailRow(key: "出口 IP", value: "203.0.113.30"),
            DetailRow(key: "地区", value: "New York New York United States"),
            DetailRow(key: "ASN", value: "AS64496 示例网络"),
            DetailRow(key: "IP 时区", value: "America/New_York")
        ]
        selectedCity = TZStore.cities[1]
        ipTZ = "America/New_York"
        header = PanelHeadline(title: "AI 出口稳定", kind: .stable, ipSummary: ipSummary)
        systemTZ = "America/New_York"
        autoTZ = false
        locked = true
        speedMode = .residential
        speedText = "↓ 182.4 Mbps · 10.0 MB / 0.4s"
        lastCheck = Date()
        showDetails = false
    }
}

// MARK: - 通知自检（--notify-test）

enum NotifyProbe {
    static var requested: Bool { CommandLine.arguments.contains("--notify-test") }

    @MainActor
    static func run() {
        Notifier.shared.bootstrap()
        // 把通知设置的全部开关打出来：「投递成功但看不到弹窗」通常就藏在 alertStyle / 通知中心关闭里
        UNUserNotificationCenter.current().getNotificationSettings { s in
            print("""
            settings auth=\(s.authorizationStatus.rawValue) \
            alertSetting=\(s.alertSetting.rawValue) alertStyle=\(s.alertStyle.rawValue) \
            center=\(s.notificationCenterSetting.rawValue) sound=\(s.soundSetting.rawValue) \
            badge=\(s.badgeSetting.rawValue) preview=\(s.showPreviewsSetting.rawValue) \
            lock=\(s.lockScreenSetting.rawValue) critical=\(s.criticalAlertSetting.rawValue)
            """)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
            print("notify available=\(Notifier.shared.available) allowed=\(Notifier.shared.allowed)")
            // 让本应用变成前台，复现「面板展开时收到告警」的场景：
            // 没有 delegate 时这里会被系统静默吞掉
            NSApp.activate(ignoringOtherApps: true)
            Notifier.shared.alert(title: "环境通：通知已接通",
                                  body: "看到这条横幅 + 右上角悬浮卡片，表示 AI 保护告警会以系统通知推送。",
                                  key: "test-\(UUID().uuidString)")
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                UNUserNotificationCenter.current().getDeliveredNotifications { list in
                    let titles = list.map { $0.request.content.title }
                    print("delivered count=\(list.count) titles=\(DisplayPrivacy.text(String(describing: titles.suffix(3))))")
                    DispatchQueue.main.async {
                        print("final allowed=\(Notifier.shared.allowed)")
                        NSApp.terminate(nil)
                    }
                }
            }
        }
    }
}

// MARK: - 菜单栏告警图标

/// 告警态图标：黑色圆角底纹 + 白色加粗感叹号。
/// 用画出来的 NSImage（isTemplate=false）而不是 SF Symbol —— 符号会被菜单栏强制
/// 单色模板渲染，做不出「黑底白字」的对比度，告警时看不出来。
enum StatusBadge {
    static let alert: NSImage = {
        let size = NSSize(width: 20, height: 18)
        let img = NSImage(size: size, flipped: false) { rect in
            let path = NSBezierPath(roundedRect: rect.insetBy(dx: 0.5, dy: 0.5),
                                    xRadius: 4.5, yRadius: 4.5)
            NSColor.black.setFill()
            path.fill()
            // 极细亮边：深色菜单栏上没有它，黑底会糊进背景
            NSColor(white: 1.0, alpha: 0.55).setStroke()
            path.lineWidth = 1
            path.stroke()
            let attrs: [NSAttributedString.Key: Any] = [
                .font: NSFont.systemFont(ofSize: 13.5, weight: .black),
                .foregroundColor: NSColor.white
            ]
            let mark = NSAttributedString(string: "!", attributes: attrs)
            let sz = mark.size()
            mark.draw(at: NSPoint(x: (size.width - sz.width) / 2,
                                  y: (size.height - sz.height) / 2 + 0.5))
            return true
        }
        img.isTemplate = false
        return img
    }()
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        if let path = Snapshot.requestedPath {
            DispatchQueue.main.async { Snapshot.run(path) }
            return
        }
        // GUI 模式才抢单实例锁；命令行模式在上面已经提前返回。
        if !CLI.isCommandLine, !SingleInstance.claim() {
            SingleInstance.activateExisting()
            print("环境通已在运行，本次启动已退出")
            NSApp.terminate(nil)
            return
        }
        if NotifyProbe.requested {
            DispatchQueue.main.async { NotifyProbe.run() }
        }
    }

    /// 双击已运行的 App（或在访达里再次打开）时的反馈
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Notifier.shared.notifyAlreadyRunning()
        return false
    }
}

@main
struct EnvGuardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = EnvModel()

    init() {
        // 参数写错时立刻说清楚，而不是默默启动一个重复的 App。
        if let error = CLI.validationError() {
            FileHandle.standardError.write(Data((error + "\n\n" + CLI.usage + "\n").utf8))
            exit(2)
        }
        if !CLI.isCommandLine, CLI.args.contains(where: { !$0.hasPrefix("--") }) {
            FileHandle.standardError.write(Data(("多余的可执行参数：" + CLI.args.joined(separator: " ")
                                                 + "\n\n" + CLI.usage + "\n").utf8))
            exit(2)
        }
    }

    var body: some Scene {
        MenuBarExtra {
            ContentView(m: model)
        } label: {
            HStack(spacing: 4) {
                if model.isAlerting {
                    Image(nsImage: StatusBadge.alert)
                        .renderingMode(.original)
                } else {
                    Image(systemName: model.menuBarSymbol)
                }
                Text(model.menuBarText)
            }
        }
        .menuBarExtraStyle(.window)
    }
}

extension EnvModel {
    var isAlerting: Bool { !headlinePaused && !headlineOK && !headlineUnverified }

    var menuBarSymbol: String {
        if isAlerting { return "exclamationmark.shield.fill" }
        if guardPaused { return "pause.circle.fill" }
        if headlineUnverified { return "questionmark.circle" }
        return "checkmark.shield.fill"
    }
}
