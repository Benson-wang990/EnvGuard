// 使用本进程的菜单窗口和离线样本校验 UDP 取消及隐私开关。
import AppKit
import SwiftUI
import Combine
import Darwin
import Vision

@MainActor
private enum Trial {
    static let model: EnvModel = {
        let model = EnvModel(skipRefresh: true)
        model.header = PanelHeadline(title: "AI 出口稳定", kind: .stable, note: "本机 UDP 未测")
        model.flags = RiskItem.allCases.map { PurityFlag(name: $0.rawValue, verdict: .no) }
        model.checks = [CheckRow(title: "DNS", text: "本地样本", status: .ok), .untestedUDP, CheckRow(title: "IPv6", text: "本地样本", status: .warn)]
        return model
    }()

    struct Failure: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }

    static func statusButton(_ view: NSView?) -> NSStatusBarButton? {
        guard let view else { return nil }
        if let button = view as? NSStatusBarButton { return button }
        return view.subviews.lazy.compactMap { statusButton($0) }.first
    }

    static var panel: NSWindow? {
        NSApp.windows.first { $0.isVisible && String(describing: type(of: $0)).contains("MenuBarExtraWindow") }
    }

    static func buttonCenter(_ w: NSWindow, _ id: String) throws -> NSPoint? {
        guard let v = w.contentView, let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { return nil }
        v.layoutSubtreeIfNeeded()
        v.cacheDisplay(in: v.bounds, to: rep)
        guard let img = rep.cgImage else { return nil }
        // 从本窗口的实际绘制结果定位按钮，同时校验它的文字确实可见。
        let request = VNRecognizeTextRequest()
        request.recognitionLanguages = ["zh-Hans", "en-US"]
        request.usesLanguageCorrection = false
        request.recognitionLevel = .accurate
        try VNImageRequestHandler(cgImage: img).perform([request])
        let observations = request.results ?? []
        let patterns = ["udp.request": "[测測]\\s*UDP", "udp.cancel": "取\\s*消", "udp.start": "[开開]\\s*始\\s*[检檢]\\s*[测測]",
                        "guard.points": "站\\s*[点點]\\s*明(?:\\s*[细細])?"]
        guard let pattern = patterns[id] else { return nil }
        for observation in observations {
            guard let t = observation.topCandidates(1).first,
                  let range = t.string.range(of: pattern, options: [.regularExpression, .backwards, .caseInsensitive]),
                  let box = try t.boundingBox(for: range)?.boundingBox else { continue }
            let x = v.bounds.minX + (id == "guard.points" ? box.minX * v.bounds.width - 8 : box.midX * v.bounds.width)
            let y = v.bounds.minY + (v.isFlipped ? 1 - box.midY : box.midY) * v.bounds.height
            return v.convert(NSPoint(x: x, y: y), to: nil)
        }
        return nil
    }

    static func find(_ id: String) throws -> (NSWindow, NSPoint)? {
        guard let w = panel, let p = try buttonCenter(w, id) else { return nil }
        return (w,p)
    }

    static func waitFor(_ id: String) async throws -> (NSWindow, NSPoint) {
        for _ in 0..<6 {
            if let result = try find(id) { return result }
            try await Task.sleep(nanoseconds: 120_000_000)
        }
        throw Failure("未找到控件 " + id)
    }

    static func click(_ id: String) async throws {
        let (w,location) = try await waitFor(id)
        try await click(window: w, at: location)
    }

    static func click(window w: NSWindow, at location: NSPoint) async throws {
        let uptime = ProcessInfo.processInfo.systemUptime
        func event(_ type: NSEvent.EventType) -> NSEvent {
            NSEvent.mouseEvent(with: type, location: location, modifierFlags: [], timestamp: uptime,
                               windowNumber: w.windowNumber, context: nil, eventNumber: 1,
                               clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)!
        }
        // 事件仅投递给带指定窗口编号的本测试进程。
        NSApp.postEvent(event(.leftMouseDown), atStart: false)
        NSApp.postEvent(event(.leftMouseUp), atStart: false)
        try await Task.sleep(nanoseconds: 240_000_000)
    }

    static func privacySample(_ name: String, ip: String, dns: String) {
        let date = Date()
        model.exitIP = ip
        model.headCity = name
        model.placeLine = name + " City"
        model.ispLine = name + " Transit"
        model.asnLine = "AS64496"
        model.ipTZ = "America/Los_Angeles"
        model.selectedCity = TZStore.city(forTimeZone: model.ipTZ)
        model.score = 81
        model.scoreLabel = "本机估算"
        model.header = PanelHeadline(title: "AI 出口稳定", kind: .stable, ipSummary: model.ipSummary)
        model.checks = [CheckRow(title: "DNS", text: dns + " · resolver.unit.example · " + name, status: .ok,
                                dnsNames: [dns, "resolver.unit.example"]), .untestedUDP,
                        CheckRow(title: "IPv6", text: "2001:db8::42", status: .warn),
                        CheckRow(title: "Claude", text: ip, status: .ok)]
        model.details = [DetailRow(key: "AI 守护节点", value: name + " Node"),
                         DetailRow(key: "反查 PTR", value: "reverse.fixture.example", dnsNames: ["reverse.fixture.example"]),
                         DetailRow(key: "本机 UDP 映射", value: dns)]
        var g = GuardSnapshot()
        g.loaded = true
        g.engineAlive = true
        g.engineInstance = "离线样本"
        g.engineVersion = Guard.engineVersion
        g.heartbeatAt = date
        g.checkedAt = date
        g.lastValidAt = date
        g.sampleTime = date
        g.status = "stable"
        g.sampleKind = "ok"
        g.completeCoverage = true
        g.baselineIP = ip
        g.currentIP = ip
        g.lastValidIP = ip
        g.message = name + " " + ip
        g.requiredHosts = ["claude.ai", "api.anthropic.com", "api.openai.com", name + ".example"]
        g.points = g.requiredHosts.map { GuardPoint(host: $0, ip: ip, error: nil, lastValidAt: date) }
        g.events = [GuardEvent(id: "本地样本", time: date, kind: "recovered", title: name + " Event", body: ip)]
        g.enforcement = GuardEnforcement(time: date, status: "partial", reason: name, programs: [name], remaining: [], unverified: [])
        model.guardSnapshot = g
        model.guardError = name + " Error"
        model.tzError = name + " Clock"
    }

    static func readText(_ image: CGImage) throws -> String {
        let request = VNRecognizeTextRequest()
        request.recognitionLanguages = ["zh-Hans", "en-US"]
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.minimumTextHeight = 0.004
        try VNImageRequestHandler(cgImage: image).perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }
            .joined(separator: " ").lowercased().filter { $0.isLetter || $0.isNumber }
    }

    static func windowImage(_ window: NSWindow) throws -> CGImage {
        guard let view = window.contentView, let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else {
            throw Failure("无法读取测试面板")
        }
        view.layoutSubtreeIfNeeded()
        view.cacheDisplay(in: view.bounds, to: rep)
        guard let cg = rep.cgImage else { throw Failure("无法取得菜单窗口图像") }
        return cg
    }

    static func checkMenu(_ button: NSStatusBarButton) throws {
        // 系统可能把 SwiftUI 标签绘为按钮图像，文字也可能放在辅助功能标签中。
        let titles = [button.title, button.attributedTitle.string, button.accessibilityLabel() ?? ""]
        if titles.contains(where: { $0.contains(model.menuBarText) }) { return }
        guard let window = button.window else { throw Failure("无法读取测试菜单栏按钮") }
        let text = try readText(windowImage(window))
        guard text.contains("utc"), text.contains("81") else {
            throw Failure("菜单栏缺少示例时区或评分：" + text)
        }
    }

    static func requirePrivate(_ image: CGImage) throws {
        let text = try readText(image)
        let addresses = ["203011342", "1985110053", "1920251", "2001db8", "resolverunitexample", "reversefixtureexample"]
        guard !addresses.contains(where: { text.contains($0) }), text.contains("81"), text.contains("dns"),
              text.contains("utc"), text.contains("ransit"), text.contains("city") else {
            throw Failure("公开资料不可读或地址仍然可见：" + text)
        }
    }

    static func clickEye(_ window: NSWindow) async throws {
        guard let v = window.contentView else { throw Failure("面板缺失") }
        // 两个直径 30 点的按钮位于右侧；眼睛紧邻刷新。鼠标事件仅交给验收窗口。
        let p = NSPoint(x: v.bounds.maxX - 67, y: v.isFlipped ? v.bounds.minY + 34 : v.bounds.maxY - 34)
        try await click(window: window, at: v.convert(p, to: nil))
    }

    static func runPrivacy() async throws {
        if model.hidesSensitiveInfo { model.toggleDisplayPrivacy() }
        defer { if model.hidesSensitiveInfo { model.toggleDisplayPrivacy() } }
        privacySample("COBALT", ip: "203.0.113.42", dns: "198.51.100.53")
        try await Task.sleep(nanoseconds: 450_000_000)
        guard let button = NSApp.windows.compactMap({ statusButton($0.contentView) }).first else {
            throw Failure("未找到测试菜单栏")
        }
        var starts = 0
        let sub = model.$nativeUDPBusy.sink { if $0 { starts += 1 } }
        defer { sub.cancel() }
        button.performClick(nil)
        for _ in 0..<16 where panel == nil { try await Task.sleep(nanoseconds: 100_000_000) }
        guard let w = panel else {
            let names = NSApp.windows.map { "\(type(of: $0)) visible=\($0.isVisible)" }.joined(separator: "、")
            throw Failure("测试面板未打开 \(button.title) \(names)")
        }
        try await Task.sleep(nanoseconds: 160_000_000)
        let before = try readText(windowImage(w))
        guard before.contains("cobalt"), before.contains("1985110053") else {
            throw Failure("显示状态未读到已知 DNS 或位置：" + before)
        }
        try checkMenu(button)
        let expectedMenu = model.menuBarText
        try await clickEye(w)
        guard model.hidesSensitiveInfo, EnvModel(skipRefresh: true).hidesSensitiveInfo,
              model.menuBarText == expectedMenu, expectedMenu.contains("UTC"), expectedMenu.contains("81分") else {
            throw Failure("点击后开关、记忆或菜单栏不符")
        }
        try checkMenu(button)
        try requirePrivate(windowImage(w))
        try await click("guard.points")
        let pointsImage = try windowImage(w)
        try requirePrivate(pointsImage)
        guard try readText(pointsImage).contains("claudeapi") else { throw Failure("未看到展开后的四站明细") }
        if let alert = AlertWindow.shared.previewImage(title: "COBALT", body: "198.51.100.53"),
           let data = alert.tiffRepresentation, let cg = NSBitmapImageRep(data: data)?.cgImage {
            let notice = try readText(cg)
            guard notice.contains("cobalt"), !notice.contains("1985110053") else {
                throw Failure("告警标题或地址遮罩不符合预期")
            }
        } else { throw Failure("无法读取离线告警预览") }
        try await click("guard.points")
        model.showDetails = true
        privacySample("VESPER", ip: "192.0.2.51", dns: "198.51.100.53")
        try await Task.sleep(nanoseconds: 240_000_000)
        try requirePrivate(windowImage(w))
        let renderer = ImageRenderer(content: ContentView(m: model, scrollable: false))
        renderer.scale = 3
        guard let full = renderer.cgImage else { throw Failure("展开明细的完整面板无法绘制") }
        if let path = ProcessInfo.processInfo.environment["ENVGUARD_PRIVATE_PREVIEW"] {
            try NSBitmapImageRep(cgImage: full).representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        try requirePrivate(full)
        let details = try readText(full)
        guard details.contains("vespernode"), details.contains("vesperevent") else { throw Failure("节点名或历史事件被误遮：" + details) }
        button.performClick(nil)
        try await Task.sleep(nanoseconds: 160_000_000)
        guard panel == nil else { throw Failure("测试面板未收起") }
        button.performClick(nil)
        try await Task.sleep(nanoseconds: 280_000_000)
        guard let reopened = panel else { throw Failure("测试面板未再次打开") }
        try requirePrivate(windowImage(reopened))
        try await clickEye(reopened)
        guard !model.hidesSensitiveInfo, !EnvModel(skipRefresh: true).hidesSensitiveInfo, starts == 0,
              try readText(windowImage(reopened)).contains("1920251") else {
            throw Failure("再次点击未显示当前资料，或启动了 UDP")
        }
        try checkMenu(button)
        print("原生实点通过，IP 与 DNS 的遮罩可切换、刷新和重开；城市、节点、运营商、ASN、时区、评分和监测信息均可见。UDP 任务为零。")
    }

    static func run() async throws {
        let seen = NSApp.windows.compactMap { statusButton($0.contentView) }
        guard let button = seen.first else {
            throw Failure("未找到本进程的菜单栏按钮：" + NSApp.windows.map { String(describing: type(of: $0)) }.joined(separator: "、"))
        }
        var starts = 0
        let subscription = model.$nativeUDPBusy.sink { if $0 { starts += 1 } }
        defer { subscription.cancel() }
        button.performClick(nil)
        _ = try await waitFor("udp.request")
        try await click("udp.request")
        _ = try await waitFor("udp.cancel")
        guard try find("udp.start") != nil else { throw Failure("确认项缺少开始按钮") }
        model.now = Date()
        model.checks = model.checks.map { CheckRow(title: $0.title, text: $0.text, status: $0.status, summary: $0.summary) }
        try await Task.sleep(nanoseconds: 160_000_000)
        try await click("udp.cancel")
        _ = try await waitFor("udp.request")
        guard try find("udp.cancel") == nil && find("udp.start") == nil else { throw Failure("点击取消后确认区仍在") }
        try await click("udp.request")
        let (window,_) = try await waitFor("udp.cancel")
        let esc = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                   windowNumber: window.windowNumber, context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}",
                                   isARepeat: false, keyCode: 53)!
        NSApp.postEvent(esc, atStart: false)
        try await Task.sleep(nanoseconds: 220_000_000)
        if !window.isVisible { button.performClick(nil) }
        _ = try await waitFor("udp.request")
        guard try find("udp.cancel") == nil && starts == 0 && model.checks.first(where: { $0.title == "WebRTC" })?.text == CheckRow.untestedUDP.text
        else { throw Failure("取消后状态或 UDP 启动次数不符") }
        print("真实菜单栏窗口：鼠标点开、刷新行后取消、再次点开、Esc 取消均通过；UDP 任务启动 0 次")
    }
}

final class TrialDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 550_000_000)
            do {
                if ProcessInfo.processInfo.environment["ENVGUARD_PRIVACY_TRIAL"] == "1" { try await Trial.runPrivacy() }
                else { try await Trial.run() }
                exit(0)
            }
            catch { print(error.localizedDescription); exit(1) }
        }
    }
}

@main
struct PanelTrialApp: App {
    @NSApplicationDelegateAdaptor(TrialDelegate.self) var delegate
    @StateObject private var model = Trial.model
    var body: some Scene {
        MenuBarExtra {
            ContentView(m: model)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "square.dashed")
                Text(model.menuBarText)
            }
        }
        .menuBarExtraStyle(.window)
    }
}
