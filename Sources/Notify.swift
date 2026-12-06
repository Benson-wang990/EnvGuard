import Foundation
import UserNotifications
import AppKit

// MARK: - 系统通知（迁移自旧壳 UNUserNotificationCenter）
//
// 旧壳逻辑：轮询 state.json 的 events，对 notify=true 的事件推系统通知，
// 用 UserDefaults 里 notifiedEvents 数组按事件 id 去重。
// 这里保持同样的语义，只是把去重记录挪到环境通自己的 defaults 域。

struct GuardEventFull {
    var id: String
    var time: Date
    var kind: String
    var title: String
    var body: String
    var notify: Bool
}

/// 关键：应用自己处于前台（面板展开、点过菜单栏图标）时，**系统默认不显示横幅**。
/// 旧插件「AI保护IP监控」能弹，就是因为它实现了这个 delegate。
/// 没有 delegate 的应用会静默吞掉通知——`add()` 依然返回成功，日志里只有 delivered。
final class NotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler:
                                    @escaping (UNNotificationPresentationOptions) -> Void) {
        Notifier.shared.trace("willPresent id=\(notification.request.identifier)")
        completionHandler([.banner, .sound, .list])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        Notifier.shared.trace("tapped id=\(response.notification.request.identifier)")
        completionHandler()
    }
}

final class Notifier {

    static let shared = Notifier()

    /// delegate 必须强引用，否则会被立刻释放，前台静默的坑又回来了
    private let delegate = NotificationDelegate()

    private let seenKey = "notifiedEventIDs"
    private var seen: Set<String> = []
    private var seeded = false
    private var lastEngineNotice = Date.distantPast

    private(set) var allowed = false
    private(set) var denied = false
    private(set) var ready = false

    /// 必须在真正的 .app bundle 里跑，否则 UNUserNotificationCenter.current() 会抛异常
    var available: Bool { Bundle.main.bundleIdentifier != nil }

    var statusText: String {
        if !available { return "不可用" }
        if !ready { return "—" }
        if allowed { return "已开启" }
        return denied ? "已拒绝 · 点此去设置" : "未授权"
    }

    /// 授权入口：未决定就弹系统框，已拒绝就打开系统设置的通知面板
    func enable() {
        guard available else { return }
        if denied {
            if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
                NSWorkspace.shared.open(url)
            }
            return
        }
        request()
    }

    func bootstrap() {
        guard available else { return }
        ready = true
        seen = Set(UserDefaults.standard.stringArray(forKey: seenKey) ?? [])
        UNUserNotificationCenter.current().delegate = delegate

        UNUserNotificationCenter.current().getNotificationSettings { s in
            self.logLine("settings raw=\(s.authorizationStatus.rawValue) alert=\(s.alertSetting.rawValue) bundle=\(Bundle.main.bundlePath)")
            DispatchQueue.main.async {
                switch s.authorizationStatus {
                case .authorized, .provisional, .ephemeral:
                    self.allowed = true
                case .notDetermined:
                    self.request()
                default:
                    self.allowed = false
                    self.denied = true
                }
                self.logLine("resolved allowed=\(self.allowed)")
                self.broadcast()
            }
        }
    }

    func request() {
        guard available else { return }
        logLine("requestAuthorization called")
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { ok, err in
            DispatchQueue.main.async {
                self.logLine("request result ok=\(ok) err=\(String(describing: err))")
                self.allowed = ok
                if !ok { self.denied = true }
                self.broadcast()
            }
        }
    }

    private func broadcast() {
        NotificationCenter.default.post(name: .notifyStateChanged, object: nil)
    }

    /// 已在运行时被再次启动：给一条可见反馈，避免「点了没反应」
    func notifyAlreadyRunning() {
        guard available else { return }
        if !ready {
            bootstrap()
        }
        trace("reopen while running")
        post(title: "环境通正在运行",
             body: "图标在菜单栏右侧（盾牌），点一下即可展开面板。",
             id: "already-running")
    }

    func trace(_ s: String) { logLine(s) }

    /// 记录授权结果，便于排查（~/Library/Logs/EnvGuard-notify.log）
    private func logLine(_ s: String) {
        let path = NSHomeDirectory() + "/Library/Logs/EnvGuard-notify.log"
        let stamp = ISO8601DateFormatter().string(from: Date())
        let line = "[\(stamp)] \(s)\n"
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile()
            h.write(Data(line.utf8))
            h.closeFile()
        } else {
            try? line.write(toFile: path, atomically: true, encoding: .utf8)
        }
    }

    /// 每次轮询调用：只推「新出现且值得通知」的事件
    func dispatch(_ events: [GuardEventFull]) {
        guard ready, available else { return }
        let now = Date()

        // 首次接入：10 分钟以前的历史事件一律视为已通知，避免一次炸出十几条
        if !seeded {
            seeded = true
            for e in events where now.timeIntervalSince(e.time) > 600 {
                seen.insert(e.id)
            }
            persist()
        }

        var changed = false
        for e in events.sorted(by: { $0.time < $1.time }) {
            guard e.notify, !seen.contains(e.id) else { continue }
            seen.insert(e.id)
            changed = true
            if e.kind == "recovered" {
                // 恢复通知不弹悬浮卡，避免「刚弹完告警又弹恢复」的噪音
                post(title: e.title, body: e.body, id: e.id)
            } else {
                alert(title: e.title, body: e.body, key: e.id)
            }
        }
        if changed { persist() }
    }

    /// 引擎掉线：15 分钟内最多提醒一次
    func engineOffline() {
        guard ready, available else { return }
        guard Date().timeIntervalSince(lastEngineNotice) > 900 else { return }
        lastEngineNotice = Date()
        alert(title: "AI保护：监控引擎已离线",
              body: "环境通已尝试自动重启引擎，若持续离线请检查 python3 与 monitor.py",
              key: "engine-offline-\(Int(Date().timeIntervalSince1970 / 900))")
    }

    /// 引擎进程在但心跳停了：同样的 15 分钟节流
    func stall(pid: Int32, age: Double) {
        guard ready, available else { return }
        guard Date().timeIntervalSince(lastEngineNotice) > 900 else { return }
        lastEngineNotice = Date()
        alert(title: "AI保护：监控引擎无响应",
              body: "状态文件已 \(Int(age)) 秒未更新（pid \(pid)）。出口是否漂移无法判断，可在面板点「重启引擎」。",
              key: "engine-stall-\(Int(Date().timeIntervalSince1970 / 900))")
    }

    /// 告警统一出口：系统通知 + 右上角悬浮卡片。
    /// 系统横幅只有几秒、位置又正好被面板挡住，只靠它等于「没通知」。
    func alert(title: String, body: String, key: String) {
        post(title: title, body: body, id: key)
        // UN 未授权时补一条 osascript 通知：图标不同，但一定弹得出来
        if !allowed { scriptFallback(title: DisplayPrivacy.text(title), body: DisplayPrivacy.text(body)) }
        AlertWindow.shared.show(title: title, body: body, key: key)
    }

    /// 第二通道：授权被拒 / bundle 未注册时的兜底
    private func scriptFallback(title: String, body: String) {
        func esc(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
        }
        let src = "display notification \"\(esc(body))\" with title \"\(esc(title))\" sound name \"Ping\""
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", src]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        if (try? p.run()) != nil { logLine("fallback osascript title=\(title)") }
    }

    func post(title: String, body: String, id: String) {
        guard available else { return }
        let content = UNMutableNotificationContent()
        content.title = DisplayPrivacy.text(title)
        content.body = body.isEmpty ? " " : DisplayPrivacy.text(body)
        content.sound = .default
        let req = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req) { err in
            // 投递结果必须留痕：静默失败（bundle 未注册、权限被改）之前完全看不出来
            if let err = err {
                self.logLine("deliver failed id=\(id) err=\(err.localizedDescription)")
            } else {
                self.logLine("delivered id=\(id) title=\(title)")
            }
        }
    }

    private func persist() {
        // 只保留最近 200 条 id，防止无界增长
        if seen.count > 200 {
            let arr = Array(seen)
            seen = Set(arr.suffix(200))
        }
        UserDefaults.standard.set(Array(seen), forKey: seenKey)
    }
}

extension Notification.Name {
    static let notifyStateChanged = Notification.Name("EnvGuardNotifyStateChanged")
}
