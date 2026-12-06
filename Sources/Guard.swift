import Foundation
import Darwin

struct GuardEvent: Identifiable {
    let id: String
    var time: Date
    var kind: String
    var title: String
    var body: String
}

struct GuardPoint: Identifiable {
    var id: String { host }
    let host: String
    let ip: String?
    let error: String?
    let lastValidAt: Date?
    var service: String {
        switch host {
        case "api.anthropic.com": return "Claude API / Claude Code"
        case "claude.ai": return "Claude 网页"
        case "platform.claude.com": return "Claude 开发平台"
        case "api.openai.com": return "OpenAI API / Codex 的 API 路径"
        default: return host
        }
    }
}

struct GuardEnforcement {
    let time: Date?
    let status: String
    let reason: String
    let programs: [String]
    let remaining: [String]
    let unverified: [String]

    var summary: String {
        switch status {
        case "no_targets": return "未发现正在运行的受保护程序"
        case "confirmed": return programs.isEmpty ? "处置结果未核实" : "已核实退出：" + programs.joined(separator: "、")
        case "partial", "unverified":
            var parts = [String]()
            if !programs.isEmpty { parts.append("已退出：" + programs.joined(separator: "、")) }
            if !remaining.isEmpty { parts.append("仍在运行：" + remaining.joined(separator: "、")) }
            if !unverified.isEmpty { parts.append("未核实：" + unverified.joined(separator: "、")) }
            return parts.isEmpty ? "处置结果未核实" : parts.joined(separator: " · ")
        default: return "历史处置结果未核实"
        }
    }
}

struct GuardSnapshot {
    var loaded = false
    var status = "unknown"
    var message = ""
    var paused = false
    var baselineIP: String?
    var baselineNode: String?
    var baselineTime: Date?
    var currentIP: String?
    var node: String?
    var candidateCount = 0
    var candidateIP: String?
    var candidateAt: Date?
    var enginePID: Int32 = 0
    var engineVersion = ""
    var engineInstance: String?
    var engineStartedUS: UInt64?
    var engineAlive = false
    var heartbeatAt: Date?
    var checkedAt: Date?
    var lastValidAt: Date?
    var lastValidIP: String?
    var sampleTime: Date?
    var latestWake: Date?
    var sampleKind = ""
    var completeCoverage = false
    var requiredHosts = [String]()
    var events = [GuardEvent]()
    var enforcement: GuardEnforcement?
    var points = [GuardPoint]()
    var alertActive = false
    var alertKind: String?
    var quarantine = false

    static func age(_ date: Date?) -> Double {
        guard let date else { return -1 }
        let value = Date().timeIntervalSince(date)
        return value.isFinite && value >= 0 ? value : -1
    }

    static func ageText(_ date: Date?) -> String {
        let seconds = age(date)
        if seconds < 0 { return "无有效记录" }
        if seconds < 60 { return "\(Int(seconds)) 秒前" }
        if seconds < 3600 { return "\(Int(seconds / 60)) 分钟前" }
        if seconds < 86400 { return "\(Int(seconds / 3600)) 小时前" }
        return date?.formatted(date: .abbreviated, time: .shortened) ?? "无有效记录"
    }

    var heartbeatAge: Double { Self.age(heartbeatAt) }
    var checkedAge: Double { Self.age(checkedAt) }
    var heartbeatText: String { paused ? "已暂停" : Self.ageText(heartbeatAt) }
    var checkedText: String { Self.ageText(checkedAt) }
    var lastValidText: String { Self.ageText(lastValidAt) }
    var currentEngine: Bool { engineVersion == Guard.engineVersion && engineInstance != nil }
    var heartbeatLevel: Int {
        if paused { return 1 }
        if heartbeatAge > 90 { return 3 }
        return (0...45).contains(heartbeatAge) ? 0 : 2
    }

    /// 当前版本中所有必需站点都要提供本轮的有效出口，才能给出一致结论。
    var sampleIP: String? {
        guard currentEngine, sampleKind == "ok", completeCoverage, !requiredHosts.isEmpty,
              let time = sampleTime, lastValidAt == time, checkedAt == time else { return nil }
        let required = Set(requiredHosts)
        let valid = points.filter { required.contains($0.host) && $0.ip != nil && $0.error == nil }
        let ips = Set(valid.compactMap(\.ip))
        guard valid.count == required.count, ips.count == 1 else { return nil }
        return ips.first
    }

    var freshSample: Bool {
        guard let ip = sampleIP, ip == currentIP else { return false }
        if let latestWake, let sampleTime, sampleTime < latestWake { return false }
        return (0...90).contains(Self.age(sampleTime))
    }

    var canAccept: Bool {
        guard loaded, !paused, currentEngine, engineAlive, heartbeatLevel == 0, freshSample,
              let ip = sampleIP, ip == currentIP, ip == candidateIP, ip != baselineIP,
              candidateCount >= 2, candidateAt == sampleTime else { return false }
        return true
    }

    var severity: Int {
        guard loaded else { return 2 }
        if paused { return 1 }
        if quarantine || alertActive || status == "alert" { return 3 }
        guard currentEngine else { return 2 }
        if !engineAlive || heartbeatLevel == 3 { return 3 }
        guard heartbeatLevel == 0, status == "stable", freshSample,
              let ip = sampleIP, ip == currentIP, ip == baselineIP else { return 2 }
        return 0
    }

    var statusText: String {
        guard loaded else { return "等待监控状态" }
        if paused { return "监控已暂停" }
        if quarantine || alertActive || status == "alert" { return "AI 保护告警" }
        guard currentEngine else { return "等待新版引擎接管" }
        if !engineAlive { return "监控引擎离线" }
        if heartbeatLevel == 3 { return "监控引擎无响应" }
        if heartbeatLevel == 2 { return "监控心跳待核实" }
        switch status {
        case "starting": return "引擎启动中"
        case "learning": return canAccept ? "请确认首次基准" : "正在核实首次基准"
        case "pending": return "出口待确认"
        case "error": return "出口探测异常"
        case "partial": return "站点探测不完整"
        case "stable" where severity == 0: return "出口稳定"
        default: return "出口待核实"
        }
    }
}

enum Guard {
    static let engineVersion = "1.0.3"
    static let dir = NSHomeDirectory() + "/Library/Application Support/AIExitIPGuard"
    static let statePath = dir + "/state.json"
    static var enginePath: String { Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/monitor.py").path }
    static var engineExists: Bool { FileManager.default.isReadableFile(atPath: enginePath) }

    static func systemWake() -> Date? {
        var value = timeval()
        var size = MemoryLayout<timeval>.size
        guard sysctlbyname("kern.waketime", &value, &size, nil, 0) == 0, value.tv_sec > 0 else { return nil }
        return Date(timeIntervalSince1970: Double(value.tv_sec) + Double(value.tv_usec) / 1_000_000)
    }

    private static func ipAddress(_ field: Any?) -> String? {
        guard let value = field as? String else { return nil }
        var v4 = in_addr()
        var v6 = in6_addr()
        return (inet_pton(AF_INET, value, &v4) == 1 || inet_pton(AF_INET6, value, &v6) == 1) ? value : nil
    }

    private static func date(_ field: Any?) -> Date? {
        guard let stamp = field as? Double, stamp.isFinite, stamp > 0 else { return nil }
        return Date(timeIntervalSince1970: stamp)
    }

    static func load() -> GuardSnapshot {
        guard let data = FileManager.default.contents(atPath: statePath),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return GuardSnapshot() }
        var snap = decode(obj)
        snap.latestWake = systemWake()
        snap.engineAlive = matchesEngine(snap)
        return snap
    }

    static func decode(_ obj: [String: Any]) -> GuardSnapshot {
        var snap = GuardSnapshot()
        snap.loaded = true
        snap.status = obj["status"] as? String ?? "unknown"
        snap.message = obj["message"] as? String ?? ""
        snap.paused = obj["paused"] as? Bool ?? false
        snap.currentIP = ipAddress(obj["current_ip"])
        snap.enginePID = Int32(exactly: obj["engine_pid"] as? Int ?? 0) ?? 0
        snap.engineVersion = obj["engine_version"] as? String ?? ""
        if let instance = obj["engine_instance"] as? String, !instance.isEmpty { snap.engineInstance = instance }
        snap.engineStartedUS = obj["engine_started_us"] as? UInt64
        if let active = obj["active_alert"] as? [String: Any] {
            snap.alertActive = true
            snap.alertKind = (active["event"] as? [String: Any])?["kind"] as? String
        }
        snap.quarantine = obj["quarantine"] as? Bool ?? false
        let baseline = obj["baseline"] as? [String: Any]
        snap.baselineIP = ipAddress(baseline?["ip"])
        snap.baselineNode = baseline?["node"] as? String
        snap.baselineTime = date(baseline?["time"])
        let candidate = obj["baseline_candidate"] as? [String: Any]
        snap.candidateIP = ipAddress(candidate?["ip"])
        snap.candidateCount = candidate?["count"] as? Int ?? 0
        snap.candidateAt = date(candidate?["time"])
        snap.heartbeatAt = date(obj["heartbeat_at"])
        snap.checkedAt = date(obj["checked_at"])
        snap.lastValidAt = date(obj["last_valid_at"])
        snap.lastValidIP = ipAddress(obj["last_valid_ip"])
        let sample = obj["sample"] as? [String: Any]
        snap.node = sample?["node"] as? String
        snap.sampleKind = sample?["kind"] as? String ?? ""
        snap.sampleTime = date(sample?["time"])
        snap.requiredHosts = Array(Set((obj["required_hosts"] as? [String] ?? []).filter { !$0.isEmpty })).sorted()
        if let coverage = sample?["coverage"] as? [String: Any] {
            snap.completeCoverage = (coverage["complete"] as? Bool == true)
                && (coverage["successful"] as? Int == snap.requiredHosts.count)
                && (coverage["required"] as? Int == snap.requiredHosts.count)
                && (coverage["missing"] as? [String])?.isEmpty == true
        }
        let results = sample?["results"] as? [String: Any] ?? [:]
        let history = obj["host_last_valid_at"] as? [String: Any] ?? [:]
        let hosts = Set(snap.requiredHosts).union(results.keys)
        snap.points = hosts.sorted().map { host in
            let item = results[host] as? [String: Any]
            let ip = ipAddress(item?["ip"])
            return GuardPoint(host: host, ip: ip,
                              error: item?["error"] as? String ?? (ip == nil ? "未取得结果" : nil),
                              lastValidAt: date(history[host]))
        }
        if let e = obj["enforcement"] as? [String: Any] {
            let reasons = ["drift": "出口变化", "inconsistent": "出口不一致", "unavailable": "出口无法核实",
                           "core_down": "代理内核离线", "tun_off": "隧道关闭", "offline": "网络不可用", "unsafe": "保护路径异常"]
            snap.enforcement = GuardEnforcement(time: date(e["time"]), status: e["status"] as? String ?? "",
                                                reason: reasons[e["reason"] as? String ?? ""] ?? "保护告警",
                                                programs: e["programs"] as? [String] ?? [],
                                                remaining: e["remaining"] as? [String] ?? [],
                                                unverified: e["unverified"] as? [String] ?? [])
        }
        if let list = obj["events"] as? [[String: Any]] {
            snap.events = list.suffix(4).reversed().compactMap { d in
                guard let id = d["id"] as? String, let time = date(d["time"]) else { return nil }
                return GuardEvent(id: id, time: time, kind: d["kind"] as? String ?? "",
                                  title: d["title"] as? String ?? "", body: d["body"] as? String ?? "")
            }
        }
        return snap
    }

    static func loadEvents(limit: Int = 80) -> [GuardEventFull] {
        guard let data = FileManager.default.contents(atPath: statePath),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let list = obj["events"] as? [[String: Any]] else { return [] }
        return list.suffix(limit).compactMap { d in
            guard let id = d["id"] as? String, let time = date(d["time"]) else { return nil }
            return GuardEventFull(id: id, time: time, kind: d["kind"] as? String ?? "",
                                  title: d["title"] as? String ?? "", body: d["body"] as? String ?? "",
                                  notify: d["notify"] as? Bool ?? false)
        }
    }

    /// 只接受本用户、本次启动、正在运行当前安装包脚本的进程。
    private static func matchesEngine(_ snap: GuardSnapshot) -> Bool {
        let pid = snap.enginePID
        guard pid > 1, snap.currentEngine, let started = snap.engineStartedUS else { return false }
        let fd = open(dir + "/run.lock", O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { return false }
        let lock = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? lock.close() }
        guard flock(fd, LOCK_SH | LOCK_NB) != 0, errno == EWOULDBLOCK,
              let data = try? lock.read(upToCount: 4096),
              let owner = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              owner["instance"] as? String == snap.engineInstance, owner["pid"] as? Int32 == pid,
              owner["started_us"] as? UInt64 == started else { return false }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_uid == getuid() else { return false }
        guard started == info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec else { return false }
        var query: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var length = 0
        guard sysctl(&query, 3, nil, &length, nil, 0) == 0, (5...4_194_304).contains(length) else { return false }
        var bytes = [UInt8](repeating: 0, count: length)
        let success = bytes.withUnsafeMutableBytes { sysctl(&query, 3, $0.baseAddress, &length, nil, 0) == 0 }
        guard success, length > 4 else { return false }
        let argc = bytes.withUnsafeBytes { Int($0.loadUnaligned(as: Int32.self)) }
        guard argc >= 3, argc <= 16 else { return false }
        // 第一项为内核可执行路径，随后是恰好 argc 个参数。无需解码环境变量。
        let argv = bytes[4..<length].split(separator: 0, maxSplits: argc + 1).dropFirst().prefix(argc)
            .map { String(decoding: $0, as: UTF8.self) }
        guard argv.count == argc, argv.count >= 3, argv[2] == "run",
              argv.count == 3 || (argv.count == 4 && argv[3] == "--handoff") else { return false }
        let actual = URL(fileURLWithPath: argv[1]).resolvingSymlinksInPath().standardizedFileURL
        guard actual == URL(fileURLWithPath: enginePath).resolvingSymlinksInPath().standardizedFileURL else { return false }
        var after = proc_bsdinfo()
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &after, size) == size
            && after.pbi_uid == info.pbi_uid && after.pbi_start_tvsec == info.pbi_start_tvsec
            && after.pbi_start_tvusec == info.pbi_start_tvusec
    }

    @discardableResult
    static func ensureEngine() -> Bool {
        if load().engineAlive { return true }
        guard engineExists else { return false }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = [enginePath, "run"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do { try process.run(); return true } catch { return false }
    }

    enum Action: String { case check, pause, resume, accept, restart }

    /// 调用方在后台运行本方法。子进程仍在写入时即排空管道，避免大量状态或目标列表堵住命令。
    private static func command(_ args: [String]) -> Result<Data, Error> {
        guard engineExists else { return .failure(CommandFailure("未找到当前应用的引擎脚本")) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = [enginePath] + args
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice
        do { try process.run() } catch { return .failure(error) }
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 15, execute: timeout)
        defer { timeout.cancel() }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = String(decoding: data.prefix(800), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(CommandFailure(message.isEmpty ? "引擎命令失败或超时" : message))
        }
        return .success(data)
    }

    struct CommandFailure: LocalizedError {
        let detail: String
        init(_ detail: String) { self.detail = detail }
        var errorDescription: String? { detail }
    }

    /// nil 表示动作已经落盘；立即检查须等到本次请求对应的采样回执。
    static func run(_ action: Action, expectedIP: String? = nil, instance: String? = nil) -> String? {
        var args = [action.rawValue]
        if let expectedIP { args += ["--expected-ip", expectedIP] }
        if let instance { args += ["--expected-instance", instance] }
        let data: Data
        switch command(args) {
        case .failure(let error): return error.localizedDescription
        case .success(let output): data = output
        }
        guard let receipt = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return "引擎返回了无法识别的回执" }
        let snap = decode(receipt)
        switch action {
        case .pause: return snap.paused ? nil : "暂停尚未生效"
        case .resume: return snap.paused ? "恢复尚未生效" : nil
        case .accept: return expectedIP != nil && snap.baselineIP == expectedIP && !snap.quarantine && !snap.alertActive ? nil : "新的基准尚未确认"
        case .restart: return instance != nil && snap.engineInstance == instance && receipt["restart_requested"] as? String == instance ? nil : "引擎尚未确认重启请求"
        case .check:
            guard let request = receipt["check_id"] as? String, !request.isEmpty else { return "引擎尚未确认检查请求" }
            let deadline = ProcessInfo.processInfo.systemUptime + 45
            repeat {
                if let data = FileManager.default.contents(atPath: statePath),
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    if obj["completed_check_id"] as? String == request || (obj["completed_check_ids"] as? [String] ?? []).contains(request) { return nil }
                    if obj["paused"] as? Bool == true { return "本次检查已因暂停中止" }
                }
                Thread.sleep(forTimeInterval: 0.25)
            } while ProcessInfo.processInfo.systemUptime < deadline
            return "尚未收到本次检查的完成回执"
        }
    }

    static func runningTargets() -> Int? {
        guard case .success(let data) = command(["targets"]),
              let rows = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return nil }
        return rows.count
    }
}
