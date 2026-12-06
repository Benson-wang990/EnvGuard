import Foundation
import AppKit
import Darwin
import Network

// MARK: - Shell 辅助

enum Shell {
    private final class Box: @unchecked Sendable {
        var data = Data()
    }

    /// 执行命令并取回 stdout+stderr。
    /// 关键点：**必须在子进程运行期间持续读管道**。管道内核缓冲只有 64KB，
    /// 一旦输出超过它，子进程会卡在 write 上不退出，而调用方又在等它退出 —— 互等死锁。
    /// 真实踩过：mihomo `/connections` 返回 66KB，比缓冲多 4KB，于是每次都白等满 6 秒超时。
    @discardableResult
    static func run(_ path: String, _ args: [String], timeout: TimeInterval = 6) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return "" }

        let box = Box()
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            box.data = pipe.fileHandleForReading.readDataToEndOfFile()
            done.signal()
        }

        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline { usleep(20_000) }
        if p.isRunning { p.terminate() }
        p.waitUntilExit()
        _ = done.wait(timeout: .now() + 2)
        return String(data: box.data, encoding: .utf8) ?? ""
    }
}

// MARK: - 数据模型

enum CheckStatus { case ok, warn, bad, loading }

struct CheckRow: Identifiable {
    var id: String { title }
    var title: String
    var text: String
    var status: CheckStatus
    var summary: String? = nil
    var dnsNames = [String]()

    static var untestedUDP: Self {
        Self(title: "WebRTC", text: "本机 UDP 未测 · 浏览器候选未测", status: .warn, summary: "本机 UDP 未测")
    }
}

/// 标记区分命中、未命中、来源分歧和资料不足。
enum FlagVerdict {
    case yes, no, mixed, unknown

    var text: String {
        switch self {
        case .yes: return "是"
        case .no: return "否"
        case .mixed: return "分歧"
        case .unknown: return "未核"
        }
    }
}

struct PurityFlag: Identifiable {
    let id = UUID()
    var name: String
    var verdict: FlagVerdict
    var evidence = ""
}

struct DetailRow: Identifiable {
    let id = UUID()
    var key: String
    var value: String
    var dnsNames = [String]()
}

// MARK: - DNS 出口

/// edns.ip-api.com 只能给出「解析器自己的出口 IP 与国家名」（如 "United States - Google LLC"）。
/// 旧实现直接把这段国家名当成 ISO 代码去和出口 IP 的 countryCode 比，永远不相等 ——
/// 于是只要 DNS 接口能返回，DNS 那一行就一定报警告。这里统一转成 ISO 代码再比。
struct DNSExit {
    var ip = ""
    var cc = ""
    var place = ""
    var isp = ""
}

enum DNSGeo {
    /// ip-api 反查失败时的兜底（英文国家名 → ISO 代码）
    static let nameToCode: [String: String] = [
        "United States": "US", "China": "CN", "Hong Kong": "HK", "Taiwan": "TW",
        "Japan": "JP", "Singapore": "SG", "Korea": "KR", "South Korea": "KR",
        "United Kingdom": "GB", "Germany": "DE", "France": "FR", "Netherlands": "NL",
        "Canada": "CA", "Australia": "AU", "Turkey": "TR", "India": "IN",
        "Brazil": "BR", "Russia": "RU", "United Arab Emirates": "AE",
        "Switzerland": "CH", "Sweden": "SE", "Finland": "FI", "Norway": "NO",
        "Denmark": "DK", "Poland": "PL", "Italy": "IT", "Spain": "ES",
        "Thailand": "TH", "Vietnam": "VN", "Malaysia": "MY", "Philippines": "PH",
        "Indonesia": "ID", "Mexico": "MX", "Argentina": "AR", "South Africa": "ZA",
        "Israel": "IL", "Saudi Arabia": "SA", "Ukraine": "UA", "Romania": "RO",
        "Czechia": "CZ", "Austria": "AT", "Ireland": "IE", "New Zealand": "NZ",
        "Chile": "CL", "Colombia": "CO", "Egypt": "EG", "Nigeria": "NG",
        "Kenya": "KE", "Pakistan": "PK", "Bangladesh": "BD", "Kazakhstan": "KZ",
        "Mongolia": "MN", "Macao": "MO", "Macau": "MO", "Cambodia": "KH",
        "Nepal": "NP", "Sri Lanka": "LK", "Qatar": "QA", "Kuwait": "KW"
    ]

    static func code(forName name: String) -> String {
        let n = name.trimmingCharacters(in: .whitespaces)
        if n.count == 2, n == n.uppercased() { return n }
        return nameToCode[n] ?? ""
    }

    /// 全球任播公共 DNS：归属地由服务商机房决定，与流量实际落地地区无关，
    /// 拿它和出口 IP 比地区只会产生误报（Google DoH 常年在 ip-api 里显示美国）。
    private static let anycast = ["google", "cloudflare", "quad9", "cisco", "opendns",
                                  "nextdns", "adguard", "dns.sb", "mullvad"]

    static func isAnycast(_ isp: String) -> Bool {
        let s = isp.lowercased()
        return anycast.contains { s.contains($0) }
    }

    static func shortISP(_ isp: String) -> String {
        var s = isp
        for suffix in [" LLC", " Inc.", " Inc", " Corporation", " Corp.", " Limited",
                       " Ltd.", " Co.", " GmbH", " S.A.", " B.V."] {
            s = s.replacingOccurrences(of: suffix, with: "")
        }
        return s.trimmingCharacters(in: .whitespaces)
    }

    /// 地名归一：港澳台一律带「中国」前缀，避免出现「香港 · 美国」这种并列写法
    static func normalizePlace(_ place: String, code: String) -> String {
        switch place {
        case "香港", "Hong Kong", "Hong Kong SAR": return "中国香港"
        case "台湾", "Taiwan", "Taiwan, China": return "中国台湾"
        case "澳门", "Macao", "Macau": return "中国澳门"
        case "":
            switch code {
            case "HK": return "中国香港"
            case "TW": return "中国台湾"
            case "MO": return "中国澳门"
            default: return ""
            }
        default: return place
        }
    }
}

struct IPProfile {
    var ip = "—"
    var city = "—"
    var region = ""
    var country = ""
    var countryCode = ""
    var timezone = ""
    var isp = "—"
    var org = ""
    var asn = ""
    var isHosting: Bool?
    var isMobile = false
}

struct ClashInfo {
    var running = false
    var version = ""
    var mixedPort = 0
    var tunEnabled = false
    var tunDevice = ""
    var socketPath = ""
    var nodeName = ""
    var mode = ""
}

// MARK: - 网络

enum PublicIP {
    /// 只接受可解析的公网单播地址；保留地址不能用来建立出口证据。
    static func canonical(_ value: String) -> String? {
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 {
            let b = withUnsafeBytes(of: v4) { Array($0) }
            guard b[0] > 0, b[0] < 224, b[0] != 10, b[0] != 127,
                  !(b[0] == 100 && (64...127).contains(b[1])),
                  !(b[0] == 169 && b[1] == 254),
                  !(b[0] == 172 && (16...31).contains(b[1])),
                  !(b[0] == 192 && (b[1] == 168 || (b[1] == 0 && (b[2] == 2 || (b[2] == 0 && ![9, 10].contains(b[3])))))),
                  !(b[0] == 198 && ([18, 19].contains(b[1]) || (b[1] == 51 && b[2] == 100))),
                  !(b[0] == 203 && b[1] == 0 && b[2] == 113) else { return nil }
            return b.map(String.init).joined(separator: ".")
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, text, &v6) == 1 else { return nil }
        let b = withUnsafeBytes(of: v6) { Array($0) }
        guard (b[0] & 0xe0) == 0x20, Array(b.prefix(4)) != [0x20, 0x01, 0x0d, 0xb8],
              !(b[0] == 0x3f && b[1] == 0xff && b[2] < 0x10) else { return nil }
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &v6, &out, socklen_t(out.count)) != nil else { return nil }
        return String(cString: out)
    }

    static func reverseName(_ ip: String) -> String? {
        guard let value = canonical(ip) else { return nil }
        var addr = in6_addr()
        if inet_pton(AF_INET6, value, &addr) == 1 {
            let hex = withUnsafeBytes(of: addr) { $0.map { String(format: "%02x", $0) }.joined() }
            return hex.reversed().map(String.init).joined(separator: ".") + ".ip6.arpa"
        }
        return value.split(separator: ".").reversed().joined(separator: ".") + ".in-addr.arpa"
    }
}

struct ProtectedRoute: Decodable, Sendable {
    struct Echo: Decodable, Sendable {
        let ip: String
        let country: String?
        let elapsed: Double?
    }
    let ip: String
    let node: String
    let port: Int
    let device: String
    let socket: String
    let route_key: String
    let checked_at: Double
    let diagnostic_id: String?
    let diagnostic_ready: Bool?
    let claude: Echo
    let hosts: [String]

    func matches(_ other: ProtectedRoute) -> Bool {
        ip == other.ip && node == other.node && port == other.port
            && device == other.device && socket == other.socket && route_key == other.route_key
            && diagnostic_id == other.diagnostic_id && diagnostic_ready == other.diagnostic_ready
    }
}

/// 每个跳转由请求方重新检查域名与本机路由，系统不会跟随未核实的跳转。
final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

enum Net {
    static let diagnosticHosts: Set<String> = [
        "ipwho.is", "www.cloudflare.com", "api6.ipify.org", "edns.ip-api.com", "ip.net.coffee",
        "check.torproject.org", "dns.google", "proxycheck.io", "speed.cloudflare.com"
    ]

    static func allowed(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https", let host = url.host?.lowercased(),
              url.user == nil, url.password == nil, url.port == nil || url.port == 443 else { return false }
        return diagnosticHosts.contains(host) || host.hasSuffix(".edns.ip-api.com")
    }

    /// 只读本地 CLI 会重验守护身份、心跳、四个站点、规则、TUN 及监听端口。
    static func protectedRoute(hosts: [String] = []) -> ProtectedRoute? {
        guard Guard.engineExists else { return nil }
        var args = [Guard.enginePath, "route"]
        if !hosts.isEmpty { args += ["--hosts", hosts.joined(separator: ",")] }
        // 手动刷新可与守护提交新样本重叠。首次核对失效时，只在守护仍稳定的情况下重新完整核对一次。
        for attempt in 0..<2 {
            let result = Shell.run("/usr/bin/python3", args, timeout: 16)
            if let route = decodeRoute(Data(result.utf8), at: Date()) { return route }
            if attempt == 0 && Guard.load().severity != 0 { break }
        }
        return nil
    }

    static func decodeRoute(_ data: Data, at date: Date) -> ProtectedRoute? {
        guard let r = try? JSONDecoder().decode(ProtectedRoute.self, from: data),
              (1...65535).contains(r.port), !r.node.isEmpty, !r.device.isEmpty, !r.socket.isEmpty, !r.route_key.isEmpty,
              PublicIP.canonical(r.ip) == r.ip, PublicIP.canonical(r.claude.ip) == r.ip,
              (0...90).contains(date.timeIntervalSince1970 - r.checked_at) else { return nil }
        return r
    }

    static func verified(_ route: ProtectedRoute, for host: String) async -> Bool {
        await Task.detached(priority: .utility) {
            guard let current = protectedRoute(hosts: [host]) else { return false }
            return current.matches(route) && current.hosts.contains(host)
        }.value
    }

    static func configuration(port: Int, timeout: TimeInterval, credentialID: String? = nil) throws -> URLSessionConfiguration {
        guard let number = UInt16(exactly: port), let endpointPort = NWEndpoint.Port(rawValue: number),
              number != 0 else { throw URLError(.cannotConnectToHost) }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 3
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.httpCookieStorage = nil
        cfg.urlCredentialStorage = nil
        cfg.urlCache = nil
        var proxy = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "127.0.0.1", port: endpointPort))
        proxy.allowFailover = false
        if let credentialID {
            let path = Guard.dir + "/diagnostic-auth.json"
            guard let data = FileManager.default.contents(atPath: path),
                  let credential = try? JSONDecoder().decode([String: String].self, from: data),
                  credential["id"] == credentialID, credential["username"] == "envguard",
                  let password = credential["password"], !password.isEmpty else {
                throw URLError(.userAuthenticationRequired)
            }
            proxy.applyCredential(username: "envguard", password: password)
        }
        cfg.proxyConfigurations = [proxy]
        return cfg
    }

    static func data(_ text: String, route: ProtectedRoute, timeout: TimeInterval = 10,
                     limit: Int = 256 * 1024) async throws -> (Data, Int) {
        guard var url = URL(string: text), allowed(url) else { throw URLError(.badURL) }
        let session = URLSession(configuration: try configuration(port: route.port, timeout: timeout, credentialID: route.diagnostic_id), delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        for jump in 0...2 {
            guard allowed(url), let host = url.host?.lowercased(), await verified(route, for: host) else {
                throw URLError(.cannotConnectToHost)
            }
            var request = URLRequest(url: url)
            request.setValue("EnvGuard", forHTTPHeaderField: "User-Agent")
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
            if (300..<400).contains(http.statusCode) {
                guard jump < 2, let raw = http.value(forHTTPHeaderField: "Location"),
                      let next = URL(string: raw, relativeTo: url)?.absoluteURL, allowed(next),
                      host == next.host?.lowercased() || (host == "edns.ip-api.com" && next.host?.lowercased().hasSuffix(".edns.ip-api.com") == true)
                else { throw URLError(.httpTooManyRedirects) }
                url = next
                continue
            }
            guard http.expectedContentLength <= Int64(limit) else { throw URLError(.dataLengthExceedsMaximum) }
            var body = Data()
            for try await byte in bytes {
                guard body.count < limit else { throw URLError(.dataLengthExceedsMaximum) }
                body.append(byte)
            }
            return (body, http.statusCode)
        }
        throw URLError(.httpTooManyRedirects)
    }

    static func json(_ text: String, route: ProtectedRoute, timeout: TimeInterval = 10) async throws -> [String: Any] {
        let (data, status) = try await self.data(text, route: route, timeout: timeout)
        guard status == 200, let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { throw URLError(.cannotParseResponse) }
        return obj
    }
}

// MARK: - Clash

enum Clash {
    static func socketCandidates() -> [String] {
        let path = "/var/run/clash-verge-service/users/\(getuid())/verge-mihomo.sock"
        return FileManager.default.fileExists(atPath: path) ? [path] : []
    }

    static func api(_ path: String, socket: String, timeout: TimeInterval = 4) -> [String: Any]? {
        let out = Shell.run("/usr/bin/curl", ["--disable", "--silent", "--fail", "--noproxy", "*", "--max-time", "\(Int(timeout))", "--unix-socket", socket,
                                             "http://localhost\(path)"])
        guard let d = out.data(using: .utf8), let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return nil }
        return obj
    }

    static func tcpOpen(_ port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var tv = timeval(tv_sec: 0, tv_usec: 250_000)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let r = withUnsafePointer(to: &addr) { p -> Int32 in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return r == 0
    }

    static func detect() -> ClashInfo {
        var info = ClashInfo()
        for socket in socketCandidates() {
            guard let version = api("/version", socket: socket)?["version"] as? String,
                  !version.isEmpty else { continue }
            info.running = true
            info.socketPath = socket
            info.version = version
            guard let cfg = api("/configs", socket: socket) else { continue }
            let mixed = cfg["mixed-port"] as? Int ?? 0
            let port = mixed > 0 ? mixed : cfg["port"] as? Int ?? 0
            info.mixedPort = tcpOpen(port) ? port : 0
            info.mode = cfg["mode"] as? String ?? ""
            if let tun = cfg["tun"] as? [String: Any] {
                info.tunEnabled = tun["enable"] as? Bool ?? false
                info.tunDevice = tun["device"] as? String ?? ""
            }
            break
        }
        return info
    }
}

// MARK: - STUN（WebRTC 泄漏实测）

struct STUNOutcome: Sendable {
    var addresses: Set<String> = []
    var responded = 0
    var mappedCount = 0
    var total = 0
    var unanswered = 0
    var unansweredOnTunnel = 0

    static func idle(portsRejected: Bool) -> CheckRow {
        portsRejected ? CheckRow(title: "WebRTC", text: "隧道内两项 STUN 端口均设为拒绝 · 浏览器未测", status: .ok) : .untestedUDP
    }

    func row(approvedIP: String, portsRejected: Bool = false) -> CheckRow {
        let count = "本机 UDP · \(responded)/\(total) 应答"
        guard !addresses.isEmpty else {
            if total > 0, responded == 0, unanswered == total {
                if portsRejected && unansweredOnTunnel == total {
                    return CheckRow(title: "WebRTC", text: "本机 UDP 未见映射 · 两端口规则拒绝", status: .ok)
                }
                return CheckRow(title: "WebRTC", text: "\(count) · 未见映射，拦截未核实", status: .warn, summary: "UDP 拦截未核")
            }
            return CheckRow(title: "WebRTC", text: "\(count) · 未取得有效映射", status: .warn, summary: "UDP 探测不完整")
        }
        if addresses == [approvedIP] {
            return CheckRow(title: "WebRTC", text: "\(count) · 已见映射与认可出口一致", status: mappedCount == total ? .ok : .warn)
        }
        return CheckRow(title: "WebRTC", text: "\(count) · 发现其他映射地址", status: .bad)
    }
}

enum STUNProbe {
    enum Reply { case mapped(String), noMapping }
    enum Attempt { case received(Reply), unanswered(onTunnel: Bool), failed }
    static let endpoints: [(host: String, port: UInt16)] = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]

    // 只采信运行中规则表的首个匹配。无法排除更早的分流时，保留待核。
    static func portsRejected(in rules: [[String: Any]]) -> Bool {
        func clause(_ kind: String, _ value: String, _ port: UInt16) -> Bool? {
            switch kind {
            case "network" where value == "tcp" || value == "udp": return value == "udp"
            case "dstport": return UInt16(value).map { $0 == port }
            default: return nil
            }
        }
        return endpoints.allSatisfy { endpoint in
            for rule in rules {
                if let extra = rule["extra"] as? [String: Any], let disabled = extra["disabled"] {
                    guard let off = disabled as? Bool else { return false }
                    if off { continue }
                }
                guard let kind = (rule["type"] as? String)?.lowercased(),
                      let raw = (rule["payload"] as? String)?.lowercased() else { return false }
                let value = raw.filter { !$0.isWhitespace }
                let matches: Bool?
                if kind == "and", value.hasPrefix("(("), value.hasSuffix("))") {
                    let pieces = String(value.dropFirst(2).dropLast(2)).components(separatedBy: ")&&(")
                    let evaluated = pieces.map { piece -> Bool? in
                        let fields = piece.components(separatedBy: ",")
                        return fields.count == 2 ? clause(fields[0], fields[1], endpoint.port) : nil
                    }
                    matches = evaluated.contains(nil) ? nil : evaluated.allSatisfy { $0 == true }
                } else {
                    matches = kind == "match" ? true : clause(kind, value, endpoint.port)
                }
                guard let matches else { return false }
                if matches { return ["REJECT", "REJECT-DROP"].contains(rule["proxy"] as? String ?? "") }
            }
            return false
        }
    }

    static func portsRejected(on route: ProtectedRoute) -> Bool {
        guard Clash.socketCandidates().contains(route.socket),
              let config = Clash.api("/configs", socket: route.socket), config["mode"] as? String == "rule",
              let tun = config["tun"] as? [String: Any], tun["enable"] as? Bool == true, tun["auto-route"] as? Bool == true,
              LocalNet.tunOnline(device: route.device),
              let rules = Clash.api("/rules", socket: route.socket)?["rules"] as? [[String: Any]] else { return false }
        return portsRejected(in: rules)
    }

    /// 校验响应类型、事务标识、来源连接和完整属性。无法解释的回包不作为拦截证明。
    static func decode(_ bytes: [UInt8], transaction: [UInt8]) -> Reply? {
        guard bytes.count >= 20, transaction.count == 12,
              Array(bytes[4..<8]) == [0x21, 0x12, 0xa4, 0x42],
              Array(bytes[8..<20]) == transaction else { return nil }
        let size = Int(bytes[2]) * 256 + Int(bytes[3])
        guard size % 4 == 0, size + 20 == bytes.count, bytes[0] == 1, bytes[1] == 1 else { return nil }
        let mask = Array(bytes[4..<20])
        var offset = 20
        while offset + 4 <= bytes.count {
            let type = Int(bytes[offset]) * 256 + Int(bytes[offset + 1])
            let len = Int(bytes[offset + 2]) * 256 + Int(bytes[offset + 3])
            let end = offset + 4 + len
            guard end <= bytes.count else { return nil }
            if type == 0x0020 || type == 0x0001 {
                guard len >= 4 else { return nil }
                let family = bytes[offset + 5]
                guard (family == 1 && len == 8) || (family == 2 && len == 20) else { return nil }
                var address = Array(bytes[(offset + 8)..<end])
                if type == 0x0020 {
                    for i in address.indices { address[i] ^= mask[i] }
                }
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                let valid = address.withUnsafeBytes {
                    inet_ntop(family == 1 ? AF_INET : AF_INET6, $0.baseAddress, &text, socklen_t(text.count)) != nil
                }
                guard valid, let ip = PublicIP.canonical(String(cString: text)) else { return nil }
                return .mapped(ip)
            }
            offset = (end + 3) & ~3
        }
        return offset == bytes.count ? .noMapping : nil
    }

    /// 本机原生 UDP 仅在用户明确选择这项测试后使用。
    static func probe(host: String, port: UInt16, device: String, timeout: TimeInterval = 2.5) -> Attempt {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &result) == 0, let target = result else { return .failed }
        defer { freeaddrinfo(target) }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return .failed }
        defer { close(fd) }
        var deadline = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - floor(timeout)) * 1_000_000))
        guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, socklen_t(MemoryLayout<timeval>.size)) == 0,
              connect(fd, target.pointee.ai_addr, target.pointee.ai_addrlen) == 0 else { return .failed }
        var address = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard getnameinfo(target.pointee.ai_addr, target.pointee.ai_addrlen, &address, socklen_t(address.count),
                          nil, 0, NI_NUMERICHOST) == 0 else { return .failed }
        let destination = String(cString: address)
        func usesTunnel() -> Bool {
            let route = Shell.run("/sbin/route", ["-n", "get", "-inet", destination], timeout: 2)
            return route.components(separatedBy: .newlines).contains { line in
                line.split(whereSeparator: \.isWhitespace).map(String.init) == ["interface:", device]
            }
        }
        let onTunnel = usesTunnel()
        let transaction = (0..<12).map { _ in UInt8.random(in: .min ... .max) }
        let request: [UInt8] = [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42] + transaction
        guard request.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == request.count else { return .failed }
        var bytes = [UInt8](repeating: 0, count: 1024)
        let n = bytes.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
        if n < 0 && [EAGAIN, EWOULDBLOCK, ECONNREFUSED].contains(errno) {
            return .unanswered(onTunnel: onTunnel && usesTunnel())
        }
        guard n >= 20, let reply = decode(Array(bytes.prefix(n)), transaction: transaction) else { return .failed }
        return .received(reply)
    }

    static func test(device: String) -> STUNOutcome {
        let lock = NSLock()
        var result = STUNOutcome(total: endpoints.count)
        DispatchQueue.concurrentPerform(iterations: endpoints.count) { i in
            let (host, port) = endpoints[i]
            let attempt = probe(host: host, port: port, device: device)
            lock.lock()
            defer { lock.unlock() }
            switch attempt {
            case .received(let reply):
                result.responded += 1
                if case .mapped(let ip) = reply {
                    result.addresses.insert(ip)
                    result.mappedCount += 1
                }
            case .unanswered(let onTunnel):
                result.unanswered += 1
                if onTunnel { result.unansweredOnTunnel += 1 }
            case .failed: break
            }
        }
        return result
    }
}

// MARK: - 本地网络状态

struct IPv6Inventory: Sendable {
    enum Path: Sendable { case unavailable, available, unknown }
    var physical = 0
    var approvedTunnel = 0
    var otherTunnels = 0
    var uniqueLocal = 0
    var publicPath: Path = .unknown

    var noLocalPublicPath: Bool {
        physical == 0 && approvedTunnel == 0 && otherTunnels == 0 && uniqueLocal == 0 && publicPath == .unavailable
    }
}

enum LocalNet {
    private static let tunnelPrefixes = ["utun", "ipsec", "tun", "tap", "ppp"]

    // 数据报套接字仅请内核选择源地址和路由，不发送数据，也不查询 DNS。
    private static func publicIPv6Path() -> IPv6Inventory.Path {
        var unknown = false
        for literal in ["2001:4860:4860::8888", "2606:4700:4700::1111"] {
            var target = sockaddr_in6()
            target.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            target.sin6_family = sa_family_t(AF_INET6)
            target.sin6_port = UInt16(443).bigEndian
            guard inet_pton(AF_INET6, literal, &target.sin6_addr) == 1 else { return .unknown }
            let fd = socket(AF_INET6, SOCK_DGRAM, 0)
            guard fd >= 0 else { return .unknown }
            let connected = withUnsafePointer(to: &target) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) }
            }
            let error = errno
            close(fd)
            if connected == 0 { return .available }
            if ![ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL, ENETDOWN].contains(error) { unknown = true }
        }
        return unknown ? .unknown : .unavailable
    }

    static func globalIPv6(approvedDevice: String) -> IPv6Inventory? {
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let head = pointer else { return nil }
        defer { freeifaddrs(head) }
        var result = IPv6Inventory()
        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let item = cursor {
            let info = item.pointee
            cursor = info.ifa_next
            guard info.ifa_flags & UInt32(IFF_UP) != 0, info.ifa_flags & UInt32(IFF_LOOPBACK) == 0,
                  let sa = info.ifa_addr, sa.pointee.sa_family == AF_INET6 else { continue }
            let address = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
            if withUnsafeBytes(of: address, { $0[0] & 0xfe == 0xfc }) { result.uniqueLocal += 1; continue }
            var bytes = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &bytes, socklen_t(bytes.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            guard PublicIP.canonical(String(cString: bytes)) != nil else { continue }
            let name = String(cString: info.ifa_name)
            if name == approvedDevice { result.approvedTunnel += 1 }
            else if tunnelPrefixes.contains(where: { name.hasPrefix($0) }) { result.otherTunnels += 1 }
            else { result.physical += 1 }
        }
        if result.physical + result.approvedTunnel + result.otherTunnels + result.uniqueLocal == 0 {
            result.publicPath = publicIPv6Path()
        }
        return result
    }

    static func tunOnline(device: String) -> Bool {
        guard !device.isEmpty, if_nametoindex(device) != 0 else { return false }
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let head = pointer else { return false }
        defer { freeifaddrs(head) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let item = cursor {
            let info = item.pointee
            cursor = info.ifa_next
            guard String(cString: info.ifa_name) == device,
                  info.ifa_flags & UInt32(IFF_UP) != 0, info.ifa_flags & UInt32(IFF_POINTOPOINT) != 0,
                  let sa = info.ifa_addr else { continue }
            if sa.pointee.sa_family == AF_INET || sa.pointee.sa_family == AF_INET6 { return true }
        }
        return false
    }
}

// MARK: - 系统时区

struct CityTZ: Identifiable, Hashable {
    var id: String { tz }
    var name: String
    var tz: String
    var flag: String
}

enum TZStore {
    /// 前 5 个是面板上的快捷按钮，顺序即展示顺序
    static let cities: [CityTZ] = [
        CityTZ(name: "上海", tz: "Asia/Shanghai", flag: "🇨🇳"),
        CityTZ(name: "纽约", tz: "America/New_York", flag: "🇺🇸"),
        CityTZ(name: "洛杉矶", tz: "America/Los_Angeles", flag: "🇺🇸"),
        CityTZ(name: "新加坡", tz: "Asia/Singapore", flag: "🇸🇬"),
        CityTZ(name: "中国台湾", tz: "Asia/Taipei", flag: "🇨🇳"),
        CityTZ(name: "东京", tz: "Asia/Tokyo", flag: "🇯🇵"),
        CityTZ(name: "伦敦", tz: "Europe/London", flag: "🇬🇧"),
        CityTZ(name: "法兰克福", tz: "Europe/Berlin", flag: "🇩🇪")
    ]

    static func current() -> String {
        if let link = try? FileManager.default.destinationOfSymbolicLink(atPath: "/etc/localtime"),
           let marker = link.range(of: "/zoneinfo/", options: .backwards) {
            let identifier = String(link[marker.upperBound...])
            if validSystemZone(identifier) { return identifier }
        }
        return TimeZone.autoupdatingCurrent.identifier
    }

    static func autoEnabled() -> Bool {
        let out = Shell.run("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.timezone.auto", "Active"], timeout: 3)
        return out.trimmingCharacters(in: .whitespacesAndNewlines) == "1"
    }

    static func name(for tz: String) -> String {
        cities.first(where: { $0.tz == tz })?.name ?? tz.split(separator: "/").last.map(String.init) ?? tz
    }

    /// 使用出口时区在指定日期的实际偏移，包含夏令时及半小时、四十五分钟时区。
    static func statusName(for identifier: String, at date: Date) -> String {
        guard !identifier.isEmpty, let zone = TimeZone(identifier: identifier) else { return "时区待核" }
        let seconds = zone.secondsFromGMT(for: date)
        let minutes = abs(seconds) / 60
        var offset = "UTC"
        if seconds != 0 {
            offset += (seconds < 0 ? "−" : "+") + String(minutes / 60)
            if minutes % 60 != 0 { offset += String(format: ":%02d", minutes % 60) }
        }
        guard identifier.contains("/"), !identifier.hasPrefix("Etc/") else { return offset }
        return name(for: identifier).replacingOccurrences(of: "_", with: " ") + " " + offset
    }

    /// 国旗由两位国家代码直接合成（Unicode 区域指示符），未知则用地球
    static func flag(forCC cc: String) -> String {
        let code = cc.uppercased()
        // 港澳台按中国处理，与预设列表口径一致
        if ["TW", "HK", "MO", "CN"].contains(code) { return "🇨🇳" }
        guard code.count == 2, code.allSatisfy({ $0.isASCII && $0.isLetter }) else { return "🌐" }
        let base: UInt32 = 0x1F1E6
        var s = ""
        for ch in code.unicodeScalars {
            guard let v = UnicodeScalar(base + (ch.value - 65)) else { return "🌐" }
            s.unicodeScalars.append(v)
        }
        return s
    }

    /// 预设列表里没有的城市：用出口 IP 的城市名与国旗现造一个，供一键切换
    static func dynamicCity(tz: String, name: String, countryCode: String) -> CityTZ {
        let title = name.isEmpty || name == "—" ? Self.name(for: tz) : name
        return CityTZ(name: title, tz: tz, flag: flag(forCC: countryCode))
    }

    /// 只给 tz 字符串时的兜底构造（例如重启后恢复上次锁定、但该城市不在预设里）
    static func city(forTimeZone tz: String) -> CityTZ {
        if let c = cities.first(where: { $0.tz == tz }) { return c }
        return CityTZ(name: name(for: tz), tz: tz, flag: "🌐")
    }

    static func validSystemZone(_ identifier: String) -> Bool {
        TimeZone(identifier: identifier) != nil &&
            identifier.range(of: #"^[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*$"#,
                             options: .regularExpression) != nil
    }

    @discardableResult
    static func setSystem(_ tz: String, automatic: Bool? = false) -> Bool {
        guard validSystemZone(tz) else { return false }
        let script = """
        on run argv
            set cmd to "/usr/sbin/systemsetup -settimezone " & quoted form of (item 1 of argv)
            if (item 2 of argv) is not "" then
                set cmd to cmd & " && /usr/bin/defaults write /Library/Preferences/com.apple.timezone.auto Active -bool " & quoted form of (item 2 of argv)
            end if
            do shell script cmd with administrator privileges
            return "ok"
        end run
        """
        let mode = automatic.map { $0 ? "YES" : "NO" } ?? ""
        let reply = Shell.run("/usr/bin/osascript", ["-e", script, tz, mode], timeout: 90)
        return reply.trimmingCharacters(in: .whitespacesAndNewlines) == "ok" && current() == tz
    }
}
