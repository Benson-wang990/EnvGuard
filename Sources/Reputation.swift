import Foundation
import CoreFoundation
import Darwin

enum RiskItem: String, CaseIterable {
    case vpn = "VPN", proxy = "代理", tor = "Tor", crawler = "机器人", abuse = "滥用", hosting = "机房"

    var coffeeKey: String {
        switch self {
        case .vpn: return "is_vpn"
        case .proxy: return "is_proxy"
        case .tor: return "is_tor"
        case .crawler: return "is_crawler"
        case .abuse: return "is_abuser"
        case .hosting: return "is_datacenter"
        }
    }
}

enum RiskJSON {
    static func bool(_ value: Any?) -> Bool? {
        guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
        return n.boolValue
    }

    static func integer(_ value: Any?) -> Int? {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
              let i = Int(n.stringValue), i >= 0 else { return nil }
        return i
    }

    static func score(_ value: Any?) -> Int? {
        integer(value).flatMap { $0 <= 100 ? $0 : nil }
    }
}

enum RiskScope: Equatable {
    case address
    case network(Int)

    private static func bytes(_ text: String) -> [UInt8]? {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return withUnsafeBytes(of: v4) { Array($0) } }
        if inet_pton(AF_INET6, text, &v6) == 1 { return withUnsafeBytes(of: v6) { Array($0) } }
        return nil
    }

    /// 仅接受响应自己声明、且确实同时包含两个地址的规范网段。
    static func validated(requested: String, returned: String, cidr: String?) -> Self? {
        guard let ip = PublicIP.canonical(requested), let other = PublicIP.canonical(returned) else { return nil }
        if ip == other { return .address }
        guard let parts = cidr?.split(separator: "/", omittingEmptySubsequences: false), parts.count == 2,
              let base = bytes(String(parts[0])), let a = bytes(ip), let b = bytes(other),
              base.count == a.count, a.count == b.count, let prefix = Int(parts[1]), String(prefix) == parts[1],
              (1...a.count * 8).contains(prefix) else { return nil }
        for i in base.indices {
            let count = min(8, max(0, prefix - 8 * i))
            let mask = count == 0 ? UInt8(0) : UInt8.max << (8 - count)
            guard a[i] & mask == base[i], b[i] & mask == base[i] else { return nil }
        }
        return .network(prefix)
    }
}

struct CoffeeRisk {
    let scope: RiskScope
    let source: String
    let trust: Int?
    var flags = [RiskItem: Bool]()
    let residential: Bool?
    let city, country, countryCode, timezone, org: String

    init?(_ obj: [String: Any], requested: String, source: String) {
        guard obj["error"] == nil || obj["error"] is NSNull,
              let raw = obj["ip"] as? String,
              let scope = RiskScope.validated(requested: requested, returned: raw, cidr: obj["cidr"] as? String) else { return nil }
        self.scope = scope
        self.source = source
        trust = RiskJSON.score(obj["trust_score"])
        for item in RiskItem.allCases { flags[item] = RiskJSON.bool(obj[item.coffeeKey]) }
        residential = RiskJSON.bool(obj["isResidential"])
        city = obj["city"] as? String ?? ""
        country = obj["country"] as? String ?? ""
        countryCode = (obj["countryCode"] as? String ?? "").uppercased()
        timezone = obj["timezone"] as? String ?? ""
        org = obj["asOrganization"] as? String ?? ""
    }

    var completeAddress: Bool { scope == .address && flags.count == RiskItem.allCases.count && trust != nil }
    var exact: CoffeeRisk? { scope == .address ? self : nil }
}

struct ProxyRisk {
    var flags = [RiskItem: Bool]()

    init?(_ obj: [String: Any], requested: String) {
        guard let status = obj["status"] as? String, ["ok", "warning"].contains(status),
              let ip = PublicIP.canonical(requested) else { return nil }
        // IPv6 可以有多种合法拼写。重复或错误的地址记录不能参与判断。
        let matches = obj.filter { PublicIP.canonical($0.key) == ip }
        guard matches.count == 1, let row = matches.first?.value as? [String: Any] else { return nil }
        let detections = row["detections"] as? [String: Any] ?? [:]
        for (item, key) in [(RiskItem.vpn, "vpn"), (.proxy, "proxy"), (.tor, "tor"), (.crawler, "scraper"), (.hosting, "hosting")] {
            flags[item] = RiskJSON.bool(detections[key])
        }
        if let history = row["attack_history"] as? [String: Any], !history.isEmpty {
            let counts = history.values.compactMap(RiskJSON.integer)
            if counts.contains(where: { $0 > 0 }) { flags[.abuse] = true }
            else if counts.count == history.count { flags[.abuse] = false }
        }
        if flags.isEmpty { return nil }
    }
}

struct RiskObservation {
    let source: String
    let flags: [RiskItem: Bool]
}

enum Reputation {
    static func flag(_ item: RiskItem, from sources: [RiskObservation], missing: String) -> PurityFlag {
        let known = sources.compactMap { entry in entry.flags[item].map { (entry.source, $0) } }
        let yes = known.contains { $0.1 }, no = known.contains { !$0.1 }
        let verdict: FlagVerdict = yes && no ? .mixed : (yes ? .yes : (no ? .no : .unknown))
        let evidence = known.map { $0.0 + ($0.1 ? " 标记为是" : " 未标记") }.joined(separator: "；")
        return PurityFlag(name: item.rawValue, verdict: verdict, evidence: known.isEmpty ? missing : evidence)
    }

    static func addressSource(_ record: CoffeeRisk?) -> RiskObservation? {
        record?.exact.map { RiskObservation(source: $0.source, flags: $0.flags) }
    }
}
