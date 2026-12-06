import SwiftUI
import AppKit

enum DisplayPrivacy {
    enum Part: Equatable { case plain(String), address }

    static var enabled: Bool {
        get { UserDefaults.standard.bool(forKey: "hideNetworkAddresses") }
        set { UserDefaults.standard.set(newValue, forKey: "hideNetworkAddresses") }
    }

    // 分别覆盖 IPv4、IPv6 的八段及压缩写法，以及 IPv4 嵌入 IPv6 的写法。
    private static let ip: NSRegularExpression = {
        let octet = "(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]?[0-9])"
        let v4 = "(?:\(octet)\\.){3}\(octet)"
        let h = "[0-9A-Fa-f]{1,4}"
        let last = "(?:\(v4)|\(h):\(h))"
        var forms = ["(?:\(h):){6}\(last)", "::(?:\(h):){5}\(last)"]
        func beforeGap(_ extra: Int) -> String { "(?:\(h)(?::\(h)){0,\(extra)})?" }
        for n in 0...4 { forms.append(beforeGap(n) + "::(?:\(h):){\(4-n)}" + last) }
        forms += [beforeGap(5) + "::" + h, beforeGap(6) + "::"]
        return try! NSRegularExpression(pattern: "(?<![A-Za-z0-9])(?:\(forms.joined(separator: "|")))(?![0-9A-Fa-f:])|(?<![0-9])\(v4)(?![0-9])")
    }()

    private static let dnsHost = try! NSRegularExpression(
        pattern: #"(?i)(?:DNS(?:\s*(?:服务器|解析器|server|resolver))?|解析器|nameserver|反查\s*PTR)\s*[:：=]?\s*(?:(?:https?|tls)://)?((?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*\.?)"#)
    private static let reverseDNS = try! NSRegularExpression(
        pattern: #"(?i)(?:[a-z0-9-]+\.)+(?:in-addr|ip6)\.arpa\.?"#)

    static func parts(_ value: String, dnsNames: [String] = []) -> [Part] {
        let source = value as NSString
        let all = NSRange(location: 0, length: source.length)
        var ranges = ip.matches(in: value, range: all).map(\.range)
        ranges += dnsHost.matches(in: value, range: all).map { $0.range(at: 1) }
        ranges += reverseDNS.matches(in: value, range: all).map(\.range)
        for name in Set(dnsNames) where !name.isEmpty {
            var start = 0
            while start < source.length {
                let match = source.range(of: name, options: .caseInsensitive, range: NSRange(location: start, length: source.length - start))
                guard match.location != NSNotFound else { break }
                ranges.append(match)
                start = NSMaxRange(match)
            }
        }
        guard !ranges.isEmpty else { return [.plain(value)] }
        var pieces = [Part]()
        var end = 0
        for range in ranges.sorted(by: { $0.location < $1.location }) {
            if range.location >= end {
                if range.location > end {
                    pieces.append(.plain(source.substring(with: NSRange(location: end, length: range.location - end))))
                }
                pieces.append(.address)
            }
            end = max(end, NSMaxRange(range))
        }
        if end < source.length { pieces.append(.plain(source.substring(from: end))) }
        return pieces
    }

    static func plainText(_ parts: [Part]) -> String {
        parts.map { part in
            switch part { case .plain(let value): return value; case .address: return "〔已隐藏〕" }
        }.joined()
    }

    static func text(_ value: String, dnsNames: [String] = []) -> String {
        enabled ? plainText(parts(value, dnsNames: dnsNames)) : value
    }
}

private struct PrivateDNSKey: EnvironmentKey { static let defaultValue: [String]? = nil }

extension EnvironmentValues {
    var privateDNSNames: [String]? {
        get { self[PrivateDNSKey.self] }
        set { self[PrivateDNSKey.self] = newValue }
    }
}

// 把地址替换为可随文字换行的磨玻璃图形，原文不会成为图形、提示或朗读内容。
struct AddressText: View {
    private let value: String
    @Environment(\.privateDNSNames) private var dnsNames
    init(_ value: String) { self.value = value }

    @MainActor private static let glass: Image = {
        let view = FrostedValue(field: "地址", width: 58, height: 11).frame(width: 58, height: 11)
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        if let image = renderer.cgImage { return Image(decorative: image, scale: 2) }
        return Image(systemName: "rectangle.fill")
    }()

    var body: some View {
        if let dnsNames {
            let parts = DisplayPrivacy.parts(value, dnsNames: dnsNames)
            if parts.contains(.address) {
                parts.reduce(Text(verbatim: "")) { text, part in
                    switch part {
                    case .plain(let value): return Text("\(text)\(Text(verbatim: value))")
                    case .address: return Text("\(text)\(Text(Self.glass).baselineOffset(-1))")
                    }
                }
                .accessibilityLabel(Text(verbatim: DisplayPrivacy.plainText(parts)))
            } else { Text(verbatim: value) }
        } else { Text(verbatim: value) }
    }
}

private struct FrostedValue: View {
    var field: String
    var width: CGFloat
    var height: CGFloat

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: min(5, height / 3), style: .continuous)
        shape.fill(.regularMaterial)
            .overlay {
                LinearGradient(colors: [.white.opacity(0.08), .white.opacity(0.23), .white.opacity(0.05)],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                    .clipShape(shape)
            }
            .overlay {
                GeometryReader { area in
                    HStack(spacing: 4) {
                        Capsule().frame(width: area.size.width * 0.18)
                        Capsule().frame(width: area.size.width * 0.28)
                        Capsule().frame(width: area.size.width * 0.13)
                    }
                    .foregroundStyle(.white.opacity(0.24))
                    .frame(height: height * 0.25)
                    .blur(radius: max(2, height * 0.18))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .clipShape(shape)
            }
            .overlay(shape.strokeBorder(.white.opacity(0.16), lineWidth: 0.6))
            .frame(minWidth: min(22, width), idealWidth: width, maxWidth: width)
            .frame(height: height)
            .environment(\.colorScheme, .dark)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text(field + "已隐藏"))
    }
}
