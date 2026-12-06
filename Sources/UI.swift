import SwiftUI

// MARK: - 配色

extension Color {
    static let panelBG = Color(red: 0.043, green: 0.047, blue: 0.055)
    static let cardBG = Color(red: 0.078, green: 0.082, blue: 0.094)
    static let cardBG2 = Color(red: 0.098, green: 0.103, blue: 0.118)
    static let stroke = Color.white.opacity(0.07)
    static let tPrimary = Color(red: 0.93, green: 0.94, blue: 0.95)
    static let tSecondary = Color(red: 0.56, green: 0.58, blue: 0.62)
    static let tMuted = Color(red: 0.38, green: 0.40, blue: 0.44)
    static let okGreen = Color(red: 0.20, green: 0.82, blue: 0.48)
    static let warnAmber = Color(red: 0.91, green: 0.64, blue: 0.24)
    static let badRed = Color(red: 0.90, green: 0.33, blue: 0.29)
    static let accentBlue = Color(red: 0.18, green: 0.48, blue: 1.0)
}

// MARK: - 组件

struct CardBox<Content: View>: View {
    var content: () -> Content
    init(@ViewBuilder content: @escaping () -> Content) { self.content = content }
    var body: some View {
        VStack(alignment: .leading, spacing: 10, content: content)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 14).fill(Color.cardBG))
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.stroke, lineWidth: 1))
    }
}

struct CardTitle: View {
    var icon: String
    var title: String
    var tint: Color = .tSecondary
    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: icon).font(.system(size: 10)).foregroundColor(tint)
            Text(title).font(.system(size: 12, weight: .semibold)).foregroundColor(.tPrimary)
        }
    }
}

struct CheckIcon: View {
    var status: CheckStatus
    var body: some View {
        Group {
            switch status {
            case .ok:
                Image(systemName: "checkmark.circle.fill").foregroundColor(.okGreen)
            case .warn:
                Image(systemName: "exclamationmark.circle.fill").foregroundColor(.warnAmber)
            case .bad:
                Image(systemName: "xmark.circle.fill").foregroundColor(.badRed)
            case .loading:
                Image(systemName: "circle.dotted").foregroundColor(.tMuted)
            }
        }
        .font(.system(size: 12))
        .frame(width: 14)
    }
}

struct Badge: View {
    var text: String
    var tint: Color
    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .medium))
            .foregroundColor(tint)
            .padding(.horizontal, 6)
            .padding(.vertical, 2.5)
            .background(RoundedRectangle(cornerRadius: 5).fill(tint.opacity(0.14)))
    }
}

struct FlagChip: View {
    var flag: PurityFlag
    @Environment(\.privateDNSNames) private var dnsNames
    private var tint: Color {
        switch flag.verdict {
        case .yes: return .badRed
        case .no: return .okGreen
        case .mixed, .unknown: return .warnAmber
        }
    }
    var body: some View {
        HStack(spacing: 0) {
            Text(flag.name).foregroundColor(tint)
            Text(flag.verdict.text).foregroundColor(tint.opacity(0.85))
        }
        .font(.system(size: 10.5))
        .frame(maxWidth: .infinity)
        .padding(.vertical, 5)
        .background(RoundedRectangle(cornerRadius: 7).fill(tint.opacity(0.11)))
        .help(dnsNames.map { DisplayPrivacy.plainText(DisplayPrivacy.parts(helpText, dnsNames: $0)) } ?? helpText)
    }

    private var helpText: String {
        let title = flag.name + " · " + flag.verdict.text
        return flag.evidence.isEmpty ? title : title + "。 " + flag.evidence
    }
}

struct ScoreRing: View {
    var score: Int
    var body: some View {
        ZStack {
            Circle().stroke(Color.white.opacity(0.08), lineWidth: 6)
            if score >= 0 {
                Circle().trim(from: 0, to: CGFloat(score) / 100)
                    .stroke(Color.okGreen, style: StrokeStyle(lineWidth: 6, lineCap: .round))
                    .rotationEffect(.degrees(-90))
            }
            Text(score < 0 ? "—" : String(score))
                .font(.system(size: 21, weight: .bold))
                .foregroundColor(.tPrimary)
        }
        .frame(width: 62, height: 62)
    }
}

struct MiniSwitch: View {
    var on: Bool
    var body: some View {
        Capsule()
            .fill(on ? Color.accentBlue : Color.white.opacity(0.16))
            .frame(width: 32, height: 18)
            .overlay(
                Circle()
                    .fill(Color.white)
                    .frame(width: 14, height: 14)
                    .offset(x: on ? 7 : -7)
            )
            .animation(.easeInOut(duration: 0.16), value: on)
    }
}

struct GuardButton: View {
    var title: String
    var tint: Color
    var enabled: Bool
    var action: () -> Void
    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 10.5))
                .foregroundColor(enabled ? tint : Color.tMuted)
                .padding(.horizontal, 9)
                .padding(.vertical, 4.5)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.cardBG2))
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.stroke, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .disabled(!enabled)
    }
}

// MARK: - 主界面

private struct UDPConfirmationButtonStyle: ButtonStyle {
    var primary = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundColor(primary ? .white : .tPrimary)
            .padding(.horizontal, 12)
            .frame(minWidth: 60, minHeight: 28)
            .background(RoundedRectangle(cornerRadius: 6).fill(primary ? Color.accentBlue : Color.white.opacity(0.13)))
            .contentShape(Rectangle())
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}

struct ContentView: View {
    @ObservedObject var m: EnvModel
    var scrollable: Bool = true
    @State private var confirmation: Confirmation?
    @State private var confirmingUDP = false
    private enum Confirmation: Identifiable {
        case baseline(String), directSpeed
        var id: String {
            switch self {
            case .baseline: return "baseline"
            case .directSpeed: return "speed"
            }
        }
    }

    private var cards: some View {
        VStack(spacing: 8) {
            header
            purityCard
            guardCard
            tzCard
            speedCard
        }
        .padding(11)
        .frame(width: 352)
    }

    var body: some View {
        Group {
            if scrollable {
                VStack(spacing: 0) {
                    ScrollView(.vertical, showsIndicators: false) { cards }
                    footer
                        .padding(.horizontal, 15)
                        .padding(.bottom, 9)
                        .padding(.top, 3)
                }
                .frame(width: 352, height: 838)
            } else {
                VStack(spacing: 8) {
                    cards
                    footer.padding(.horizontal, 4)
                }
            }
        }
        .background(Color.panelBG)
        .environment(\.privateDNSNames, m.hidesSensitiveInfo ? m.dnsNames : nil)
        .onDisappear { confirmingUDP = false }
        .alert(item: $confirmation) { item in
            switch item {
            case .baseline(let ip):
                return Alert(title: Text("确认保护基准？"), message: Text(DisplayPrivacy.text("今后将使用 \(ip) 判断出口是否变化。")),
                             primaryButton: .default(Text("确认基准")) { m.guardAccept(ip) }, secondaryButton: .cancel(Text("取消")))
            case .directSpeed:
                return Alert(title: Text("使用系统路径测速？"), message: Text("测速服务会看到当前系统出口地址。"),
                             primaryButton: .default(Text("开始测速")) { Task { await m.runSpeedTest(allowSystemPath: true) } }, secondaryButton: .cancel(Text("取消")))
            }
        }
    }

    // 顶部
    private var header: some View {
        HStack(alignment: .top, spacing: 7) {
            ZStack {
                if m.headlinePaused {
                    // 暂停态：琥珀色，与「正常绿」「告警黑红」都区分开
                    Circle().fill(Color.warnAmber.opacity(0.16)).frame(width: 42, height: 42)
                    RoundedRectangle(cornerRadius: 2.5)
                        .fill(Color.warnAmber)
                        .frame(width: 6, height: 19)
                        .offset(x: -6.5)
                    RoundedRectangle(cornerRadius: 2.5)
                        .fill(Color.warnAmber)
                        .frame(width: 6, height: 19)
                        .offset(x: 6.5)
                } else if m.headlineUnverified {
                    Image(systemName: "questionmark.circle.fill")
                        .font(.system(size: 25)).foregroundColor(.warnAmber)
                        .frame(width: 42, height: 42)
                } else if m.headlineOK {
                    Circle().fill(Color.okGreen.opacity(0.14)).frame(width: 42, height: 42)
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 19))
                        .foregroundColor(.okGreen)
                } else {
                    // 告警态：黑底 + 加粗感叹号，和菜单栏图标保持同一套语言
                    RoundedRectangle(cornerRadius: 11)
                        .fill(Color.black)
                        .frame(width: 42, height: 42)
                        .overlay(
                            RoundedRectangle(cornerRadius: 11)
                                .stroke(Color.badRed, lineWidth: 1.5)
                        )
                    Text("!")
                        .font(.system(size: 24, weight: .black))
                        .foregroundColor(.white)
                        .offset(y: -0.5)
                }
            }
            VStack(alignment: .leading, spacing: 3) {
                ViewThatFits(in: .horizontal) {
                    Text(m.headline).fixedSize()
                    Text(m.headline).font(.system(size: 13.5, weight: .semibold)).fixedSize()
                    VStack(alignment: .leading, spacing: 2) {
                        if !m.header.ipSummary.isEmpty {
                            Text(m.header.ipSummary).font(.system(size: 12, weight: .medium))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Text(m.header.title)
                    }
                }
                .font(.system(size: 15, weight: .semibold))
                .foregroundColor((m.headlinePaused || m.headlineUnverified) ? .warnAmber : (m.headlineOK ? .tPrimary : .badRed))
                HStack(spacing: 4) {
                    AddressText("出口 \(m.exitIP) · \(m.headCity)")
                        .font(.system(size: 10.5))
                        .foregroundColor(.tSecondary)
                    Image(systemName: "lock.fill").font(.system(size: 8)).foregroundColor(.tMuted)
                }
                if !m.header.note.isEmpty {
                    AddressText(m.header.note)
                        .font(.system(size: 10.5)).foregroundColor(.warnAmber)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            Button(action: m.toggleDisplayPrivacy) {
                Image(systemName: m.hidesSensitiveInfo ? "eye.slash" : "eye")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(m.hidesSensitiveInfo ? .accentBlue : .tSecondary)
                    .frame(width: 30, height: 30)
                    .background(Circle().fill(m.hidesSensitiveInfo ? Color.accentBlue.opacity(0.16) : .white.opacity(0.06)))
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("privacy.toggle")
            .accessibilityLabel(Text(m.hidesSensitiveInfo ? "显示 IP 和 DNS" : "隐藏 IP 和 DNS"))
            .help(m.hidesSensitiveInfo ? "显示 IP 和 DNS" : "隐藏 IP 和 DNS")
            .padding(.top, 6)
            Button {
                m.refreshAll()
            } label: {
                ZStack {
                    Circle().fill(Color.white.opacity(0.06)).frame(width: 30, height: 30)
                    Image(systemName: m.refreshing ? "hourglass" : "arrow.clockwise")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(m.refreshing ? Color.okGreen : Color.tSecondary)
                        .frame(width: 16, height: 16)
                }
                .frame(width: 30, height: 30)
            }
            .buttonStyle(.plain)
            .disabled(m.refreshing || m.guardBusy)
            .transaction { $0.animation = nil }
            .accessibilityIdentifier("diagnostics.refresh")
            .accessibilityLabel(Text(m.refreshing ? "体检刷新中" : "刷新体检"))
            .help("全套体检 + 让 AI 保护引擎立刻探一次出口")
            .padding(.top, 6)
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 2)
    }

    // IP 与纯净度
    private var purityCard: some View {
        CardBox {
            HStack(spacing: 4) {
                CardTitle(icon: "sparkles", title: "IP 与泄露", tint: .warnAmber)
                Spacer()
                if !m.flags.isEmpty {
                    Text("本 IP " + String(m.flags.filter { $0.verdict == .yes || $0.verdict == .no }.count) + "/6 项有结论")
                        .font(.system(size: 10)).foregroundColor(.tSecondary)
                }
            }

            HStack(alignment: .top, spacing: 11) {
                ScoreRing(score: m.displayedScore)
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 5) {
                        Badge(text: m.displayedScoreLabel, tint: m.displayedScore < 0 ? .warnAmber : .tPrimary)
                        if m.residential { Badge(text: "住宅 IP", tint: .okGreen) }
                        else if m.flags.contains(where: { $0.name == "机房" && $0.verdict == .yes }) {
                            Badge(text: "机房 IP", tint: .warnAmber)
                        }
                    }
                    GeometryReader { g in
                        ZStack(alignment: .leading) {
                            Capsule().fill(Color.white.opacity(0.07))
                            Capsule().fill(Color.okGreen.opacity(0.75))
                                .frame(width: g.size.width * CGFloat(max(0, m.displayedScore)) / 100)
                        }
                    }
                    .frame(height: 4)
                    AddressText(m.placeLine).font(.system(size: 10.5)).foregroundColor(.tSecondary).lineLimit(1)
                    AddressText(m.ispLine).font(.system(size: 10.5)).foregroundColor(.tSecondary).lineLimit(1)
                    AddressText(m.asnLine).font(.system(size: 9.5)).foregroundColor(.tMuted).lineLimit(1)
                }
            }

            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 5), count: 3), spacing: 5) {
                ForEach(m.flags) { f in FlagChip(flag: f) }
            }

            Divider().overlay(Color.stroke)

            VStack(spacing: 7) {
                ForEach(m.checks) { c in
                    HStack(alignment: .top, spacing: 6) {
                        CheckIcon(status: c.status).padding(.top, 1)
                        Text(c.title).font(.system(size: 11.5)).foregroundColor(.tPrimary).frame(width: 52, alignment: .leading)
                        AddressText(c.text)
                            .font(.system(size: 11.5))
                            .foregroundColor(.tSecondary)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                        if c.title == "WebRTC" && !confirmingUDP {
                            Button("测 UDP") { confirmingUDP = true }
                                .accessibilityIdentifier("udp.request")
                                .buttonStyle(.plain).foregroundColor(.accentBlue)
                                .disabled(m.nativeUDPBusy)
                        }
                        Spacer(minLength: 0)
                    }
                    if c.title == "WebRTC" && confirmingUDP { udpConfirmation }
                }
            }

            Button {
                withAnimation(.easeInOut(duration: 0.16)) { m.showDetails.toggle() }
            } label: {
                HStack(spacing: 3) {
                    Text("更多细节").font(.system(size: 10.5, weight: .medium))
                    Image(systemName: m.showDetails ? "chevron.up" : "chevron.down").font(.system(size: 8, weight: .bold))
                }
                .foregroundColor(.accentBlue)
            }
            .buttonStyle(.plain)

            if m.showDetails {
                VStack(spacing: 4) {
                    ForEach(m.details) { d in
                        HStack(alignment: .top, spacing: 6) {
                            Text(d.key).font(.system(size: 10)).foregroundColor(.tMuted).frame(width: 68, alignment: .leading)
                            AddressText(d.value).font(.system(size: 10)).foregroundColor(.tSecondary)
                            Spacer(minLength: 0)
                        }
                    }
                }
                .padding(.top, 2)
            }
        }
    }

    private var udpConfirmation: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text("检测本机 UDP？").font(.system(size: 12, weight: .semibold))
            Text("STUN 服务会看到本机 UDP 的出口地址。此检查只覆盖本机应用。")
                .font(.system(size: 11)).foregroundColor(.tSecondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("取消") { confirmingUDP = false }
                    .buttonStyle(UDPConfirmationButtonStyle())
                    .accessibilityIdentifier("udp.cancel")
                    .keyboardShortcut(.cancelAction)
                Button("开始检测") {
                    guard confirmingUDP else { return }
                    confirmingUDP = false
                    Task { await m.runNativeUDPCheck() }
                }
                .buttonStyle(UDPConfirmationButtonStyle(primary: true))
                .accessibilityIdentifier("udp.start")
            }
        }
        .foregroundColor(.tPrimary)
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.cardBG2))
        .accessibilityAction(.escape) { confirmingUDP = false }
    }

    // 时区
    private var tzCard: some View {
        CardBox {
            CardTitle(icon: "clock", title: "时区")

            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(m.selectedCity.name).font(.system(size: 24, weight: .bold)).foregroundColor(.tPrimary)
                Text(m.timeInSelected)
                    .font(.system(size: 22, weight: .medium))
                    .monospacedDigit()
                    .foregroundColor(.tSecondary)
                Spacer()
                Badge(text: m.selectedMatchesIP ? "和 IP 一致" : "与 IP 不一致",
                      tint: m.selectedMatchesIP ? .okGreen : .warnAmber)
                Badge(text: m.autoTZ ? "自动时区开" : "自动时区关", tint: m.autoTZ ? .warnAmber : .okGreen)
            }

            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 5), count: 4), spacing: 5) {
                ForEach(m.cityOptions) { c in
                    let isSel = c.tz == m.selectedCity.tz
                    let isIP = m.isDynamicCity(c)
                    Button {
                        m.switchTimeZone(to: c)
                    } label: {
                        HStack(spacing: 3) {
                            Text(c.name)
                                .font(.system(size: 11.5, weight: isSel ? .semibold : .regular))
                                .foregroundColor(isSel ? .white : (isIP ? .accentBlue : .tSecondary))
                                .lineLimit(1)
                                .minimumScaleFactor(0.85)
                            if isIP && !isSel {
                                // 动态补充的城市，标一个 IP 点，避免以为是预设项
                                Circle().fill(Color.accentBlue)
                                    .frame(width: 4, height: 4)
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                        .background(
                            RoundedRectangle(cornerRadius: 8)
                                .fill(isSel ? Color.accentBlue
                                      : (isIP ? Color.accentBlue.opacity(0.14) : Color.cardBG2))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color.accentBlue.opacity(isIP && !isSel ? 0.55 : 0), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .help(isIP ? "按当前出口 IP 动态补充：\(c.tz)" : c.tz)
                }
            }

            HStack(spacing: 5) {
                Image(systemName: m.selectedMatchesIP ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.system(size: 10))
                    .foregroundColor(m.selectedMatchesIP ? .okGreen : .warnAmber)
                AddressText(m.consistencyText).font(.system(size: 10.5))
                    .foregroundColor(m.selectedMatchesIP ? .okGreen : .warnAmber)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(RoundedRectangle(cornerRadius: 8)
                .fill((m.selectedMatchesIP ? Color.okGreen : Color.warnAmber).opacity(0.08)))

            HStack(spacing: 6) {
                Text(m.locked ? "已锁定\(m.selectedCity.name)" : "锁定\(m.selectedCity.name)").font(.system(size: 11.5)).foregroundColor(.tPrimary)
                Button {
                    m.toggleLock(!m.locked)
                } label: {
                    MiniSwitch(on: m.locked)
                }
                .buttonStyle(.plain)
                Spacer()
                Button {
                    m.restoreTimeZone()
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.uturn.backward").font(.system(size: 9))
                        Text("恢复原样").font(.system(size: 10.5))
                    }
                    .foregroundColor(.tSecondary)
                }
                .buttonStyle(.plain)
                .disabled(!m.canRestoreTimeZone)
            }

            if let err = m.tzError {
                HStack(spacing: 4) {
                    Image(systemName: "xmark.circle.fill").font(.system(size: 9)).foregroundColor(.badRed)
                    AddressText(err).font(.system(size: 9.5)).foregroundColor(.badRed)
                    Spacer(minLength: 0)
                }
            }

            Text("点城市或「对齐 IP 时区」就直接切换（会弹系统密码框），自动时区保持关闭。")
                .font(.system(size: 9))
                .foregroundColor(.tMuted)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // AI 保护监控
    private var guardCard: some View {
        let g = m.guardSnapshot
        return CardBox {
            HStack(spacing: 4) {
                CardTitle(icon: "shield.lefthalf.filled", title: "AI 保护", tint: guardTint(g))
                Spacer()
                if g.loaded {
                    Badge(text: g.statusText, tint: guardTint(g))
                } else {
                    Badge(text: "未接入", tint: .tMuted)
                }
            }

            if !g.loaded {
                Text("监控状态尚不可读。")
                    .font(.system(size: 10.5)).foregroundColor(.tSecondary)
                GuardButton(title: "启动引擎", tint: .accentBlue, enabled: !m.guardBusy) {
                    m.restartEngine()
                }
            } else {
                HStack(alignment: .top, spacing: 14) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("基准").font(.system(size: 9)).foregroundColor(.tMuted)
                        AddressText(g.baselineIP ?? "—")
                            .font(.system(size: 12, weight: .semibold)).monospacedDigit()
                            .foregroundColor(.tPrimary)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(g.freshSample ? "当前出口" : "上次确认出口").font(.system(size: 9)).foregroundColor(.tMuted)
                        AddressText((g.freshSample ? g.currentIP : g.lastValidIP) ?? "—")
                            .font(.system(size: 12, weight: .semibold)).monospacedDigit()
                            .foregroundColor(g.severity == 0 ? .okGreen : .warnAmber)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("必需站点成功").font(.system(size: 9)).foregroundColor(.tMuted)
                        Text(siteSummary(g))
                            .font(.system(size: 12, weight: .semibold)).monospacedDigit()
                            .foregroundColor(g.freshSample ? .okGreen : .warnAmber)
                    }
                }

                AddressText(g.message.isEmpty ? "—" : g.message)
                    .font(.system(size: 10)).foregroundColor(.tSecondary)
                    .fixedSize(horizontal: false, vertical: true)

                if !g.points.isEmpty {
                    DisclosureGroup {
                        ForEach(g.points) { point in
                            VStack(alignment: .leading, spacing: 2) {
                                AddressText(point.service).foregroundColor(.tPrimary)
                                AddressText(point.host).foregroundColor(.tMuted)
                                AddressText(point.error ?? point.ip ?? "未取得结果")
                                    .foregroundColor(point.error == nil && point.ip != nil ? .tSecondary : .warnAmber)
                                Text("上次成功 " + GuardSnapshot.ageText(point.lastValidAt)).foregroundColor(.tMuted)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } label: { Text("站点明细").foregroundColor(.tSecondary) }
                    .tint(.tSecondary)
                    .font(.system(size: 10))
                }

                if let outcome = g.enforcement {
                    AddressText("最近处置 · " + GuardSnapshot.ageText(outcome.time) + " · " + outcome.reason + " · " + outcome.summary)
                        .font(.system(size: 10)).foregroundColor(.tSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if g.paused {
                    HStack(spacing: 5) {
                        Image(systemName: "pause.circle.fill").font(.system(size: 10))
                        Text("监控已暂停：不再探测出口，也不会强制退出 AI 程序")
                            .font(.system(size: 9.5))
                        Spacer(minLength: 0)
                    }
                    .foregroundColor(.warnAmber)
                }

                HStack(spacing: 10) {
                    Label(g.engineAlive ? "引擎在跑" : "引擎离线", systemImage: g.engineAlive ? "bolt.fill" : "bolt.slash")
                        .font(.system(size: 9.5))
                        .foregroundColor(g.engineAlive ? .okGreen : .badRed)
                    Text("心跳 \(g.heartbeatText)")
                        .font(.system(size: 9.5))
                        .foregroundColor(g.heartbeatLevel >= 3 ? .badRed
                                         : (g.heartbeatLevel == 2 ? .warnAmber : .tMuted))
                    Spacer()
                    Text("受保护在跑 " + (m.guardTargets.map(String.init) ?? "未核实")).font(.system(size: 9.5)).foregroundColor(.tMuted)
                }
                Text("上次检查 \(g.checkedText) · 上次全站一致 \(g.lastValidText)")
                    .font(.system(size: 9.5)).foregroundColor(.tSecondary)

                HStack(spacing: 6) {
                    Image(systemName: m.notifyAllowed ? "bell.fill" : "bell.slash")
                        .font(.system(size: 9))
                        .foregroundColor(m.notifyAllowed ? .okGreen : .tMuted)
                    Text("系统通知 \(m.notifyText)")
                        .font(.system(size: 9.5))
                        .foregroundColor(m.notifyAllowed ? .okGreen : .tMuted)
                    Spacer()
                    if !m.notifyAllowed {
                        Button(action: { m.enableNotifications() }) {
                            Text("开启通知")
                                .font(.system(size: 9.5))
                                .foregroundColor(.accentBlue)
                        }
                        .buttonStyle(.plain)
                    } else {
                        Button(action: { m.testAlert() }) {
                            Text("测试")
                                .font(.system(size: 9.5))
                                .foregroundColor(.accentBlue)
                        }
                        .buttonStyle(.plain)
                        .help("立刻弹一条测试告警：横幅 + 右上角悬浮卡片")
                    }
                }

                if let e = g.events.first {
                    HStack(alignment: .top, spacing: 5) {
                        Circle().fill(guardKindTint(e.kind)).frame(width: 4, height: 4).padding(.top, 5)
                        VStack(alignment: .leading, spacing: 1) {
                            AddressText(e.title).font(.system(size: 10)).foregroundColor(.tPrimary).lineLimit(1)
                            AddressText(eventTime(e.time) + " · " + e.body)
                                .font(.system(size: 9)).foregroundColor(.tMuted).lineLimit(1)
                        }
                        Spacer(minLength: 0)
                    }
                }

                HStack(spacing: 6) {
                    GuardButton(title: "立即检查", tint: .tSecondary, enabled: !m.guardBusy && !g.paused) {
                        m.guardAction(.check)
                    }
                    .help(g.paused ? "监控已暂停，先点「恢复监控」" : "立刻探一次出口")
                    GuardButton(title: g.paused ? "恢复监控" : "暂停监控", tint: .tSecondary, enabled: !m.guardBusy) {
                        m.guardTogglePause()
                    }
                    if m.guardCanAccept, let ip = g.candidateIP {
                        GuardButton(title: g.baselineIP == nil ? "确认首次基准" : "确认新基准", tint: .warnAmber, enabled: !m.guardBusy) {
                            confirmation = .baseline(ip)
                        }
                    }
                    if !g.paused && (!g.engineAlive || g.heartbeatLevel >= 3) {
                        GuardButton(title: "重启引擎", tint: .badRed, enabled: !m.guardBusy) {
                            m.restartEngine()
                        }
                    }
                    Spacer(minLength: 0)
                }
            }
            if let err = m.guardError {
                Label { AddressText(err) } icon: { Image(systemName: "exclamationmark.circle.fill") }
                    .font(.system(size: 9.5)).foregroundColor(.badRed)
            }
        }
    }

    private func guardTint(_ g: GuardSnapshot) -> Color {
        if g.severity >= 3 { return .badRed }
        return g.severity == 0 ? .okGreen : .warnAmber
    }

    private func guardKindTint(_ kind: String) -> Color {
        switch kind {
        case "recovered", "stable", "baseline", "accepted": return .okGreen
        case "drift", "node", "inconsistent", "unavailable", "core_down", "tun_off", "unsafe", "offline":
            return .badRed
        default: return .tMuted
        }
    }

    private func siteSummary(_ g: GuardSnapshot) -> String {
        guard !g.requiredHosts.isEmpty else { return "未核实" }
        let required = Set(g.requiredHosts)
        let ok = g.points.filter { required.contains($0.host) && $0.ip != nil && $0.error == nil }.count
        return "\(ok)/\(required.count)"
    }

    private func eventTime(_ d: Date) -> String {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm"
        return f.string(from: d)
    }

    // 测速
    private var speedCard: some View {
        CardBox {
            CardTitle(icon: "speedometer", title: "测速")

            HStack(spacing: 6) {
                ForEach(SpeedMode.allCases) { mode in
                    Button {
                        m.speedMode = mode
                    } label: {
                        Text(mode.rawValue)
                            .font(.system(size: 11.5, weight: m.speedMode == mode ? .semibold : .regular))
                            .foregroundColor(m.speedMode == mode ? .accentBlue : .tSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                            .background(RoundedRectangle(cornerRadius: 8)
                                .fill(Color.cardBG2))
                            .overlay(RoundedRectangle(cornerRadius: 8)
                                .stroke(m.speedMode == mode ? Color.accentBlue : Color.clear, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                }
                Button {
                    if m.speedMode == .direct { confirmation = .directSpeed }
                    else { Task { await m.runSpeedTest() } }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: m.speedRunning ? "hourglass" : "play.fill").font(.system(size: 9))
                        Text(m.speedRunning ? "测速中" : "开始").font(.system(size: 12, weight: .semibold))
                    }
                    .foregroundColor(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6.5)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color.accentBlue))
                }
                .buttonStyle(.plain)
                .disabled(m.speedRunning)
            }

            if m.speedRunning {
                ProgressView(value: m.speedProgress).progressViewStyle(.linear).tint(.accentBlue)
            }
            if !m.speedText.isEmpty {
                AddressText(m.speedText).font(.system(size: 10.5)).foregroundColor(.tSecondary)
                    .lineLimit(1)
            }
        }
    }

    // 底部
    private var footer: some View {
        HStack(spacing: 4) {
            Text("上次检测 \(lastCheckText) · 每 5 分钟自动刷新")
                .font(.system(size: 10)).foregroundColor(.tMuted)
            Spacer()
            Button {
                NSApplication.shared.terminate(nil)
            } label: {
                Text("退出").font(.system(size: 10)).foregroundColor(.tSecondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.bottom, 2)
    }

    private var lastCheckText: String {
        guard let d = m.lastCheck else { return "—" }
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return f.string(from: d)
    }
}
