import AppKit

/// 严重告警的「一定看得见」通道。
///
/// 为什么需要它：`UNUserNotification` 投递成功后，系统只给一条 5 秒的横幅，
/// 位置就在屏幕右上角、正好和面板重叠，正在干活时基本等于没有。
/// 这里再钉一张悬浮卡片，直到手动关闭或超时才消失。
///
/// 两个踩过的坑：
/// 1. **多显示器**：`NSScreen.main` 是「有键盘焦点窗口的那块屏」，后台应用没有窗口时
///    结果不稳定，曾把卡片画到副屏右上角、用户完全看不到。现在**每块屏各画一张**。
/// 2. **不抢焦点**：`nonactivatingPanel` + `orderFrontRegardless`，卡片浮在最上层，
///    但不会把正在输入的应用踢到后台。
final class AlertPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

/// 卡片本体自己画底色与描边，不靠 layer 背景：这样离屏渲染（核对样式）才画得出来
final class AlertCard: NSView {
    override func draw(_ dirtyRect: NSRect) {
        let r = bounds.insetBy(dx: 0.75, dy: 0.75)
        let path = NSBezierPath(roundedRect: r, xRadius: 14, yRadius: 14)
        NSColor(calibratedWhite: 0.075, alpha: 0.98).setFill()
        path.fill()
        NSColor(calibratedRed: 1.0, green: 0.33, blue: 0.30, alpha: 0.85).setStroke()
        path.lineWidth = 1.5
        path.stroke()
    }
}

/// 自绘胶囊按钮：标准 NSButton 在深色卡片上会画成浅灰立体块，离屏渲染也失真
final class PillButton: NSButton {
    override func draw(_ dirtyRect: NSRect) {
        let path = NSBezierPath(roundedRect: bounds,
                                xRadius: bounds.height / 2, yRadius: bounds.height / 2)
        NSColor(calibratedWhite: 1.0, alpha: isHighlighted ? 0.30 : 0.15).setFill()
        path.fill()
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 11, weight: .medium),
            .foregroundColor: NSColor.white
        ]
        let s = NSAttributedString(string: title, attributes: attrs)
        let sz = s.size()
        s.draw(at: NSPoint(x: (bounds.width - sz.width) / 2,
                           y: (bounds.height - sz.height) / 2))
    }
}

final class AlertWindow: NSObject {

    static let shared = AlertWindow()

    static let cardWidth: CGFloat = 384

    private var panels: [AlertPanel] = []
    private var activeMessage: (title: String, body: String)?
    private var dismissTimer: Timer?
    private var lastKey = ""
    private var lastShown = Date.distantPast

    /// - Parameters:
    ///   - key: 去重键。同一个 key 在 `cooldown` 内只弹一次
    ///     （引擎每轮探测都会推同一条事件，靠它收敛）。
    func show(title: String, body: String, key: String,
              cooldown: TimeInterval = 20, autoDismiss: TimeInterval = 45) {
        if Thread.isMainThread {
            present(title: title, body: body, key: key,
                    cooldown: cooldown, autoDismiss: autoDismiss)
        } else {
            DispatchQueue.main.async {
                self.present(title: title, body: body, key: key,
                             cooldown: cooldown, autoDismiss: autoDismiss)
            }
        }
    }

    private func present(title: String, body: String, key: String,
                         cooldown: TimeInterval, autoDismiss: TimeInterval) {
        let now = Date()
        if key == lastKey, now.timeIntervalSince(lastShown) < cooldown {
            Notifier.shared.trace("card skipped (cooldown) key=\(key)")
            return
        }
        lastKey = key
        lastShown = now

        close()

        var screens = NSScreen.screens
        if screens.isEmpty, let m = NSScreen.main { screens = [m] }
        guard !screens.isEmpty else {
            Notifier.shared.trace("card failed: no screen")
            return
        }

        activeMessage = (title, body)
        for screen in screens {
            let built = makeCard(title: title, body: body)
            let height = built.height
            let vf = screen.visibleFrame
            let rect = NSRect(x: vf.maxX - Self.cardWidth - 18,
                              y: vf.maxY - height - 18,
                              width: Self.cardWidth, height: height)
            let p = AlertPanel(contentRect: rect,
                               styleMask: [.borderless, .nonactivatingPanel],
                               backing: .buffered, defer: false)
            p.isFloatingPanel = true
            p.level = .statusBar
            p.backgroundColor = .clear
            p.isOpaque = false
            p.hasShadow = true
            p.isReleasedWhenClosed = false
            p.hidesOnDeactivate = false
            p.worksWhenModal = true
            p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
            p.isMovableByWindowBackground = true
            p.contentView = built.card
            panels.append(p)
            p.orderFrontRegardless()
            Notifier.shared.trace("card shown screen=\(screen.localizedName) "
                                  + "frame=\(NSStringFromRect(rect)) visible=\(p.isVisible)")
        }

        dismissTimer?.invalidate()
        dismissTimer = Timer.scheduledTimer(withTimeInterval: autoDismiss, repeats: false) { [weak self] _ in
            self?.close()
        }
    }

    @objc private func ackTapped() { close() }

    func refreshAddressDisplay() {
        guard let activeMessage else { return }
        for panel in panels {
            let rebuilt = makeCard(title: activeMessage.title, body: activeMessage.body)
            let old = panel.frame
            panel.contentView = rebuilt.card
            panel.setFrame(NSRect(x: old.minX, y: old.maxY - rebuilt.height,
                                  width: old.width, height: rebuilt.height), display: true)
        }
    }

    func close() {
        dismissTimer?.invalidate()
        dismissTimer = nil
        for p in panels { p.orderOut(nil) }
        panels.removeAll()
        activeMessage = nil
    }

    // MARK: - 卡片

    private func makeCard(title rawTitle: String, body rawBody: String) -> (card: NSView, height: CGFloat) {
        let title = DisplayPrivacy.text(rawTitle), body = DisplayPrivacy.text(rawBody)
        let width = Self.cardWidth
        let pad: CGFloat = 15
        let iconW: CGFloat = 28
        let textW = width - pad * 2 - iconW
        let bodyFont = NSFont.systemFont(ofSize: 11.5)
        let bodyAttr = NSAttributedString(string: clean(body),
                                          attributes: [.font: bodyFont])
        let bodyH = max(15, min(bodyAttr.boundingRect(
            with: NSSize(width: textW, height: 400),
            options: [.usesLineFragmentOrigin]).height.rounded(.up), 66))
        let titleH: CGFloat = 18
        let buttonH: CGFloat = 24
        let height = pad + titleH + 5 + bodyH + 12 + buttonH + pad

        let card = AlertCard(frame: NSRect(x: 0, y: 0, width: width, height: height))

        let icon = NSImageView(frame: NSRect(x: pad, y: height - pad - 21,
                                             width: 21, height: 21))
        icon.image = NSImage(systemSymbolName: "exclamationmark.triangle.fill",
                             accessibilityDescription: "告警")
        icon.contentTintColor = NSColor(calibratedRed: 1.0, green: 0.36, blue: 0.33, alpha: 1)
        icon.imageScaling = .scaleProportionallyUpOrDown
        card.addSubview(icon)

        let titleLabel = NSTextField(labelWithString: title)
        titleLabel.font = .systemFont(ofSize: 12.5, weight: .semibold)
        titleLabel.textColor = .white
        titleLabel.lineBreakMode = .byTruncatingTail
        titleLabel.frame = NSRect(x: pad + iconW, y: height - pad - titleH,
                                  width: textW, height: titleH)
        card.addSubview(titleLabel)

        let bodyLabel = NSTextField(wrappingLabelWithString: clean(body))
        bodyLabel.font = bodyFont
        bodyLabel.textColor = NSColor(calibratedWhite: 0.80, alpha: 1)
        bodyLabel.usesSingleLineMode = false
        bodyLabel.maximumNumberOfLines = 4
        // byWordWrapping 才是多行；改成 TruncatingTail 会把整段压成一行截断
        bodyLabel.lineBreakMode = .byWordWrapping
        bodyLabel.cell?.wraps = true
        bodyLabel.cell?.truncatesLastVisibleLine = true
        bodyLabel.frame = NSRect(x: pad + iconW,
                                 y: height - pad - titleH - 5 - bodyH,
                                 width: textW, height: bodyH)
        card.addSubview(bodyLabel)

        let hint = NSTextField(labelWithString: "菜单栏图标已转为「告警」")
        hint.font = .systemFont(ofSize: 9.5)
        hint.textColor = NSColor(calibratedWhite: 0.52, alpha: 1)
        hint.frame = NSRect(x: pad + 1, y: pad + 3, width: 200, height: 15)
        card.addSubview(hint)

        let ack = PillButton(title: "知道了", target: self, action: #selector(ackTapped))
        ack.frame = NSRect(x: width - pad - 74, y: pad - 4, width: 74, height: buttonH)
        card.addSubview(ack)

        return (card, height)
    }

    /// 开发期核对样式：把卡片离屏渲染成 PNG（本环境无屏幕录制权限，没法截屏）
    func previewImage(title: String, body: String, scale: CGFloat = 2) -> NSImage? {
        let built = makeCard(title: title, body: body)
        let size = built.card.frame.size
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: Int(size.width * scale), pixelsHigh: Int(size.height * scale),
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
            colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        rep.size = size
        built.card.cacheDisplay(in: built.card.bounds, to: rep)
        let img = NSImage(size: size)
        img.addRepresentation(rep)
        return img
    }

    /// 事件正文里有换行与多余空格，横幅上会显得很乱
    private func clean(_ s: String) -> String {
        s.replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "  ", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
