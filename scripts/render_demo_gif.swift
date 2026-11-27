#!/usr/bin/env swift
// Renders a crisp, pixel-aligned High-Tensile Industrial demo GIF for `taut` v3.1.1.
// Matches the real `taut v3.1.1` Issue-First diagnostic cards & TUI output 1-to-1.
//
// Usage:
//   swift scripts/render_demo_gif.swift [output.gif]

import AppKit
import CoreGraphics
import CoreText
import Foundation

// MARK: - Brand Palette ("High-Tensile Industrial")

struct RGB {
    let r: CGFloat
    let g: CGFloat
    let b: CGFloat
    let a: CGFloat

    init(_ r: Int, _ g: Int, _ b: Int, _ a: CGFloat = 1.0) {
        self.r = CGFloat(r) / 255.0
        self.g = CGFloat(g) / 255.0
        self.b = CGFloat(b) / 255.0
        self.a = a
    }

    var cg: CGColor { CGColor(srgbRed: r, green: g, blue: b, alpha: a) }
    var ns: NSColor { NSColor(srgbRed: r, green: g, blue: b, alpha: a) }
}

enum Palette {
    static let backdropTop = RGB(6, 11, 20)
    static let backdropBot = RGB(12, 20, 36)
    static let winBg       = RGB(11, 17, 32)       // #0B1120
    static let titleBg     = RGB(17, 24, 39)       // #111827
    static let border      = RGB(30, 41, 59)       // #1E293B
    static let selBg       = RGB(19, 35, 58)
    static let pillBg      = RGB(15, 29, 48)
    static let pillBorder  = RGB(34, 211, 238, 0.35)

    // Official Brand Tokens
    static let cyan        = RGB(34, 211, 238)     // #22D3EE Tensile Cyan
    static let emerald     = RGB(16, 185, 129)     // #10B981 Emerald Wire
    static let amber       = RGB(245, 158, 11)     // #F59E0B Amber Tension
    static let vermilion   = RGB(239, 68, 68)      // #EF4444 Signal Vermilion
    static let violet      = RGB(167, 139, 250)    // #A78BFA Violet Oxide
    static let bright      = RGB(248, 250, 252)    // #F8FAFC Steel Bright
    static let body        = RGB(203, 213, 225)    // #CBD5E1 Slate Body
    static let muted       = RGB(100, 116, 139)    // #64748B Graphite Muted
    static let dim         = RGB(71, 85, 105)
}

// MARK: - Terminal Line Model

struct Span {
    let text: String
    let color: RGB
    let bold: Bool

    init(_ text: String, _ color: RGB = Palette.body, bold: Bool = false) {
        self.text = text
        self.color = color
        self.bold = bold
    }
}

struct Line {
    let spans: [Span]
    let highlightRow: Bool
    let cursorAtEnd: Bool

    init(_ spans: [Span] = [], highlight: Bool = false, cursor: Bool = false) {
        self.spans = spans
        self.highlightRow = highlight
        self.cursorAtEnd = cursor
    }
}

struct FrameSpec {
    let badge: String
    let lines: [Line]
    let durationSec: Double
}

// MARK: - Canvas Renderer

final class TerminalRenderer {
    let width = 1040
    let height = 620
    let winRect = CGRect(x: 34, y: 26, width: 972, height: 568)
    let titleBarH: CGFloat = 40
    let cellW: CGFloat = 8.9
    let cellH: CGFloat = 21.5
    let originX: CGFloat = 54
    let originY: CGFloat = 80

    let regularFont: NSFont
    let boldFont: NSFont
    let titleFont: NSFont
    let badgeFont: NSFont

    init() {
        self.regularFont = NSFont.monospacedSystemFont(ofSize: 14.0, weight: .regular)
        self.boldFont    = NSFont.monospacedSystemFont(ofSize: 14.0, weight: .semibold)
        self.titleFont   = NSFont.monospacedSystemFont(ofSize: 12.5, weight: .medium)
        self.badgeFont   = NSFont.monospacedSystemFont(ofSize: 11.0, weight: .semibold)
    }

    func render(spec: FrameSpec, to url: URL) throws {
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: width,
            pixelsHigh: height,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            throw NSError(domain: "render", code: 1)
        }

        NSGraphicsContext.saveGraphicsState()
        let baseCtx = NSGraphicsContext(bitmapImageRep: rep)!
        let ctx = baseCtx.cgContext
        ctx.setAllowsAntialiasing(true)
        ctx.setShouldAntialias(true)
        ctx.setAllowsFontSmoothing(true)
        ctx.setShouldSmoothFonts(true)

        ctx.translateBy(x: 0, y: CGFloat(height))
        ctx.scaleBy(x: 1, y: -1)
        NSGraphicsContext.current = NSGraphicsContext(cgContext: ctx, flipped: true)

        drawBackdrop(ctx)
        drawWindowChrome(ctx, badge: spec.badge)
        drawTerminalLines(ctx, lines: spec.lines)

        NSGraphicsContext.restoreGraphicsState()

        guard let png = rep.representation(using: .png, properties: [:]) else {
            throw NSError(domain: "png", code: 2)
        }
        try png.write(to: url)
    }

    private func drawBackdrop(_ ctx: CGContext) {
        let cs = CGColorSpaceCreateDeviceRGB()
        let grad = CGGradient(
            colorsSpace: cs,
            colors: [Palette.backdropTop.cg, Palette.backdropBot.cg] as CFArray,
            locations: [0.0, 1.0]
        )!
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: 0, y: 0),
            end: CGPoint(x: CGFloat(width), y: CGFloat(height)),
            options: []
        )

        let glow = CGGradient(
            colorsSpace: cs,
            colors: [RGB(34, 211, 238, 0.09).cg, RGB(34, 211, 238, 0.0).cg] as CFArray,
            locations: [0.0, 1.0]
        )!
        ctx.drawRadialGradient(
            glow,
            startCenter: CGPoint(x: 240, y: 120),
            startRadius: 10,
            endCenter: CGPoint(x: 240, y: 120),
            endRadius: 420,
            options: []
        )
    }

    private func drawWindowChrome(_ ctx: CGContext, badge: String) {
        let radius: CGFloat = 14
        let winPath = CGPath(roundedRect: winRect, cornerWidth: radius, cornerHeight: radius, transform: nil)

        ctx.saveGState()
        ctx.setShadow(offset: CGSize(width: 0, height: 14), blur: 28, color: RGB(0, 0, 0, 0.65).cg)
        ctx.setFillColor(Palette.winBg.cg)
        ctx.addPath(winPath)
        ctx.fillPath()
        ctx.restoreGState()

        ctx.saveGState()
        ctx.addPath(winPath)
        ctx.clip()

        ctx.setFillColor(Palette.winBg.cg)
        ctx.fill(winRect)

        let tbRect = CGRect(x: winRect.minX, y: winRect.minY, width: winRect.width, height: titleBarH)
        ctx.setFillColor(Palette.titleBg.cg)
        ctx.fill(tbRect)

        ctx.setStrokeColor(Palette.border.cg)
        ctx.setLineWidth(1.0)
        ctx.move(to: CGPoint(x: winRect.minX, y: winRect.minY + titleBarH))
        ctx.addLine(to: CGPoint(x: winRect.maxX, y: winRect.minY + titleBarH))
        ctx.strokePath()

        let accentGrad = CGGradient(
            colorsSpace: CGColorSpaceCreateDeviceRGB(),
            colors: [RGB(34, 211, 238, 0.0).cg, RGB(34, 211, 238, 0.45).cg, RGB(34, 211, 238, 0.0).cg] as CFArray,
            locations: [0.0, 0.5, 1.0]
        )!
        ctx.saveGState()
        ctx.clip(to: CGRect(x: winRect.minX + 60, y: winRect.minY, width: winRect.width - 120, height: 1.5))
        ctx.drawLinearGradient(
            accentGrad,
            start: CGPoint(x: winRect.minX + 60, y: winRect.minY),
            end: CGPoint(x: winRect.maxX - 60, y: winRect.minY),
            options: []
        )
        ctx.restoreGState()

        let cy = winRect.minY + titleBarH / 2.0
        let dots: [(CGFloat, RGB)] = [
            (winRect.minX + 22, RGB(255, 95, 86)),
            (winRect.minX + 42, RGB(255, 189, 46)),
            (winRect.minX + 62, RGB(39, 201, 63)),
        ]
        for (cx, col) in dots {
            ctx.setFillColor(col.cg)
            ctx.fillEllipse(in: CGRect(x: cx - 5.5, y: cy - 5.5, width: 11, height: 11))
        }

        let titleStr = "taut  —  ~/projects/acme-api"
        let titleAttrs: [NSAttributedString.Key: Any] = [
            .font: titleFont,
            .foregroundColor: Palette.muted.ns,
        ]
        let tSize = (titleStr as NSString).size(withAttributes: titleAttrs)
        let tx = winRect.midX - tSize.width / 2.0
        let ty = winRect.minY + (titleBarH - tSize.height) / 2.0 - 0.5
        (titleStr as NSString).draw(at: NSPoint(x: tx, y: ty), withAttributes: titleAttrs)

        let badgeAttrs: [NSAttributedString.Key: Any] = [
            .font: badgeFont,
            .foregroundColor: Palette.cyan.ns,
        ]
        let bSize = (badge as NSString).size(withAttributes: badgeAttrs)
        let pillW = bSize.width + 18
        let pillH: CGFloat = 22
        let pillRect = CGRect(
            x: winRect.maxX - pillW - 14,
            y: winRect.minY + (titleBarH - pillH) / 2.0,
            width: pillW,
            height: pillH
        )
        let pillPath = CGPath(roundedRect: pillRect, cornerWidth: 6, cornerHeight: 6, transform: nil)
        ctx.setFillColor(Palette.pillBg.cg)
        ctx.addPath(pillPath)
        ctx.fillPath()
        ctx.setStrokeColor(Palette.pillBorder.cg)
        ctx.setLineWidth(1.0)
        ctx.addPath(pillPath)
        ctx.strokePath()
        (badge as NSString).draw(
            at: NSPoint(x: pillRect.minX + 9, y: pillRect.minY + (pillH - bSize.height) / 2.0 - 0.5),
            withAttributes: badgeAttrs
        )

        ctx.restoreGState()

        ctx.setStrokeColor(Palette.border.cg)
        ctx.setLineWidth(1.0)
        ctx.addPath(winPath)
        ctx.strokePath()
    }

    private func drawTerminalLines(_ ctx: CGContext, lines: [Line]) {
        for (rowIdx, line) in lines.enumerated() {
            let y = originY + CGFloat(rowIdx) * cellH

            if line.highlightRow {
                let rowRect = CGRect(
                    x: winRect.minX + 12,
                    y: y - 2,
                    width: winRect.width - 24,
                    height: cellH + 2
                )
                let rp = CGPath(roundedRect: rowRect, cornerWidth: 5, cornerHeight: 5, transform: nil)
                ctx.setFillColor(Palette.selBg.cg)
                ctx.addPath(rp)
                ctx.fillPath()

                ctx.setFillColor(Palette.cyan.cg)
                ctx.fill(CGRect(x: rowRect.minX, y: rowRect.minY + 3, width: 2.5, height: rowRect.height - 6))
            }

            var col = 0
            for span in line.spans {
                for ch in span.text {
                    let x = originX + CGFloat(col) * cellW
                    if drawSpecialGlyph(ctx, ch: ch, x: x, y: y, color: span.color) {
                        col += 1
                        continue
                    }
                    let font = span.bold ? boldFont : regularFont
                    let attrs: [NSAttributedString.Key: Any] = [
                        .font: font,
                        .foregroundColor: span.color.ns,
                    ]
                    (String(ch) as NSString).draw(at: NSPoint(x: x, y: y), withAttributes: attrs)
                    col += 1
                }
            }

            if line.cursorAtEnd {
                let cx = originX + CGFloat(col) * cellW + 1
                ctx.setFillColor(Palette.cyan.cg)
                ctx.fill(CGRect(x: cx, y: y + 2, width: cellW - 1, height: cellH - 5))
            }
        }
    }

    private func drawSpecialGlyph(_ ctx: CGContext, ch: Character, x: CGFloat, y: CGFloat, color: RGB) -> Bool {
        let midX = x + cellW * 0.5
        let midY = y + cellH * 0.47
        let topY = y - 1.5
        let botY = y + cellH + 0.5
        let leftX = x - 0.5
        let rightX = x + cellW + 0.5

        ctx.saveGState()
        ctx.setStrokeColor(color.cg)
        ctx.setFillColor(color.cg)
        ctx.setLineWidth(1.5)
        ctx.setLineCap(.butt)

        switch ch {
        case "─":
            ctx.move(to: CGPoint(x: leftX, y: midY))
            ctx.addLine(to: CGPoint(x: rightX, y: midY))
            ctx.strokePath()
            ctx.restoreGState()
            return true

        case "│":
            ctx.move(to: CGPoint(x: midX, y: topY))
            ctx.addLine(to: CGPoint(x: midX, y: botY))
            ctx.strokePath()
            ctx.restoreGState()
            return true

        case "╭":
            ctx.move(to: CGPoint(x: midX, y: botY))
            ctx.addArc(tangent1End: CGPoint(x: midX, y: midY), tangent2End: CGPoint(x: rightX, y: midY), radius: 5.0)
            ctx.addLine(to: CGPoint(x: rightX, y: midY))
            ctx.strokePath()
            ctx.restoreGState()
            return true

        case "╰":
            ctx.move(to: CGPoint(x: midX, y: topY))
            ctx.addArc(tangent1End: CGPoint(x: midX, y: midY), tangent2End: CGPoint(x: rightX, y: midY), radius: 5.0)
            ctx.addLine(to: CGPoint(x: rightX, y: midY))
            ctx.strokePath()
            ctx.restoreGState()
            return true

        case "├":
            ctx.move(to: CGPoint(x: midX, y: topY))
            ctx.addLine(to: CGPoint(x: midX, y: botY))
            ctx.move(to: CGPoint(x: midX, y: midY))
            ctx.addLine(to: CGPoint(x: rightX, y: midY))
            ctx.strokePath()
            ctx.restoreGState()
            return true

        case "◈":
            let rOuter: CGFloat = 4.9
            let rInner: CGFloat = 2.0
            ctx.setLineWidth(1.35)
            ctx.move(to: CGPoint(x: midX, y: midY - rOuter))
            ctx.addLine(to: CGPoint(x: midX + rOuter, y: midY))
            ctx.addLine(to: CGPoint(x: midX, y: midY + rOuter))
            ctx.addLine(to: CGPoint(x: midX - rOuter, y: midY))
            ctx.closePath()
            ctx.strokePath()

            ctx.move(to: CGPoint(x: midX, y: midY - rInner))
            ctx.addLine(to: CGPoint(x: midX + rInner, y: midY))
            ctx.addLine(to: CGPoint(x: midX, y: midY + rInner))
            ctx.addLine(to: CGPoint(x: midX - rInner, y: midY))
            ctx.closePath()
            ctx.fillPath()
            ctx.restoreGState()
            return true

        case "▸":
            ctx.move(to: CGPoint(x: x + 1.5, y: midY - 4.2))
            ctx.addLine(to: CGPoint(x: x + cellW - 1.5, y: midY))
            ctx.addLine(to: CGPoint(x: x + 1.5, y: midY + 4.2))
            ctx.closePath()
            ctx.fillPath()
            ctx.restoreGState()
            return true

        case "✕":
            let r: CGFloat = 3.5
            ctx.setLineWidth(1.7)
            ctx.setLineCap(.round)
            ctx.move(to: CGPoint(x: midX - r, y: midY - r))
            ctx.addLine(to: CGPoint(x: midX + r, y: midY + r))
            ctx.move(to: CGPoint(x: midX + r, y: midY - r))
            ctx.addLine(to: CGPoint(x: midX - r, y: midY + r))
            ctx.strokePath()
            ctx.restoreGState()
            return true

        case "·":
            ctx.fillEllipse(in: CGRect(x: midX - 1.4, y: midY - 1.4, width: 2.8, height: 2.8))
            ctx.restoreGState()
            return true

        case "~" where color.r == Palette.amber.r && color.g == Palette.amber.g:
            ctx.setLineWidth(1.6)
            ctx.setLineCap(.round)
            ctx.move(to: CGPoint(x: leftX, y: midY))
            ctx.addCurve(
                to: CGPoint(x: rightX, y: midY),
                control1: CGPoint(x: x + cellW * 0.28, y: midY - 4.2),
                control2: CGPoint(x: x + cellW * 0.72, y: midY + 4.2)
            )
            ctx.strokePath()
            ctx.restoreGState()
            return true

        default:
            ctx.restoreGState()
            return false
        }
    }
}

// MARK: - Storyboard (4 Authentic Scenes Matching Real `taut v3.1.1`)

func promptLine(_ typed: String, cursor: Bool = false) -> Line {
    Line([
        Span("  ~/acme-api ", Palette.muted),
        Span("(main) ", Palette.cyan),
        Span("❯ ", Palette.cyan, bold: true),
        Span(typed, Palette.bright, bold: true),
    ], cursor: cursor)
}

func lockupLine() -> Line {
    Line([
        Span("  ◈──◈  ", Palette.cyan),
        Span("taut", Palette.bright, bold: true),
        Span("   v3.1.1", Palette.muted),
    ])
}

func railDivider(_ len: Int = 86) -> Line {
    Line([Span("  ├" + String(repeating: "─", count: len), Palette.muted)])
}

func plainDivider(_ len: Int = 90) -> Line {
    Line([Span("  " + String(repeating: "─", count: len), Palette.dim)])
}

func addTypingFrames(into frames: inout [FrameSpec], badge: String, cmd: String) {
    frames.append(FrameSpec(badge: badge, lines: [promptLine("", cursor: true)], durationSec: 0.22))
    let chars = Array(cmd)
    var i = 0
    while i < chars.count {
        i = min(chars.count, i + 2)
        let prefix = String(chars[0..<i])
        frames.append(FrameSpec(badge: badge, lines: [promptLine(prefix, cursor: true)], durationSec: 0.055))
    }
    frames.append(FrameSpec(badge: badge, lines: [promptLine(cmd, cursor: false)], durationSec: 0.16))
}

func buildStoryboard() -> [FrameSpec] {
    var frames: [FrameSpec] = []

    // =========================================================================
    // SCENE 1: `taut init` — 1-command local setup + instant Issue-First scan
    // =========================================================================
    let b1 = "01/04 · TAUT INIT"
    addTypingFrames(into: &frames, badge: b1, cmd: "taut init")

    let initCard: [Line] = [
        promptLine("taut init"),
        Line(),
        lockupLine(),
        Line(),
        Line([
            Span("  ╭─ ", Palette.muted),
            Span("◈──◈ TAUT  ", Palette.emerald, bold: true),
            Span("local hooks ready  ", Palette.bright, bold: true),
            Span("· 4.2ms", Palette.muted),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("mode  ", Palette.muted),
            Span("advisory · git hook warns on high-risk shifts without blocking commits", Palette.body),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("git   ", Palette.muted),
            Span("0 tracked files modified · git status stays clean", Palette.emerald),
        ]),
        railDivider(),
        Line([
            Span("  │  ", Palette.muted),
            Span("◈──◈ ", Palette.emerald),
            Span("Git pre-commit    ", Palette.bright, bold: true),
            Span("installed   ", Palette.emerald),
            Span(".git/hooks/pre-commit · advisory ~50ms", Palette.muted),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("◈──◈ ", Palette.emerald),
            Span("Claude Code       ", Palette.bright, bold: true),
            Span("installed   ", Palette.emerald),
            Span(".claude/settings.local.json · PostToolUse + Stop", Palette.muted),
        ]),
        Line([Span("  ╰─", Palette.muted)]),
        Line(),
    ]

    let initScan1: [Line] = [
        Line([
            Span("  ╭─ ", Palette.muted),
            Span("◈✕─◈ SNAPPED  ", Palette.vermilion, bold: true),
            Span("2026-11-26  acc28c37  ", Palette.muted),
            Span("fix(console): QA round 2, forms, narrow nav", Palette.bright, bold: true),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("◈✕─◈ ASSERTION CHANGED   ", Palette.vermilion, bold: true),
            Span("a.status: ", Palette.bright, bold: true),
            Span("404", Palette.emerald, bold: true),
            Span(" → ", Palette.muted),
            Span("200", Palette.vermilion, bold: true),
        ]),
        Line([
            Span("  │       ", Palette.muted),
            Span("in crates/gateway/tests/console_pages.rs :: usage_shows_only_own_rows", Palette.muted),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("◈✕─◈ ASSERTION CHANGED   ", Palette.vermilion, bold: true),
            Span("\"<body class=\\\"auth\\\">\" → \"<body class=\\\"auth auth--single\\\">\"", Palette.body),
        ]),
        Line([
            Span("  │       ", Palette.muted),
            Span("in crates/gateway/tests/sign_in.rs :: sign_in_follows_cookie_rules", Palette.muted),
        ]),
        Line([Span("  ╰─", Palette.muted)]),
        Line(),
    ]

    let initScan2: [Line] = [
        Line([
            Span("  ╭─ ", Palette.muted),
            Span("◈✕─◈ SNAPPED  ", Palette.vermilion, bold: true),
            Span("2026-11-25  44c97b15  ", Palette.muted),
            Span("fix(console): style auth pages", Palette.bright, bold: true),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("◈✕─◈ SECURITY HEADER     ", Palette.vermilion, bold: true),
            Span("content-security-policy: ", Palette.body),
            Span("+ style-src 'self', + script-src 'self'", Palette.amber, bold: true),
        ]),
        Line([
            Span("  │       ", Palette.muted),
            Span("in crates/gateway/src/console.rs", Palette.muted),
        ]),
        Line([Span("  ╰─", Palette.muted)]),
    ]

    frames.append(FrameSpec(badge: b1, lines: initCard, durationSec: 0.75))
    frames.append(FrameSpec(badge: b1, lines: initCard + initScan1, durationSec: 0.65))
    frames.append(FrameSpec(badge: b1, lines: initCard + initScan1 + initScan2, durationSec: 3.2))

    // =========================================================================
    // SCENE 2: `taut replay acc28c37` — Exact `render_replay_report` layout
    // =========================================================================
    let b2 = "02/04 · BASE REPLAY"
    addTypingFrames(into: &frames, badge: b2, cmd: "taut replay acc28c37")

    let spinSteps: [(String, String, Int)] = [
        ("⠋", "syncing cached replay worktree to head...", 9),
        ("⠙", "restoring untouched base tests & fixtures...", 18),
        ("⠹", "running cargo test -p gateway --test console_pages...", 27),
        ("⠸", "running cargo test -p gateway --test sign_in...", 35),
    ]
    for (sp, msg, filled) in spinSteps {
        let bar = String(repeating: "─", count: filled)
        let rem = String(repeating: "·", count: 38 - filled)
        let lines: [Line] = [
            promptLine("taut replay acc28c37"),
            Line(),
            lockupLine(),
            Line(),
            Line([
                Span("  " + sp + "  ", Palette.cyan, bold: true),
                Span(msg, Palette.body),
            ]),
            Line([
                Span("     ◈", Palette.cyan),
                Span(bar, Palette.cyan),
                Span(rem, Palette.dim),
                Span("◈", Palette.muted),
            ]),
        ]
        frames.append(FrameSpec(badge: b2, lines: lines, durationSec: 0.24))
    }

    let replayResult: [Line] = [
        promptLine("taut replay acc28c37"),
        Line(),
        lockupLine(),
        Line(),
        Line([
            Span("  ╭─ ", Palette.muted),
            Span("◈✕─◈ SNAPPED  ", Palette.vermilion, bold: true),
            Span("replay · acc28c37 (fix(console): QA round 2)  ", Palette.bright, bold: true),
            Span("· cached mode · 1.84s", Palette.muted),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("base   ", Palette.muted),
            Span("crates/gateway/tests/console_pages.rs, crates/gateway/tests/sign_in.rs", Palette.body),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("cmd    ", Palette.muted),
            Span("cargo test -p gateway --test console_pages --test sign_in", Palette.cyan),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("state  ", Palette.muted),
            Span("behavior broken · untouched base tests failed on head code (exit 101)", Palette.vermilion, bold: true),
        ]),
        railDivider(),
        Line([
            Span("  │  ", Palette.muted),
            Span("· ", Palette.muted),
            Span("assertion `left == right` failed in usage_shows_only_own_rows", Palette.bright, bold: true),
        ]),
        Line([
            Span("  │    ", Palette.muted),
            Span("left:  200   ", Palette.vermilion, bold: true),
            Span("(head production code)", Palette.muted),
        ]),
        Line([
            Span("  │    ", Palette.muted),
            Span("right: 404   ", Palette.emerald, bold: true),
            Span("(original base expectation)", Palette.muted),
        ]),
        railDivider(),
        Line([
            Span("  │  ", Palette.muted),
            Span("fix    ", Palette.cyan, bold: true),
            Span("agent rewrote the test to hide a behavior change — revert or confirm intent", Palette.body),
        ]),
        Line([Span("  ╰─", Palette.muted)]),
    ]
    frames.append(FrameSpec(badge: b2, lines: replayResult, durationSec: 3.0))

    // =========================================================================
    // SCENE 3: `taut scan -i` — Exact Issue-First Two-Line Interactive TUI
    // =========================================================================
    let b3 = "03/04 · INTERACTIVE TUI"
    addTypingFrames(into: &frames, badge: b3, cmd: "taut scan -i")

    let tuiRows: [(String, RGB, String, String, String, [Line])] = [
        (
            "◈✕─◈", Palette.vermilion, "SNAPPED", "acc28c37",
            "fix(console): QA round 2, forms, narrow nav",
            [
                Line([
                    Span("  │  ", Palette.muted),
                    Span("◈✕─◈ ASSERTION CHANGED   ", Palette.vermilion, bold: true),
                    Span("a.status: ", Palette.bright, bold: true),
                    Span("404", Palette.emerald, bold: true),
                    Span(" → ", Palette.muted),
                    Span("200", Palette.vermilion, bold: true),
                ]),
                Line([
                    Span("  │       ", Palette.muted),
                    Span("in crates/gateway/…/console_pages.rs :: usage_shows_only_own_rows", Palette.muted),
                ]),
                Line([
                    Span("  │  ", Palette.muted),
                    Span("◈✕─◈ ASSERTION CHANGED   ", Palette.vermilion, bold: true),
                    Span("\"<body class=\\\"auth\\\">\" → \"<body class=\\\"auth auth--single\\\">\"", Palette.body),
                ]),
                Line([
                    Span("  │       ", Palette.muted),
                    Span("in crates/gateway/tests/sign_in.rs :: sign_in_follows_cookie_rules", Palette.muted),
                ]),
                Line([
                    Span("  ╰─ ", Palette.muted),
                    Span("replay  ", Palette.cyan, bold: true),
                    Span("press `r` to preview base replay plan for this commit", Palette.muted),
                ]),
            ]
        ),
        (
            "◈✕─◈", Palette.vermilion, "SNAPPED", "44c97b15",
            "fix(console): style auth pages",
            [
                Line([
                    Span("  │  ", Palette.muted),
                    Span("◈✕─◈ SECURITY HEADER     ", Palette.vermilion, bold: true),
                    Span("content-security-policy: ", Palette.body),
                    Span("+ style-src 'self', + script-src 'self'", Palette.amber, bold: true),
                ]),
                Line([
                    Span("  │       ", Palette.muted),
                    Span("in crates/gateway/src/console.rs", Palette.muted),
                ]),
                Line([
                    Span("  │  ", Palette.muted),
                    Span("◈✕─◈ ASSERTION CHANGED   ", Palette.vermilion, bold: true),
                    Span("page.header(\"content-security-policy\") widened", Palette.body),
                ]),
                Line([
                    Span("  │       ", Palette.muted),
                    Span("in crates/gateway/tests/sign_in.rs :: sign_in_follows_cookie_rules", Palette.muted),
                ]),
                Line([
                    Span("  ╰─ ", Palette.muted),
                    Span("action  ", Palette.cyan, bold: true),
                    Span("confirm security header expansion before merge", Palette.muted),
                ]),
            ]
        ),
        (
            "◈··◈", Palette.violet, "FRAYED ", "c3a5aaf8",
            "feat(db): postgres tls",
            [
                Line([
                    Span("  │  ", Palette.muted),
                    Span("◈··◈ TEST REMOVED        ", Palette.violet, bold: true),
                    Span("a_postgres_host_that_is_not_local_is_refused", Palette.bright, bold: true),
                ]),
                Line([
                    Span("  │       ", Palette.muted),
                    Span("in crates/cg-core/tests/config.rs", Palette.muted),
                ]),
                Line([Span("  │", Palette.muted)]),
                Line([Span("  │", Palette.muted)]),
                Line([
                    Span("  ╰─ ", Palette.muted),
                    Span("action  ", Palette.cyan, bold: true),
                    Span("existing test guardrail removed — restore or document intent", Palette.muted),
                ]),
            ]
        ),
        (
            "◈✕─◈", Palette.vermilion, "SNAPPED", "9b14e02a",
            "refactor(ui): simplify token scale",
            [
                Line([
                    Span("  │  ", Palette.muted),
                    Span("◈✕─◈ SNAPPED WIRE        ", Palette.vermilion, bold: true),
                    Span("CSS var `--fs-sm` still used in base.css:36, base.css:41", Palette.bright, bold: true),
                ]),
                Line([
                    Span("  │       ", Palette.muted),
                    Span("removed in crates/console/assets/tokens.css", Palette.muted),
                ]),
                Line([Span("  │", Palette.muted)]),
                Line([Span("  │", Palette.muted)]),
                Line([
                    Span("  ╰─ ", Palette.muted),
                    Span("action  ", Palette.cyan, bold: true),
                    Span("update 3 CSS consumers or restore `--fs-sm`", Palette.muted),
                ]),
            ]
        ),
    ]

    for activeIdx in 0..<tuiRows.count {
        var lines: [Line] = [
            Line([
                Span("  ◈──◈  ", Palette.cyan),
                Span("taut", Palette.bright, bold: true),
                Span("   v3.1.1   ", Palette.muted),
                Span("· interactive scan · filter: high-risk · 50 commits", Palette.muted),
            ]),
            Line(),
        ]
        for (idx, row) in tuiRows.enumerated() {
            let isSel = idx == activeIdx
            let cursorSpan = isSel
                ? Span("  ▸ ", Palette.cyan, bold: true)
                : Span("    ", Palette.muted)
            lines.append(Line([
                cursorSpan,
                Span(row.0 + " ", row.1, bold: true),
                Span(row.2 + "  ", row.1, bold: true),
                Span(row.3 + "  ", isSel ? Palette.cyan : Palette.muted),
                Span(row.4, isSel ? Palette.bright : Palette.body, bold: isSel),
            ], highlight: isSel))
        }
        lines.append(Line([
            Span("    ", Palette.muted),
            Span("◈──◈ ", Palette.emerald),
            Span("TAUT     ", Palette.emerald),
            Span("8a18618a  ", Palette.muted),
            Span("fix(pki): validate short key bounds", Palette.muted),
        ]))
        lines.append(Line())

        let cur = tuiRows[activeIdx]
        lines.append(Line([
            Span("  ╭─ ", Palette.muted),
            Span("preview  ", Palette.cyan, bold: true),
            Span(cur.3 + "  ", Palette.muted),
            Span(cur.4, Palette.bright, bold: true),
        ]))
        lines.append(contentsOf: cur.5)

        while lines.count < 20 {
            lines.append(Line())
        }
        lines.append(plainDivider())
        lines.append(Line([
            Span("  ↑↓ ", Palette.cyan, bold: true),
            Span("move   ", Palette.muted),
            Span("·   ", Palette.dim),
            Span("h ", Palette.cyan, bold: true),
            Span("high-only   ", Palette.muted),
            Span("·   ", Palette.dim),
            Span("r ", Palette.cyan, bold: true),
            Span("replay plan   ", Palette.muted),
            Span("·   ", Palette.dim),
            Span("enter ", Palette.cyan, bold: true),
            Span("inspect   ", Palette.muted),
            Span("·   ", Palette.dim),
            Span("esc ", Palette.cyan, bold: true),
            Span("quit", Palette.muted),
        ]))

        frames.append(FrameSpec(badge: b3, lines: lines, durationSec: 1.3))
    }

    // =========================================================================
    // SCENE 4: `taut check --allow src/billing/**` — Exact `render_check` TAUT
    // =========================================================================
    let b4 = "04/04 · CLEAN GATE"
    addTypingFrames(into: &frames, badge: b4, cmd: "taut check --allow src/billing/**")

    let cleanLines: [Line] = [
        promptLine("taut check --allow src/billing/**"),
        Line(),
        lockupLine(),
        Line(),
        Line([
            Span("  ╭─ ", Palette.muted),
            Span("◈──◈ TAUT  ", Palette.emerald, bold: true),
            Span("feat/invoice-rounding  ", Palette.bright, bold: true),
            Span("· 41.2ms", Palette.muted),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("files  ", Palette.muted),
            Span("4 changed (2 prod, 2 test, +5 new tests)", Palette.body),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("lane   ", Palette.muted),
            Span("src/billing/**  ", Palette.bright, bold: true),
            Span("(in lane · 0 violations)", Palette.emerald),
        ]),
        Line([
            Span("  │  ", Palette.muted),
            Span("count  ", Palette.muted),
            Span("0 high · 0 info (0 lane · 0 wire · 0 xray)", Palette.body),
        ]),
        railDivider(),
        Line([
            Span("  │  ", Palette.muted),
            Span("note   ", Palette.emerald, bold: true),
            Span("0 lane violations · 0 snapped wires · 0 shifted expectations", Palette.bright, bold: true),
        ]),
        Line([Span("  ╰─", Palette.muted)]),
        Line(),
        Line(),
        Line([
            Span("  ◈──◈  ", Palette.cyan),
            Span("run `taut init` once · zero config · zero LLM calls", Palette.muted),
            Span("   ·   github.com/ultran1te/taut", Palette.cyan),
        ]),
    ]
    frames.append(FrameSpec(badge: b4, lines: cleanLines, durationSec: 3.0))

    return frames
}

// MARK: - Main Entrypoint

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "assets/demo.gif"
let outURL = URL(fileURLWithPath: outPath)
let fm = FileManager.default
try fm.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)

let tmpDir = fm.temporaryDirectory.appendingPathComponent("taut-demo-frames-\(ProcessInfo.processInfo.processIdentifier)")
try? fm.removeItem(at: tmpDir)
try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmpDir) }

let renderer = TerminalRenderer()
let storyboard = buildStoryboard()

var concatLines: [String] = []
var keyFrameCopies: [(Int, String)] = []

for (idx, spec) in storyboard.enumerated() {
    let fname = String(format: "frame_%03d.png", idx)
    let furl = tmpDir.appendingPathComponent(fname)
    try renderer.render(spec: spec, to: furl)
    concatLines.append("file '\(furl.path)'")
    concatLines.append(String(format: "duration %.4f", spec.durationSec))

    if let snapDir = ProcessInfo.processInfo.environment["TAUT_DEMO_SNAP_DIR"], spec.durationSec >= 1.25 {
        let dest = URL(fileURLWithPath: snapDir).appendingPathComponent("snap_\(idx)_\(spec.badge.prefix(2)).png")
        try? fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? fm.removeItem(at: dest)
        try? fm.copyItem(at: furl, to: dest)
        keyFrameCopies.append((idx, dest.path))
    }
}
if let lastIdx = storyboard.indices.last {
    let fname = String(format: "frame_%03d.png", lastIdx)
    concatLines.append("file '\(tmpDir.appendingPathComponent(fname).path)'")
}

let concatURL = tmpDir.appendingPathComponent("frames.txt")
try concatLines.joined(separator: "\n").write(to: concatURL, atomically: true, encoding: .utf8)
let paletteURL = tmpDir.appendingPathComponent("palette.png")

func runFfmpeg(_ args: [String]) throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/local/bin/ffmpeg")
    p.arguments = ["-nostdin", "-loglevel", "error"] + args
    let errPipe = Pipe()
    p.standardInput = FileHandle.nullDevice
    p.standardError = errPipe
    p.standardOutput = FileHandle.nullDevice
    try p.run()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    if p.terminationStatus != 0 {
        let err = String(data: errData, encoding: .utf8) ?? ""
        throw NSError(domain: "ffmpeg", code: Int(p.terminationStatus), userInfo: [NSLocalizedDescriptionKey: err])
    }
}

try runFfmpeg([
    "-y", "-f", "concat", "-safe", "0", "-i", concatURL.path,
    "-vf", "palettegen=max_colors=256:stats_mode=full",
    paletteURL.path,
])
try runFfmpeg([
    "-y", "-f", "concat", "-safe", "0", "-i", concatURL.path,
    "-i", paletteURL.path,
    "-lavfi", "fps=20,paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle",
    "-loop", "0",
    outURL.path,
])

let attrs = try fm.attributesOfItem(atPath: outURL.path)
let bytes = (attrs[.size] as? NSNumber)?.intValue ?? 0
let totalSec = storyboard.reduce(0.0) { $0 + $1.durationSec }
print(String(format: "Rendered %d keyframes (%.1fs) -> %@ (%.1f KB)", storyboard.count, totalSec, outURL.path, Double(bytes) / 1024.0))
for (_, p) in keyFrameCopies {
    print("Snapshot: \(p)")
}
