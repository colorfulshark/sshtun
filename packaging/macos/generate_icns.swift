#!/usr/bin/env swift
import AppKit
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate_icns.swift <output.icns>\n", stderr)
    exit(2)
}

let outputPath = CommandLine.arguments[1]
let fm = FileManager.default
let tmpDir = fm.temporaryDirectory.appendingPathComponent("sshtun-icon-\(UUID().uuidString)")
let iconsetDir = tmpDir.appendingPathComponent("AppIcon.iconset")
try fm.createDirectory(at: iconsetDir, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmpDir) }

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

func renderIcon(size px: Int) -> Data {
    let s = CGFloat(px)
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: s, height: s)

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

    // macOS Big Sur / Sonoma squircle-like rounded rect background
    let inset = s * 0.08
    let rect = NSRect(x: inset, y: inset, width: s - 2 * inset, height: s - 2 * inset)
    let cornerRadius = s * 0.22
    let bgPath = NSBezierPath(roundedRect: rect, xRadius: cornerRadius, yRadius: cornerRadius)

    let gradient = NSGradient(
        starting: NSColor(calibratedRed: 0.11, green: 0.31, blue: 0.72, alpha: 1.0),
        ending: NSColor(calibratedRed: 0.06, green: 0.56, blue: 0.68, alpha: 1.0)
    )!
    gradient.draw(in: bgPath, angle: -45)

    // Subtle inner highlight border
    NSColor.white.withAlphaComponent(0.22).setStroke()
    bgPath.lineWidth = max(1.0, s * 0.015)
    bgPath.stroke()

    // Draw bidirectional SSH tunnel symbol (two glowing nodes connected by dual arrows + shield)
    let leftNode = NSPoint(x: s * 0.30, y: s * 0.50)
    let rightNode = NSPoint(x: s * 0.70, y: s * 0.50)
    let nodeR = s * 0.10

    // Upper forward arc (L-R)
    let upperArc = NSBezierPath()
    upperArc.move(to: NSPoint(x: leftNode.x + nodeR * 0.6, y: s * 0.58))
    upperArc.curve(
        to: NSPoint(x: rightNode.x - nodeR * 0.6, y: s * 0.58),
        controlPoint1: NSPoint(x: s * 0.42, y: s * 0.74),
        controlPoint2: NSPoint(x: s * 0.58, y: s * 0.74)
    )
    NSColor.white.setStroke()
    upperArc.lineWidth = max(1.5, s * 0.048)
    upperArc.lineCapStyle = .round
    upperArc.stroke()

    // Lower reverse arc (R-L / -R)
    let lowerArc = NSBezierPath()
    lowerArc.move(to: NSPoint(x: rightNode.x - nodeR * 0.6, y: s * 0.42))
    lowerArc.curve(
        to: NSPoint(x: leftNode.x + nodeR * 0.6, y: s * 0.42),
        controlPoint1: NSPoint(x: s * 0.58, y: s * 0.26),
        controlPoint2: NSPoint(x: s * 0.42, y: s * 0.26)
    )
    NSColor(calibratedRed: 0.62, green: 0.96, blue: 0.86, alpha: 1.0).setStroke()
    lowerArc.lineWidth = max(1.5, s * 0.048)
    lowerArc.lineCapStyle = .round
    lowerArc.stroke()

    // Endpoints
    for center in [leftNode, rightNode] {
        let dot = NSBezierPath(ovalIn: NSRect(
            x: center.x - nodeR,
            y: center.y - nodeR,
            width: nodeR * 2,
            height: nodeR * 2
        ))
        NSColor.white.setFill()
        dot.fill()
    }

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for (name, px) in specs {
    let png = renderIcon(size: px)
    try png.write(to: iconsetDir.appendingPathComponent(name))
}

let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", iconsetDir.path, "-o", outputPath]
try proc.run()
proc.waitUntilExit()
guard proc.terminationStatus == 0 else {
    fputs("iconutil failed with status \(proc.terminationStatus)\n", stderr)
    exit(1)
}
