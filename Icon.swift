import AppKit

let path = CommandLine.arguments[1]
for base in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let n = base * scale
    let bitmap = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n, bitsPerSample: 8, samplesPerPixel: 4,
      hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
    let s = CGFloat(n) / 1024
    NSGraphicsContext.current!.cgContext.scaleBy(x: s, y: s)
    NSColor(calibratedRed: 0.11, green: 0.11, blue: 0.11, alpha: 1).setFill()
    NSBezierPath(
      roundedRect: NSRect(x: 90, y: 90, width: 844, height: 844), xRadius: 192, yRadius: 192
    ).fill()
    let config = NSImage.SymbolConfiguration(pointSize: 440, weight: .medium).applying(
      .init(paletteColors: [NSColor(calibratedRed: 1, green: 0.79, blue: 0.22, alpha: 1)]))
    if let bird = NSImage(systemSymbolName: "bird.fill", accessibilityDescription: nil)?
      .withSymbolConfiguration(config)
    {
      let h = 620 * bird.size.height / bird.size.width
      bird.draw(in: NSRect(x: 202, y: 512 - h / 2, width: 620, height: h))
    }
    let name = "icon_\(base)x\(base)" + (scale == 2 ? "@2x" : "") + ".png"
    try bitmap.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: path + "/" + name))
  }
}
