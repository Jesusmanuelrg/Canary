import AppKit
import CryptoKit
import SwiftUI

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let fm = FileManager.default
let tmp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
defer { try? fm.removeItem(at: tmp) }
let m = Monitor(directory: tmp, applicationRoots: [], testingKey: SymmetricKey(size: .bits256))
let output = URL(fileURLWithPath: "build/preview")
try fm.createDirectory(at: output, withIntermediateDirectories: true)
// Paper Kite is fictional. Its icon and history exist only in this renderer.
let kite = "Paper Kite"
let names = [kite, "Safari", "Mail", "Music", "Notes", "Calendar"]
func kiteIcon() -> NSImage {
  NSImage(size: NSSize(width: 64, height: 64), flipped: false) { _ in
    NSColor(srgbRed: 0.27, green: 0.53, blue: 0.5, alpha: 1).setFill()
    NSBezierPath(
      roundedRect: NSRect(x: 5, y: 5, width: 54, height: 54), xRadius: 13, yRadius: 13
    ).fill()
    for (points, alpha) in [
      ([(32, 49), (46, 35), (32, 15)], 1.0), ([(32, 49), (18, 35), (32, 15)], 0.72),
    ] {
      let sail = NSBezierPath()
      sail.move(to: NSPoint(x: points[0].0, y: points[0].1))
      for p in points.dropFirst() { sail.line(to: NSPoint(x: p.0, y: p.1)) }
      sail.close()
      NSColor.white.withAlphaComponent(alpha).setFill()
      sail.fill()
    }
    return true
  }
}
m.accept([])
var connections = [Flow]()
for (i, name) in names.enumerated() {
  connections.append(
    Flow(
      name: name, pid: 440 + i, transport: "tcp4", peer: "192.0.2.\(i+1)",
      port: i == 2 ? "993" : "443", local: "local", received: Int64(412345 / (i + 1)),
      sent: Int64(5_900_000 / ((i + 1) * (i + 1)))))
  m.journal.packages[String(i)] = Package(
    name: name, version: "2.\(i).1", team: "Example", stamp: "",
    parts: ["MacOS/" + name, "Resources/app.asar"], marker: false)
}
m.accept(connections)
m.history = (0..<60).map { i in
  let v = 80.0 + 45.0 * sin(Double(i) / 4.3)
  return Int64(v + Double((i * 139) % 107)) * 300 + Int64([51, 54, 57].contains(i) ? 750000 : 0)
}
for appName in m.senders.keys {
  var traffic = Volume()
  let now = Date()
  let sent = m.senders[appName]!.sent
  for i in 0...18 {
    let n: Int64 =
      i == 0
      ? 0 : i < 16 ? sent / 40 : appName == kite ? 750000 : appName == "Mail" ? 0 : sent / 50
    traffic.record(n, at: now.addingTimeInterval(Double((i - 18) * 20)))
  }
  m.senders[appName]?.volume = traffic
  if appName != kite {
    m.senders[appName]?.latest = Date().addingTimeInterval(
      -Double(appName == "Mail" ? 90 : (names.firstIndex(of: appName) ?? 1) * 8))
  }
  let prefix = appName == "Safari" ? "/Applications/" : "/System/Applications/"
  m.senders[appName]?.icon =
    appName == kite
    ? kiteIcon() : NSWorkspace.shared.icon(forFile: prefix + appName + ".app")
}
m.lastScan = Date()
let update = Package(
  name: kite, version: "3.3", team: "Example", stamp: "",
  parts: ["MacOS/Paper Kite", "Resources/app.asar", "Resources/sync.node"], marker: false,
  declarations: ["Device ID collection", "Microphone"],
  signals: ["Analytics event call", "Device ID", RequestEvidence.prefix + "machine ID in fetch"])
func change(
  _ kind: String, _ app: String, _ key: String, hours: Double, _ detail: String, alert: Bool = false
) -> Entry {
  Entry(
    date: Date().addingTimeInterval(-hours * 3600), kind: kind, app: app, detail: detail,
    alert: alert, inventoryKey: key,
    concern: alert ? .high : kind == "New access" ? .review : .routine)
}
m.journal.entries =
  ([
    Entry(
      kind: "Volume spike", app: kite, detail: m.senders[kite]!.comparison, alert: true,
      observedKey: "0"),
    change(
      "Telemetry clues", kite, "0", hours: 2,
      "v3.2 → v3.3 · Team Example · " + update.clueText
        + " · Newly declared: Device ID collection", alert: update.requiresReview(after: nil)),
    change(
      "New access", kite, "0", hours: 27,
      "v3.1 → v3.2 · Team Example · +1 components: Resources/sync.node · Newly declared: Microphone"
    ),
    change(
      "Updated", kite, "0", hours: 74,
      "v3.0 → v3.1 · Team Example · No longer declared: Location"),
    change("Updated", "Notes", "4", hours: 50, "v2.4.0 → v2.4.1 · Team Example"),
  ] + m.journal.entries).sorted { $0.date > $1.date }
let small = CommandLine.arguments.contains("--small")
// A tall window shows whole scrolling pages for review.
let full = CommandLine.arguments.contains("--full")
let frame = CGRect(x: 0, y: 0, width: small ? 900 : 1200, height: full ? 1500 : small ? 560 : 730)
let win = NSWindow(
  contentRect: frame,
  styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
  backing: .buffered, defer: false)
win.titleVisibility = .hidden
win.titlebarAppearsTransparent = true
win.appearance = NSAppearance(named: small ? .aqua : .darkAqua)
m.journal.packages["0"] = update
m.journal.packages["6"] = Package(
  name: "Claude", version: "20.3155.2", team: "Example", stamp: "", parts: [], marker: false)
m.journal.privacy = ["Claude": "Off"]
for page in [
  "Check", "Inspect", "Claude report", "Live", "Activity", "Applications", "Redact", "Settings",
  "Connections",
] {
  m.page = ["Inspect", "Connections"].contains(page) ? "Live" : page
  let view = NSHostingView(
    rootView: Dashboard(
      m: m, onlyAlerts: page != "Activity", technical: page == "Connections",
      expandedEvent: page == "Activity"
        ? m.journal.entries.first { $0.kind == "Telemetry clues" }?.id : nil,
      expanded: page == "Applications" ? ["0"] : [], focus: page == "Inspect" ? kite : nil
    ).background(
      Color(nsColor: .windowBackgroundColor).ignoresSafeArea()))
  win.contentView = view
  win.setContentSize(frame.size)
  view.layoutSubtreeIfNeeded()
  RunLoop.current.run(until: Date().addingTimeInterval(page == "Redact" ? 0.8 : 0.18))
  guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { fatalError() }
  view.cacheDisplay(in: view.bounds, to: rep)
  try rep.representation(using: .png, properties: [:])!.write(
    to: output.appendingPathComponent(page + (full ? "-full" : small ? "-small" : "") + ".png"))
}
