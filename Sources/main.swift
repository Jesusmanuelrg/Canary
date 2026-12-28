import AppKit
import SwiftUI
import UserNotifications

final class Delegate: NSObject, NSWindowDelegate, NSApplicationDelegate,
  UNUserNotificationCenterDelegate
{
  var monitor = Monitor()
  var item: NSStatusItem!
  var window: NSWindow!
  func applicationDidFinishLaunching(_ notification: Notification) {
    let center = UNUserNotificationCenter.current()
    center.delegate = self
    let menu = NSMenu()
    let appMenu = NSMenu()
    appMenu.addItem(
      withTitle: "Quit Canary", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    let mainItem = NSMenuItem()
    menu.addItem(mainItem)
    mainItem.submenu = appMenu
    let edit = NSMenu(title: "Edit")
    for (name, action, key) in [
      ("Undo", "undo:", "z"), ("Cut", "cut:", "x"), ("Copy", "copy:", "c"),
      ("Paste", "paste:", "v"), ("Select All", "selectAll:", "a"),
    ] {
      edit.addItem(withTitle: name, action: NSSelectorFromString(action), keyEquivalent: key)
    }
    let editItem = NSMenuItem()
    menu.addItem(editItem)
    editItem.submenu = edit
    NSApp.mainMenu = menu
    item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    item.button?.image = NSImage(systemSymbolName: "bird.fill", accessibilityDescription: "Canary")
    item.button?.imagePosition = .imageLeading
    item.button?.target = self
    item.button?.action = #selector(show)
    item.button?.toolTip = "Canary · Local privacy monitor"
    monitor.badge = { [weak self] n in self?.item.button?.title = n > 0 ? " \(min(n,99))" : "" }
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 1030, height: 690),
      styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
      backing: .buffered, defer: false)
    window.title = "Canary"
    window.titleVisibility = .hidden
    window.titlebarAppearsTransparent = true
    window.isReleasedWhenClosed = false
    window.delegate = self
    window.contentView = NSHostingView(rootView: Dashboard(m: monitor))
    window.setContentSize(NSSize(width: 1030, height: 690))
    window.center()
    window.setFrameAutosaveName("CanaryDashboard")
    monitor.start()
    if NSAppleEventManager.shared().currentAppleEvent?.paramDescriptor(forKeyword: keyAEPropData)?
      .enumCodeValue != keyAELaunchedAsLogInItem
    {
      show()
    }
  }
  func windowWillClose(_ notification: Notification) {
    monitor.foreground = false
    monitor.flushTransfers()
    monitor.masked = true
    window.contentView = nil
  }
  @objc func show() {
    if window.contentView == nil {
      window.contentView = NSHostingView(rootView: Dashboard(m: monitor))
    }
    monitor.foreground = true
    monitor.soon(0)
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
    monitor.refreshNotifications()
  }
  func windowDidChangeOcclusionState(_ notification: Notification) {
    monitor.foreground = window.occlusionState.contains(.visible)
    if monitor.foreground { monitor.soon(0) }
  }
  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool
  {
    show()
    return true
  }
  func applicationWillTerminate(_ notification: Notification) {
    monitor.stop()
    monitor.flushTransfers()
    monitor.disk.sync {}
  }
  func userNotificationCenter(
    _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
    withCompletionHandler finish: @escaping () -> Void
  ) {
    DispatchQueue.main.async {
      self.monitor.page = "Activity"
      self.show()
    }
    finish()
  }
  func userNotificationCenter(
    _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
    withCompletionHandler finish: @escaping (UNNotificationPresentationOptions) -> Void
  ) { finish([.banner]) }
}
if CommandLine.arguments.dropFirst().first == "--export-pin" {
  guard CommandLine.arguments.count == 3 else { exit(2) }
  let target = LaunchGuard(url: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true))
  let inspection = target.inspect(approval: nil)
  guard target.url.path.hasPrefix("/Applications/"), inspection.decision == .review,
    let hash = inspection.hash, hash.count == 20,
    let executable = Bundle(url: target.url)?.executableURL?.resolvingSymlinksInPath(),
    executable.path.hasPrefix(target.url.path + "/Contents/MacOS/"),
    !executable.path.contains("\n"), target.signature() == hash
  else {
    fputs("No pin exported. Check location, signature and guard findings.\n", stderr)
    exit(2)
  }
  print(hash.map { String(format: "%02x", $0) }.joined())
  print(executable.path)
  exit(0)
}
if CommandLine.arguments.dropFirst().first == "--audit-guard" {
  guard CommandLine.arguments.count <= 3 else { exit(2) }
  let guardApp =
    CommandLine.arguments.count == 3
    ? LaunchGuard(url: URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true))
    : LaunchGuard.claude
  exit(guardApp.dryRun())
}
if Bundle.main.bundleIdentifier == "local.canary.guarded-open" {
  LaunchGuard.pick()
  exit(0)
}
if Bundle.main.bundleIdentifier == "local.canary.guarded-claude" {
  LaunchGuard.claude.run()
  exit(0)
}
if CommandLine.arguments.dropFirst().first == "--claude-report" {
  let home = FileManager.default.homeDirectoryForCurrentUser
  let cache = home.appendingPathComponent("Library/Application Support/Claude/fcache")
  let flag = (try? Data(contentsOf: cache)).flatMap(Privacy.gate) ?? "Unavailable"
  let copies = [
    URL(fileURLWithPath: "/Applications/Claude.app"),
    home.appendingPathComponent("Applications/Claude.app"),
  ].compactMap { Package.scan($0, old: nil) }
  let report = Finch.local
  print(
    report.text(
      copies.first(where: { $0.marker || Finch.builds.contains($0.version) }) ?? copies.first, flag)
  )
  exit(0)
}
let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.first == "--private-code" {
  let command = Privacy.privateCommand.split(separator: " ").dropFirst().map(String.init)
  let args = (["env"] + command + Array(arguments.dropFirst())).map { strdup($0) }
  execv("/usr/bin/env", args + [nil])
  fputs("Could not start Claude Code.\n", stderr)
  exit(2)
}
if arguments.first == "--check-app" {
  guard (2...3).contains(arguments.count),
    let app = Package.scan(URL(fileURLWithPath: arguments[1]), old: nil)
  else {
    fputs("Usage: Canary --check-app NEW.app [PREVIOUS.app] (readable bundles required)\n", stderr)
    exit(2)
  }
  var previous: Package?
  if arguments.count == 3 {
    guard let old = Package.scan(URL(fileURLWithPath: arguments[2]), old: nil), old.bundleID != nil,
      old.bundleID == app.bundleID
    else {
      fputs("Cannot compare these bundle identifiers.\n", stderr)
      exit(2)
    }
    previous = old
  }
  print(app.receipt(previous: previous))
  exit(
    app.incomplete == true || previous?.incomplete == true
      ? 2
      : app.concern || app.telemetryClues || !app.addedAccess(over: previous).isEmpty
        || (previous != nil && previous?.team != app.team) ? 1 : 0)
}
// Explicit stdin only. This path never starts the monitor or touches the journal.
if ["--redact", "--guard", "--mask-json"].contains(arguments.first ?? "") {
  guard arguments.count == 1 else {
    fputs("Expected text on stdin only.\n", stderr)
    exit(2)
  }
  let input = FileHandle.standardInput
  var bytes = Data()
  while bytes.count <= 131072 {
    do {
      guard let chunk = try input.read(upToCount: 131073 - bytes.count), !chunk.isEmpty else {
        break
      }
      bytes.append(chunk)
    } catch {
      fputs("Canary could not read standard input.\n", stderr)
      exit(1)
    }
  }
  guard bytes.count <= 131072, let text = String(data: bytes, encoding: .utf8) else {
    fputs("Canary accepts up to 128 KiB of UTF-8.\n", stderr)
    exit(1)
  }
  if arguments.first == "--mask-json" {
    guard let result = PayloadPreview.mask(text) else {
      fputs("Expected a JSON object or array up to 32 levels deep.\n", stderr)
      exit(2)
    }
    print(result.0)
    exit(0)
  }
  let (masked, count) = Scrub.run(text)
  if arguments.first == "--guard" && count > 0 {
    fputs("Canary withheld the input. Review it locally with --redact.\n", stderr)
    exit(1)
  }
  FileHandle.standardOutput.write(Data(masked.utf8))
  exit(0)
}

if let flag = arguments.first, flag.hasPrefix("--") {
  fputs("Unknown Canary command.\n", stderr)
  exit(2)
}
let delegate = Delegate()
let application = NSApplication.shared
application.setActivationPolicy(.accessory)
application.delegate = delegate
application.run()
