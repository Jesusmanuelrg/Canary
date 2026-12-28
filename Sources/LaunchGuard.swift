import AppKit
import CryptoKit
import Security
import UniformTypeIdentifiers

// Only this launcher can authorize its own open request. It never quits a running app.
enum GuardDecision: Equatable {
  case stop(String)
  case review, open
  static func decide(_ app: Package, cache: String, hash: Data, approval: ApprovedBuild?) -> Self {
    if app.incomplete == true { return .stop("The app scan was incomplete.") }
    if app.watchedBuild { return .stop("This version is on the Umber Finch watchlist.") }
    if app.marker { return .stop("The Umber Finch name was found inside the app.") }
    if app.inlineRequest { return .stop(app.clueText) }
    if cache == "On" {
      return .stop("The cached device check is on. This does not prove execution.")
    }
    if cache == "Unreadable" { return .stop("The existing device-check cache could not be read.") }
    return approval?.evaluate(app, hash: hash) ?? .review
  }
}

// Save only publisher, build identity and fixed evidence labels. Never save the bundle path.
struct ApprovedBuild: Codable {
  let team: String
  let identifier: String
  let version: String
  let declarations: [String]
  let signals: [String]
  let hash: Data
  init(_ app: Package, hash: Data) {
    team = app.team
    identifier = app.bundleID ?? ""
    version = app.version
    declarations = app.declarations ?? []
    signals = app.signals ?? []
    self.hash = hash
  }
  fileprivate func evaluate(_ app: Package, hash: Data) -> GuardDecision {
    guard identifier == app.bundleID && team == app.team else {
      return .stop(
        "The app identity or signing team differs from the build you approved. Verify the publisher and installation before resetting approval."
      )
    }
    guard self.hash == hash, version == app.version, declarations == (app.declarations ?? []),
      signals == (app.signals ?? [])
    else { return .review }
    return .open
  }
  func difference(_ app: Package) -> String {
    var lines = ["Previously approved version " + version + "."]
    let additions = Set(app.declarations ?? []).subtracting(declarations).sorted()
    let removals = Set(declarations).subtracting(app.declarations ?? []).sorted()
    let refs = Set(app.signals ?? []).subtracting(signals).sorted()
    if !additions.isEmpty { lines.append("New declarations: " + additions.joined(separator: ", ")) }
    if !removals.isEmpty { lines.append("No longer declared: " + removals.joined(separator: ", ")) }
    if !refs.isEmpty { lines.append("New code references: " + refs.joined(separator: ", ")) }
    if lines.count == 1 {
      lines.append("The build changed. No new privacy references found in the items checked.")
    }
    return lines.joined(separator: "\n")
  }
}

struct LaunchGuard {
  let url: URL
  private let claudeRequired: Bool
  init(url: URL) {
    self.claudeRequired = url.standardizedFileURL.path == "/Applications/Claude.app"
    self.url = url.standardizedFileURL.resolvingSymlinksInPath()
  }
  static let claudeID = "com.anthropic.claudefordesktop"
  static let claude = LaunchGuard(
    url: URL(fileURLWithPath: "/Applications/Claude.app", isDirectory: true))
  var name: String { url.deletingPathExtension().lastPathComponent }
  var approvalKey: String {
    "approved.v3."
      + SHA256.hash(data: Data(url.path.utf8)).map { String(format: "%02x", $0) }.joined()
  }
  var identifier: String? { Bundle(url: url)?.bundleIdentifier }
  var isClaude: Bool {
    claudeRequired || identifier == Self.claudeID || name.lowercased() == "claude"
  }
  var requirement: String {
    if !isClaude {
      return
        "anchor apple or (anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.13] exists or certificate leaf[field.1.2.840.113635.100.6.1.9] exists))"
    }
    return
      #"identifier "com.anthropic.claudefordesktop" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = Q6L2SF6YDW"#
  }
  var running: Bool {
    guard let identifier else { return false }
    return !NSRunningApplication.runningApplications(withBundleIdentifier: identifier).isEmpty
  }
  func signature() -> Data? {
    var code: SecStaticCode?
    var rule: SecRequirement?
    var details: CFDictionary?
    guard url.pathExtension.lowercased() == "app",
      url.resolvingSymlinksInPath().standardizedFileURL.path == url.path,
      SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
      SecRequirementCreateWithString(requirement as CFString, [], &rule) == errSecSuccess, let rule,
      SecStaticCodeCheckValidity(
        code,
        SecCSFlags(
          rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode),
        rule) == errSecSuccess,
      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
        == errSecSuccess,
      let hash = (details as? [String: Any])?[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty
    else { return nil }
    return hash
  }
  var cache: String {
    guard isClaude else { return "Not applicable" }
    let path = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Application Support/Claude/fcache")
    guard FileManager.default.fileExists(atPath: path.path) else { return "Missing" }
    guard let bytes = Package.readMetadata(path) else { return "Unreadable" }
    return Privacy.gate(bytes) ?? "Unreadable"
  }
  func inspect(approval: ApprovedBuild?) -> (decision: GuardDecision, app: Package?, hash: Data?) {
    guard let hash = signature() else {
      return (
        .stop("Unable to verify an Apple or Apple-issued publisher signature."), nil, nil
      )
    }
    guard let identifier, !identifier.isEmpty, let app = Package.scan(url, old: nil),
      app.bundleID == identifier,
      !isClaude
        || (identifier == Self.claudeID && app.parts.contains("Resources/app.asar")
          && app.signals != nil)
    else { return (.stop("Required app files are missing or unreadable."), nil, nil) }
    let verdict = GuardDecision.decide(app, cache: cache, hash: hash, approval: approval)
    return (verdict, app, hash)
  }
  func dryRun() -> Int32 {
    let (result, app, _) = inspect(approval: nil)
    if let app { print(app.receipt(previous: nil)) }
    if case .stop(let reason) = result { print("Would hold  " + reason) }
    print("Dry run only. No launch or approval.", result)
    switch result {
    case .open: return 0
    case .review: return 1
    case .stop: return 2
    }
  }
  func prompt(_ title: String, _ message: String, canApprove: Bool = false) -> Bool {
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = message
    alert.addButton(withTitle: "Keep closed")
    if canApprove { alert.addButton(withTitle: "Approve this build and open") }
    return alert.runModal() == .alertSecondButtonReturn
  }
  static func pick() {
    NSApplication.shared.setActivationPolicy(.accessory)
    NSApp.activate(ignoringOtherApps: true)
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [.applicationBundle]
    panel.prompt = "Check and open"
    panel.message = "Choose a signed app. First use and changed builds require review."
    if panel.runModal() == .OK, let url = panel.url { LaunchGuard(url: url).run() }
  }
  func run() {
    let application = NSApplication.shared
    application.setActivationPolicy(.accessory)
    let prefs = UserDefaults.standard
    func stop(_ message: String) {
      _ = prompt(
        name + " stayed closed",
        message
          + "\n\nNo launch was requested. Review the build in Canary."
      )
    }
    guard identifier != nil else {
      stop("The app identifier is unavailable.")
      return
    }
    guard !running else {
      _ = prompt(
        name + " is already running",
        "This shortcut cannot protect a session that already started. Quit it fully and try again."
      )
      return
    }
    let saved = prefs.data(forKey: approvalKey)
    let previous = saved.flatMap { try? JSONDecoder().decode(ApprovedBuild.self, from: $0) }
    if saved != nil && previous == nil {
      stop("The saved approval could not be read.")
      return
    }
    let (decision, app, hash) = inspect(approval: previous)
    if case .stop(let reason) = decision {
      stop(reason)
      return
    }
    guard let app, let hash else {
      stop("Incomplete scan.")
      return
    }
    let approved = ApprovedBuild(app, hash: hash)
    if decision == .review {
      let references =
        app.clueText.isEmpty
        ? "No matching telemetry references in the checked sample." : app.clueText
      let declared = (app.declarations ?? []).joined(separator: ", ")
      let details =
        previous?.difference(app)
        ?? (references + "\nDeclared access: "
          + (declared.isEmpty ? "None found in checked metadata" : declared))
      guard
        prompt(
          "Review " + name + " " + app.version,
          url.path + "\nSigning team: " + app.team + "\n\n" + details
            + "\n\nThis signed build has not been approved. Next time this shortcut will open the same build automatically if its checks still pass. It cannot block network traffic.",
          canApprove: true)
      else { return }
      // A prompt can remain open across an update. Revalidate before honoring the click.
      let repeated = inspect(approval: approved)
      guard repeated.decision == .open, repeated.app == app else {
        stop("The app or check result changed during review.")
        return
      }
    }
    guard !running, signature() == hash,
      GuardDecision.decide(app, cache: cache, hash: hash, approval: approved) == .open
    else {
      stop("The app or device-check state changed. Try again.")
      return
    }
    let config = NSWorkspace.OpenConfiguration()
    config.createsNewApplicationInstance = false
    NSWorkspace.shared.openApplication(at: url, configuration: config) { _, error in
      DispatchQueue.main.async {
        if error != nil {
          stop("macOS could not open the app.")
        } else {
          if let record = try? JSONEncoder().encode(approved) {
            prefs.set(record, forKey: self.approvalKey)
          }
        }
        NSApp.terminate(nil)
      }
    }
    application.run()
  }
}
