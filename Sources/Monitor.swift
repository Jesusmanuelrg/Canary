import AppKit
import CryptoKit
import Security
import UserNotifications

struct Package: Codable, Equatable {
  let name: String, version: String, team: String
  var stamp: String
  let parts: [String], marker: Bool
  var bundleID: String?
  var declarations: [String]?
  var incomplete: Bool?
  var signals: [String]?
  var componentHashes: [String: String]?
  func changedBinaries(_ old: Package?) -> [String] {
    guard let previous = old?.componentHashes, let current = componentHashes else { return [] }
    return current.keys.filter { previous[$0] != nil && previous[$0] != current[$0] }.sorted()
  }
  static let indicators = [
    "umber-finch": "Umber Finch", "device_check_token": "Device check endpoint",
    "IOPlatformUUID": "Hardware UUID", "machineIdSync": "Machine ID", "device_id": "Device ID",
    "posthog.capture(": "PostHog event call", "analytics.track(": "Analytics event call",
    "amplitude.track(": "Amplitude event call", "captureEvent(": "Event capture call",
    "api.segment.io": "Segment host", "posthog-js": "PostHog library",
    "@amplitude/analytics": "Amplitude library", "keyPressCount": "Keypress count",
  ]
  static let inlineLabel = "Device or account data in a request body"
  var requestEvidence: String? { signals?.first { $0.hasPrefix(RequestEvidence.prefix) } }
  var inlineRequest: Bool { requestEvidence != nil || signals?.contains(Self.inlineLabel) == true }
  var devicePost: Bool { (signals ?? []).contains { $0.contains("device_check_token · POST") } }
  var linkedModule: Bool { (signals ?? []).contains { $0.hasPrefix(ModuleEvidence.prefix) } }
  var telemetryClues: Bool {
    if inlineRequest || devicePost || linkedModule {
      return true
    }
    let found = Set(signals ?? [])
    let identity =
      !found.isDisjoint(with: ["Hardware UUID", "Machine ID", "Device ID", "Keypress count"])
      || declarations?.contains("Device ID collection") == true
    let events = found.contains { $0.hasSuffix("call") || $0 == "Device check endpoint" }
    return identity && events
  }
  var clueText: String {
    if requestEvidence != nil {
      return (signals ?? []).joined(separator: "\n")
        + ". The code constructs a request. Execution and receipt are unknown. Verify the purpose before opening."
    }
    if inlineRequest {
      return
        "A fetch request appears to include a machine ID, computer name or account name in its JSON body. This code may never run."
    }
    let evidence = (signals ?? []).filter { $0 != "Umber Finch" }
    guard !evidence.isEmpty else { return "" }
    if linkedModule {
      return evidence.joined(separator: "\n")
        + "\nA supported import appears to supply a request body. Execution is unknown."
    }
    if evidence.contains(where: { $0.contains("device_check_token") }) {
      return evidence.joined(separator: "\n")
        + "\nNative references and request code are separate findings. The fields sent are unknown."
    }
    let summary =
      telemetryClues
      ? "Possible telemetry. Identifiers or activity counts appear alongside event code. The matches may be unrelated."
      : "Code references alone don’t establish collection."
    return evidence.joined(separator: " · ") + "\n" + summary
  }
  func newClues(over old: Package?) -> Bool {
    if inlineRequest && old?.inlineRequest != true { return true }
    guard telemetryClues else { return false }
    guard let old else { return true }
    return old.signals != nil
      && (!old.telemetryClues || !Set(signals ?? []).isSubset(of: old.signals ?? []))
  }
  func requiresReview(after old: Package?) -> Bool {
    if watchedBuild && (old?.watchedBuild != true || old?.version != version) { return true }
    if marker && old?.marker != true { return true }
    if inlineRequest && old?.inlineRequest != true { return true }
    if let old, old.stamp.hasPrefix("9/"), inlineRequest,
      !(signals ?? []).filter({ $0.hasPrefix(RequestEvidence.prefix) }).allSatisfy({
        old.signals?.contains($0) == true
      })
    {
      return true
    }
    guard let old else { return false }
    if devicePost && !old.devicePost && old.stamp.hasPrefix("9/") { return true }
    if old.team != "unavailable" && team != old.team { return true }
    let added = Set(addedAccess(over: old))
    return !added.isDisjoint(with: [
      "Tracking declared", "Device ID collection", "User ID collection",
      "Precise location collection", "Browsing history collection",
    ])
  }
  var watchedBuild: Bool {
    (name == "Claude" || bundleID == "com.anthropic.claudefordesktop")
      && Finch.builds.contains(version)
  }
  var concern: Bool { watchedBuild || marker }
  var evidence: String {
    if inlineRequest { return requestEvidence ?? Self.inlineLabel }
    if devicePost { return "Device-check POST code found · payload unknown" }
    if watchedBuild && marker { return "Watchlisted Claude version and Umber Finch name found" }
    if watchedBuild { return "Version matches the Claude watchlist" }
    if marker { return "Umber Finch name found" }
    if telemetryClues { return "Possible telemetry · review code references" }
    return "No watchlist match in checked items"
  }
  static let entitlementNames = [
    "com.apple.security.network.client": "Outgoing network",
    "com.apple.security.network.server": "Incoming network",
    "com.apple.security.device.camera": "Camera",
    "com.apple.security.device.audio-input": "Microphone",
    "com.apple.security.personal-information.addressbook": "Contacts",
    "com.apple.security.personal-information.location": "Location",
    "com.apple.security.automation.apple-events": "App automation",
    "com.apple.security.files.downloads.read-write": "Downloads write access",
  ]
  static func entitlements(_ dict: [String: Any]) -> [String] {
    entitlementNames.compactMap {
      dict[$0.key] as? Bool == true ? "Entitlement · " + $0.value : nil
    }.sorted()
  }
  static let permissions = [
    "NSCameraUsageDescription": "Camera", "NSMicrophoneUsageDescription": "Microphone",
    "NSContactsUsageDescription": "Contacts", "NSLocationUsageDescription": "Location",
    "NSLocationWhenInUseUsageDescription": "Location",
    "NSLocationAlwaysUsageDescription": "Location",
    "NSAppleEventsUsageDescription": "App automation",
    "NSBluetoothAlwaysUsageDescription": "Bluetooth",
    "NSCalendarsUsageDescription": "Calendars",
    "NSCalendarsFullAccessUsageDescription": "Calendars",
    "NSPhotoLibraryUsageDescription": "Photos", "NSLocalNetworkUsageDescription": "Local network",
    "NSDesktopFolderUsageDescription": "Desktop", "NSDocumentsFolderUsageDescription": "Documents",
    "NSDownloadsFolderUsageDescription": "Downloads",
    "NSSpeechRecognitionUsageDescription": "Speech recognition",
  ]
  func addedAccess(over prior: Package?) -> [String] {
    guard let previous = prior?.declarations else { return [] }
    return Set(declarations ?? []).subtracting(previous).sorted()
  }
  func receipt(previous: Package?) -> String {
    var lines = [evidence]
    if !clueText.isEmpty { lines.append(clueText) }
    if let previous, bundleID != nil, previous.bundleID == bundleID, let prior = previous.signals,
      incomplete != true, previous.incomplete != true
    {
      let gone = Set(prior).subtracting(signals ?? []).sorted()
      let remaining = Set(prior).intersection(signals ?? []).sorted()
      if !gone.isEmpty { lines.append("No longer found  " + gone.joined(separator: ", ")) }
      if !remaining.isEmpty { lines.append("Still present  " + remaining.joined(separator: ", ")) }
    }
    if incomplete == true || previous?.incomplete == true {
      lines.append("Partial scan. Some metadata or archive contents could not be read.")
    }
    if let previous, previous.bundleID != nil, previous.bundleID == bundleID {
      let modified = changedBinaries(previous)
      if !modified.isEmpty { lines.append("Changed contents  " + modified.joined(separator: ", ")) }
      if let baseline = previous.signals {
        let added = Set(signals ?? []).subtracting(baseline).sorted()
        if !added.isEmpty { lines.append("New code references  " + added.joined(separator: ", ")) }
      }
      lines.append("Version  " + previous.version + " → " + version)
      if previous.team != team {
        lines.append("Signing team changed. Verify the source before opening.")
      }
      if previous.declarations != nil {
        let added = addedAccess(over: previous)
        lines.append(
          added.isEmpty
            ? "No new access declarations found."
            : "New declarations  " + added.joined(separator: ", "))
        let removed = previous.addedAccess(over: self)
        if !removed.isEmpty {
          lines.append("Removed declarations  " + removed.joined(separator: ", "))
        }
      }
      let added = Set(parts).subtracting(previous.parts)
      let removed = Set(previous.parts).subtracting(parts)
      lines.append("Selected components  +" + String(added.count) + "  −" + String(removed.count))
      if previous.marker != marker {
        lines.append(
          marker
            ? "Umber Finch name appeared." : "Umber Finch name no longer found in checked items.")
      }
    } else {
      lines.append("Version  " + version + " · No matching comparison available")
    }
    lines.append(
      "Declared access  "
        + ((declarations ?? []).isEmpty
          ? "None found in checked keys" : declarations!.joined(separator: ", ")))
    if !inlineRequest && !linkedModule {
      lines.append(
        "Identifier flow  No supported link from a device read to a request body found in the sample."
      )
    }
    lines.append("Execution and delivery  Unknown. This is a static check.")
    lines.append("Enforcement  Inspection alone cannot block a launch or connection.")
    if concern || inlineRequest {
      lines.append(
        "Keep the app closed. Verify the update or block outbound connections for the app and its helpers before launch."
      )
    }
    if telemetryClues && !inlineRequest && !concern {
      lines.append(
        "Review the purpose of these references. They may be unrelated or used for diagnostics.")
    }
    return lines.joined(separator: "\n")
  }
  static func scan(_ url: URL, old: Package?) -> Package? {
    let fm = FileManager.default
    let root = url.appendingPathComponent("Contents")
    let info = root.appendingPathComponent("Info.plist")
    let resources = root.appendingPathComponent("Resources")
    let signature = root.appendingPathComponent("_CodeSignature/CodeResources")
    let manifest = resources.appendingPathComponent("PrivacyInfo.xcprivacy")
    let bundleRoot = url.resolvingSymlinksInPath().path + "/"
    func contained(_ file: URL) -> Bool {
      file.resolvingSymlinksInPath().path.hasPrefix(bundleRoot)
    }
    let folders = ["Resources", "Frameworks", "MacOS", "PlugIns", "XPCServices"]
    guard contained(root), contained(info),
      folders.allSatisfy({ folder in
        let child = root.appendingPathComponent(folder)
        return !fm.fileExists(atPath: child.path) || contained(child)
      })
    else { return nil }
    let frameworkRoot = root.appendingPathComponent("Frameworks")
    let frameworks =
      ((try? fm.contentsOfDirectory(
        at: frameworkRoot, includingPropertiesForKeys: [.isSymbolicLinkKey],
        options: .skipsHiddenFiles)) ?? []).filter {
        $0.pathExtension == "framework"
          && (try? $0.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false
      }.sorted { $0.path < $1.path }
    let manifests =
      [manifest]
      + frameworks.prefix(64).map { $0.appendingPathComponent("Resources/PrivacyInfo.xcprivacy") }
    guard let data = readMetadata(info),
      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any]
    else { return nil }
    let executable = (plist["CFBundleExecutable"] as? String).flatMap { name -> URL? in
      guard !name.isEmpty, !name.contains("/"), name != ".", name != ".." else { return nil }
      let file = root.appendingPathComponent("MacOS").appendingPathComponent(name)
      return contained(file) ? file : nil
    }
    var components = Components(resources: resources, frameworks: frameworkRoot)
    let stamp =
      "9/" + (components.partial ? "partial/" : "sample/")
      + ([url, info, resources, signature] + manifests + components.files
      + [executable].compactMap { $0 }
      + ["MacOS", "PlugIns", "Frameworks", "XPCServices"].map { root.appendingPathComponent($0) })
      .map {
        let d = try? fm.attributesOfItem(atPath: $0.path)
        return String((d?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0) + "-"
          + String((d?[.size] as? NSNumber)?.intValue ?? 0)
      }.joined(separator: "/")
    if let old, old.stamp == stamp { return old }
    var code: SecStaticCode?
    var details: CFDictionary?
    if SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code {
      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
    }
    let team =
      (details as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String ?? "unavailable"
    let parts = folders.flatMap {
      folder -> [String] in
      let files =
        (try? fm.contentsOfDirectory(atPath: root.appendingPathComponent(folder).path)) ?? []
      return files.filter { f in
        folder != "Resources"
          || ["wasm", "bin", "node", "asar", "dylib", "app"].contains(
            (f as NSString).pathExtension.lowercased())
      }.map { folder + "/" + $0 }
    }.sorted()
    var access = Set(permissions.compactMap { plist[$0.key] == nil ? nil : $0.value })
    let grants =
      (details as? [String: Any])?[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
    access.formUnion(entitlements(grants))
    var incomplete = frameworks.count > 64
    var remaining = 8 * 1024 * 1024
    for manifest in manifests where fm.fileExists(atPath: manifest.path) {
      guard contained(manifest), remaining > 0 else {
        incomplete = true
        continue
      }
      if let data = readMetadata(manifest),
        let doc = try? PropertyListSerialization.propertyList(from: data, format: nil)
          as? [String: Any]
      {
        remaining -= data.count
        if remaining < 0 {
          incomplete = true
          break
        }
        if doc["NSPrivacyTracking"] as? Bool == true { access.insert("Tracking declared") }
        for item in doc["NSPrivacyCollectedDataTypes"] as? [[String: Any]] ?? [] {
          if let type = item["NSPrivacyCollectedDataType"] as? String {
            let category: String
            switch type {
            case "NSPrivacyCollectedDataTypeDeviceID": category = "Device ID collection"
            case "NSPrivacyCollectedDataTypeUserID": category = "User ID collection"
            case "NSPrivacyCollectedDataTypeEmailAddress": category = "Email collection"
            case "NSPrivacyCollectedDataTypePreciseLocation":
              category = "Precise location collection"
            case "NSPrivacyCollectedDataTypeCoarseLocation": category = "Coarse location collection"
            case "NSPrivacyCollectedDataTypeBrowsingHistory":
              category = "Browsing history collection"
            case "NSPrivacyCollectedDataTypeSearchHistory": category = "Search history collection"
            case "NSPrivacyCollectedDataTypeCrashData": category = "Crash diagnostics"
            case "NSPrivacyCollectedDataTypeContacts": category = "Contacts collection"
            case "NSPrivacyCollectedDataTypeProductInteraction":
              category = "Product interactions"
            default: category = "Other data collection"
            }
            access.insert(category)
            if item["NSPrivacyCollectedDataTypeTracking"] as? Bool == true {
              access.insert("Tracking declared")
              access.insert(category + " for tracking")
            }
            if item["NSPrivacyCollectedDataTypeLinked"] as? Bool == true {
              access.insert(category + " linked to identity")
            }
            if let purposes = item["NSPrivacyCollectedDataTypePurposes"] as? [String],
              purposes.contains("NSPrivacyCollectedDataTypePurposeAnalytics")
            {
              access.insert(category + " for analytics")
            }
          }
        }
      } else {
        incomplete = true
      }
    }
    let archiveMatch =
      components.inspect(root: bundleRoot) + (executable.map(NativeImports.inspect) ?? [])
    var hashes = components.hashes
    if let cdhash = (details as? [String: Any])?[kSecCodeInfoUnique as String] as? Data {
      hashes["Signed code directory"] = cdhash.base64EncodedString()
    }
    let marker =
      parts.contains { $0.lowercased().contains("umber-finch") }
      || archiveMatch.contains("Umber Finch")
    let version = (plist["CFBundleShortVersionString"] ?? plist["CFBundleVersion"] ?? "unknown")
    return Package(
      name: url.deletingPathExtension().lastPathComponent, version: String(describing: version),
      team: team, stamp: stamp, parts: parts, marker: marker,
      bundleID: plist["CFBundleIdentifier"] as? String, declarations: access.sorted(),
      incomplete: incomplete || components.partial, signals: archiveMatch,
      componentHashes: hashes)
  }
  static func readMetadata(_ url: URL) -> Data? {
    guard
      let meta = try? url.resourceValues(forKeys: [
        .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey,
      ]), meta.isRegularFile == true, meta.isSymbolicLink != true,
      (meta.fileSize ?? Int.max) <= 4_194_304
    else { return nil }
    return try? Data(contentsOf: url)
  }

}
struct Journal: Codable {
  var entries = [Entry](), packages = [String: Package](), known = [String](), initialized = false
  var salt = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
  var watch = ["Claude", "claude", "ChatGPT", "Cursor", "Codex", "codex", "T3 Code"]
  var threshold = 10
  var retentionDays: Int?
  var days: Int { [1, 3, 7, 30].contains(retentionDays ?? 7) ? retentionDays ?? 7 : 7 }
  mutating func prune(now: Date = Date()) {
    entries = retained(entries, now: now, days: days)
  }
  var transientNetwork: Bool?
  var privacy: [String: String]?
}

final class Monitor: ObservableObject {
  let began = Date()
  var identities = [String: (String, NSImage?, String?)]()
  @Published var senders = [String: Sender]()
  @Published var journal = Journal()
  @Published var flows = [Flow]()
  @Published var up: Int64 = 0
  @Published var down: Int64 = 0
  @Published var history = [Int64]()
  @Published var status = "Starting"
  @Published var problem = ""
  @Published var notification = "Off"
  @Published var paused = false
  @Published var unread = 0
  @Published var masked = true
  @Published var lastScan: Date?
  @Published var sampleTime: Date?
  @Published var page = "Live"
  var badge: ((Int) -> Void)?
  private var vault: Vault?
  var meter = Meter(), session = UUID(), known = Set<String>(),
    observers = [DispatchSourceFileSystemObject]()
  var timer: Timer?, pulse: Timer?, pending: DispatchWorkItem?, process: Process?
  var scanning = false, rescan = false, canSave = true, first = true
  var lastNotify = Date.distantPast
  let disk = DispatchQueue(label: "local.canary.journal", qos: .utility)
  var roots = [
    URL(fileURLWithPath: "/System/Applications"),
    URL(fileURLWithPath: "/System/Applications/Utilities"),
    URL(fileURLWithPath: "/Applications/Utilities"),
    URL(fileURLWithPath: "/Applications"),
    FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications"),
  ]
  init(directory: URL? = nil, applicationRoots: [URL]? = nil, testingKey: SymmetricKey? = nil) {
    if let applicationRoots { roots = applicationRoots }
    let storage =
      directory
      ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
        "Library/Application Support/CanaryLocal")
    do {
      let store = try Vault(folder: storage, testingKey: testingKey)
      journal = try store.load()
      vault = store
    } catch {
      problem =
        "Cannot unlock or migrate history. Recording in memory only. Check Keychain and local files."
      canSave = false
    }
    if journal.watch == [
      "Claude", "Claude Helper", "claude", "ChatGPT", "Cursor", "Codex", "T3 Code",
    ] {
      journal.watch = Journal().watch
      save()
    }
    known = Set(journal.known)
    hadBaseline = !known.isEmpty
  }
  func watchFolders() {
    for root in roots {
      let fd = open(root.path, O_EVTONLY)
      guard fd >= 0 else { continue }
      let src = DispatchSource.makeFileSystemObjectSource(
        fileDescriptor: fd, eventMask: [.write, .rename, .attrib], queue: .main)
      src.setEventHandler { [weak self] in
        self?.scheduleScan()
        self?.soon()
      }
      src.setCancelHandler { close(fd) }
      src.resume()
      observers.append(src)
    }
  }
  func start() {
    watchLocalPrivacy = true
    inspectPrivacy()
    watchFolders()
    let center = NSWorkspace.shared.notificationCenter
    for name in [
      NSWorkspace.willLaunchApplicationNotification, NSWorkspace.didLaunchApplicationNotification,
    ] {
      launchObservers.append(
        center.addObserver(forName: name, object: nil, queue: .main) {
          [weak self] notification in
          let app =
            notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
          if let url = app?.bundleURL { self?.checkLaunch(url) }
          if name == NSWorkspace.didLaunchApplicationNotification { self?.soon() }
        })
    }
    timer = Timer.scheduledTimer(withTimeInterval: 300, repeats: true) { [weak self] _ in
      self?.scan()
    }
    pulse = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
      guard let self else { return }
      if !self.paused, let t = self.sampleTime, Date().timeIntervalSince(t) > 45 { self.restart() }
      let rows = retained(self.journal.entries, days: self.journal.days)
      if rows.count != self.journal.entries.count {
        self.journal.entries = rows
        self.save()
      }
    }
    scan()
    restart()
    refreshNotifications()
  }
  func setRetention(_ days: Int) {
    guard [1, 3, 7, 30].contains(days) else { return }
    journal.retentionDays = days
    journal.prune()
    save()
  }
  func save() {
    guard canSave, let vault else { return }
    var snapshot = journal
    snapshot.entries.removeAll { privateIDs.contains($0.id) }
    let data = snapshot
    disk.async {
      do {
        try vault.store(data)
        DispatchQueue.main.async {
          if self.problem == "Journal write failed. Check free disk space." { self.problem = "" }
        }
      } catch {
        DispatchQueue.main.async { self.problem = "Journal write failed. Check free disk space." }
      }
    }
  }
  func refreshNotifications() {
    UNUserNotificationCenter.current().getNotificationSettings { settings in
      DispatchQueue.main.async {
        switch settings.authorizationStatus {
        case .authorized, .provisional: self.notification = "Allowed"
        case .denied: self.notification = "Blocked in System Settings"
        default: self.notification = "Off"
        }
      }
    }
  }
  var privateIDs = Set<UUID>()
  var privateRoutes = Set<String>()
  func setTransient(_ enabled: Bool) {
    flushTransfers()
    journal.transientNetwork = enabled
    if !enabled { privateRoutes.removeAll() }
    save()
  }
  func notify(_ entries: [Entry]) {
    guard !entries.isEmpty else { return }
    journal.entries = retained(Array(entries.reversed()) + journal.entries, days: journal.days)
    if journal.transientNetwork == true {
      let liveIDs = Set(journal.entries.map(\.id))
      privateIDs.formIntersection(liveIDs)
      for event in entries
      where ["Transfer", "New peer", "Large upload", "Volume spike"].contains(event.kind) {
        privateIDs.insert(event.id)
      }
    }
    let alerts = entries.filter {
      $0.needsAttention(
        includeNewAddresses: UserDefaults.standard.bool(forKey: "addressAlerts"),
        volume: UserDefaults.standard.bool(forKey: "volumeAlerts"))
    }
    unread += alerts.count
    badge?(unread)
    guard !alerts.isEmpty, notification == "Allowed", UserDefaults.standard.bool(forKey: "banners"),
      Date().timeIntervalSince(lastNotify) > 30
    else { return }
    lastNotify = Date()
    let c = UNMutableNotificationContent()
    c.title = "Canary • Review activity"
    c.body =
      alerts.count == 1 && journal.transientNetwork != true
      ? "\(alerts[0].app) · \(alerts[0].kind)" : "\(alerts.count) new events in History"
    UNUserNotificationCenter.current().add(
      UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
  }
  func scheduleScan() {
    pending?.cancel()
    let work = DispatchWorkItem { [weak self] in self?.scan() }
    pending = work
    DispatchQueue.main.asyncAfter(deadline: .now() + 1, execute: work)
  }
  private var launchObservers = [NSObjectProtocol]()
  private var pendingLaunches = [URL]()
  private var outside = [String: Package]()
  deinit {
    for observer in launchObservers {
      NSWorkspace.shared.notificationCenter.removeObserver(observer)
    }
  }
  func checkLaunch(_ url: URL) {
    guard !paused, url.isFileURL, url.pathExtension.lowercased() == "app" else { return }
    let url = url.standardizedFileURL
    if !pendingLaunches.contains(url) { pendingLaunches.append(url) }
    nextLaunch()
  }
  private func nextLaunch() {
    guard !scanning, !pendingLaunches.isEmpty else { return }
    if paused {
      pendingLaunches.removeAll()
      return
    }
    scanning = true
    let url = pendingLaunches.removeFirst()
    let id = alias(url.path, key: SymmetricKey(data: journal.salt))
    let inRoots = roots.contains {
      $0.standardizedFileURL.path == url.deletingLastPathComponent().path
    }
    let baseline = journal.packages[id]
    let external = outside[id]
    DispatchQueue.global(qos: .utility).async {
      let installed =
        inRoots && !url.lastPathComponent.hasPrefix(".")
        && (try? url.resourceValues(forKeys: [.isHiddenKey]).isHidden) == false
      let old = installed ? baseline : external
      let package = Package.scan(url, old: old)
      DispatchQueue.main.async {
        defer { self.finishScan() }
        guard !self.paused else { return }
        guard let package else {
          self.notify([
            Entry(
              kind: "Unchecked", app: url.deletingPathExtension().lastPathComponent,
              detail: "Could not read the app at launch. Check the bundle manually.", alert: false)
          ])
          self.save()
          return
        }
        guard package != old else { return }
        let events = self.changes([id: package], since: old.map { [id: $0] } ?? [:]).filter {
          installed || $0.kind != "Installed"
        }
        if installed {
          self.journal.packages[id] = package
        } else {
          if old == nil, self.outside.count >= 128, let first = self.outside.keys.first {
            self.outside.removeValue(forKey: first)
          }
          self.outside[id] = package
        }
        self.notify(events)
        if installed || !events.isEmpty { self.save() }
      }
    }
  }
  private func finishScan() {
    scanning = false
    if rescan {
      rescan = false
      scheduleScan()
    }
    nextLaunch()
  }
  private func changes(_ found: [String: Package], since before: [String: Package]) -> [Entry] {
    var events = [Entry]()
    for (id, p) in found where before[id] != p {
      let old = before[id]
      if var comparable = old {
        comparable.stamp = p.stamp
        if comparable == p { continue }
      }
      let added = Set(p.parts).subtracting(old?.parts ?? []).sorted()
      let signer = old != nil && old?.team != p.team
      let flagged = p.watchedBuild
      let addedAccess = p.addedAccess(over: old)
      let clues = p.newClues(over: old)
      let removedAccess = Set(old?.declarations ?? []).subtracting(p.declarations ?? [])
        .sorted()
      let missing = Set(old?.parts ?? []).subtracting(p.parts).count
      let priority = p.requiresReview(after: old)
      if let old, !priority, old.version == p.version, old.team == p.team, old.parts == p.parts,
        old.marker == p.marker,
        old.signals == nil || old.declarations == nil || !old.stamp.hasPrefix("9/")
      {
        continue
      }
      let kind =
        flagged
        ? "Affected build"
        : p.marker
          ? "Finch marker"
          : signer
            ? "Signer changed"
            : clues
              ? "Telemetry clues"
              : !addedAccess.isEmpty ? "New access" : old == nil ? "Installed" : "Updated"
      if journal.initialized || priority {
        var detail = "v\(p.version) · Team \(p.team)"
        if let old, old.version != p.version { detail = "v\(old.version) → " + detail }
        if signer { detail += " (was \(old!.team))" }
        if !added.isEmpty {
          detail += " · +\(added.count) components: " + added.prefix(5).joined(separator: ", ")
        }
        let modified = p.changedBinaries(old)
        if !modified.isEmpty {
          detail += " · Changed contents: " + modified.prefix(4).joined(separator: ", ")
        }
        if missing > 0 { detail += " · Removed components: " + String(missing) }
        if !removedAccess.isEmpty && p.incomplete != true {
          detail += " · No longer declared: " + removedAccess.joined(separator: ", ")
        }
        if old?.inlineRequest == true && !p.inlineRequest && p.incomplete != true {
          detail += " · Previous request pattern no longer found"
        }
        if clues { detail += " · " + p.clueText }
        if priority && !p.inlineRequest && !flagged && !p.marker && !p.devicePost {
          detail +=
            signer
            ? " · Verify the publisher before opening."
            : " · The developer declares a new use of data. Check the privacy policy. Collection is unconfirmed."
        }
        if !addedAccess.isEmpty {
          detail += " · Newly declared: " + addedAccess.joined(separator: ", ")
        }
        if p.incomplete == true { detail += " · Partial scan" }
        if flagged {
          detail +=
            " · Version on the Umber Finch watchlist. Review Claude report before using it."
        }
        if p.marker { detail += " · Name match only, execution unconfirmed" }
        events.append(
          Entry(kind: kind, app: p.name, detail: detail, alert: priority, inventoryKey: id))
      }
    }
    return events
  }
  func scan() {
    guard !paused else { return }
    if scanning {
      rescan = true
      return
    }
    scanning = true
    let before = journal.packages
    let paths = roots
    let key = SymmetricKey(data: journal.salt)
    DispatchQueue.global(qos: .utility).async {
      var found = [String: Package]()
      var failed = false
      for path in paths where FileManager.default.fileExists(atPath: path.path) {
        guard
          let urls = try? FileManager.default.contentsOfDirectory(
            at: path, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)
        else {
          failed = true
          continue
        }
        for url in urls where url.pathExtension.lowercased() == "app" {
          let id = alias(url.path, key: key)
          found[id] = autoreleasepool { Package.scan(url, old: before[id]) } ?? before[id]
        }
      }
      DispatchQueue.main.async {
        defer { self.finishScan() }
        guard !self.paused else { return }
        if failed {
          self.problem = "Some app folders could not be read."
          return
        }
        if self.problem == "Some app folders could not be read." { self.problem = "" }
        var events = self.changes(found, since: before)
        for (id, p) in before where found[id] == nil {
          events.append(
            Entry(
              kind: "Removed", app: p.name, detail: "No longer in Applications", alert: false,
              inventoryKey: id))
        }
        if !self.journal.initialized {
          events.append(
            Entry(
              kind: "Baseline", app: "Canary", detail: "\(found.count) applications inventoried",
              alert: false))
        }
        if found != before || !self.journal.initialized {
          self.journal.packages = found
          self.journal.initialized = true
          self.notify(events)
          self.save()
        }
        self.lastScan = Date()
      }
    }
  }
  var nextSample: DispatchWorkItem?
  var foreground = true
  struct Route: Hashable { let app: String, peer: String, transport: String, port: String }
  var transfers = [Route: (Int64, Int64)]()
  var lastFlush = Date()
  func flushTransfers() {
    let records = transfers.map {
      Entry(
        kind: "Transfer", app: $0.key.app,
        detail:
          "\($0.key.peer) · \($0.key.transport.uppercased()) / \($0.key.port) · ↑ \($0.value.0) B sent · ↓ \($0.value.1) B received",
        alert: false)
    }
    transfers.removeAll()
    lastFlush = Date()
    if !records.isEmpty {
      notify(records)
      save()
    }
  }
  func stop() {
    session = UUID()
    nextSample?.cancel()
    if process?.isRunning == true { process?.terminate() }
    process = nil
  }
  func restart() {
    stop()
    flows = []
    groupTraffic([], previous: [:], primed: false)
    meter = Meter()
    sampleTime = Date()
    if paused {
      flushTransfers()
      status = "Paused"
      return
    }
    status = "Sampling"
    sample()
  }
  func soon(_ delay: TimeInterval = 1) {
    guard watchLocalPrivacy, !paused, process == nil else { return }
    nextSample?.cancel()
    let work = DispatchWorkItem { [weak self] in self?.sample() }
    nextSample = work
    DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
  }
  func sample() {
    guard watchLocalPrivacy, !paused, process == nil else { return }
    let token = session
    let task = Process()
    let pipe = Pipe()
    process = task
    task.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
    task.arguments = ["-n", "-x", "-L", "1", "-J", "state,bytes_in,bytes_out"]
    task.standardOutput = pipe
    task.standardError = FileHandle.nullDevice
    do { try task.run() } catch {
      status = "Sampler unavailable"
      process = nil
      soon(20)
      return
    }
    DispatchQueue.global(qos: .utility).async {
      let data = pipe.fileHandleForReading.readDataToEndOfFile()
      task.waitUntilExit()
      let text = String(decoding: data, as: UTF8.self)
      var batch = Sample()
      for line in text.split(separator: "\n") { batch.parse(String(line)) }
      let valid = task.terminationStatus == 0 && text.hasPrefix(",state,bytes_in,bytes_out")
      DispatchQueue.main.async {
        guard token == self.session else { return }
        self.process = nil
        if valid {
          self.accept(batch.flows)
        } else {
          self.status = "Sample failed"
          self.flows = []
          self.groupTraffic([], previous: [:], primed: false)
        }
        self.soon(self.foreground ? 5 : 20)
      }
    }
  }
  func watches(_ name: String) -> Bool {
    journal.watch.contains { name == $0 || name.hasPrefix($0 + " ") }
  }
  func maskedPeer(_ f: Flow) -> String {
    "peer-" + alias(f.peer, key: SymmetricKey(data: journal.salt))
  }
  func accept(_ batch: [Flow]) {
    inspectPrivacy()
    status = "Live"
    sampleTime = Date()
    let previous = meter.previous
    let priorSpikes = Set(senders.values.filter { $0.volume.high }.map(\.id))
    let primed = meter.primed
    let (sent, received) = meter.update(batch)
    groupTraffic(batch, previous: previous, primed: primed)
    up += sent
    down += received
    history = Array((history + [sent]).suffix(60))
    flows = batch.sorted { $0.sent > $1.sent }
    var entries = [Entry]()
    for row in senders.values
    where row.volume.high && !priorSpikes.contains(row.id) {
      entries.append(
        Entry(
          kind: "Volume spike", app: row.id, detail: row.comparison,
          alert: row.names.contains(where: watches),
          observedKey: !row.missingPath && row.inventoryKeys.count == 1
            ? row.inventoryKeys.first : nil))
    }
    let key = SymmetricKey(data: journal.salt)
    for f in batch {
      let delta = f.sent - (previous[f.id]?.sent ?? 0)
      if primed && watches(f.name) {
        let received = max(0, f.received - (previous[f.id]?.received ?? 0))
        if delta > 0 || received > 0 {
          let k = Route(app: f.name, peer: maskedPeer(f), transport: f.transport, port: f.port)
          let prev = transfers[k]
          transfers[k] = ((prev?.0 ?? 0) + max(0, delta), (prev?.1 ?? 0) + received)
        }
      }
      let observedAt = Date()
      let observed = identities["\(f.pid) \(f.name)"]?.2
      let id = alias((observed.map { $0 + "|" } ?? "") + f.route, key: key)
      if primed && delta >= Int64(journal.threshold) * 1_048_576 && watches(f.name) {
        entries.append(
          Entry(
            date: observedAt, kind: "Large upload", app: f.name,
            detail: "\(delta / 1_048_576) MiB sent · \(maskedPeer(f)) · port \(f.port)",
            alert: true, observedKey: observed, routeKey: id
          ))
      }
      if journal.transientNetwork == true {
        if privateRoutes.count > 12000 { privateRoutes.removeAll() }
        guard !known.contains(id), privateRoutes.insert(id).inserted else { continue }
      } else {
        guard known.insert(id).inserted else { continue }
        journal.known.append(id)
      }
      let warn = watches(f.name) && (!first || hadBaseline)
      entries.append(
        Entry(
          date: observedAt, kind: "New peer", app: f.name,
          detail: "\(maskedPeer(f)) · \(f.transport.uppercased()) / \(f.port) · \(f.service)",
          alert: warn, observedKey: observed, routeKey: id))
    }
    if journal.known.count > 12000 {
      journal.known = Array(journal.known.suffix(10000))
      known = Set(journal.known)
    }
    if Date().timeIntervalSince(lastFlush) >= 60 { flushTransfers() }
    first = false
    if !entries.isEmpty {
      notify(entries)
      save()
    }
  }
  var stamps = [Int: Date](), watchLocalPrivacy = false
  var hadBaseline = false
}
