import CryptoKit
import Foundation

let testKey = SymmetricKey(size: .bits256)
let fm = FileManager.default
let tmp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
let apps = tmp.appendingPathComponent("Applications")
let journal = tmp.appendingPathComponent("data")
try fm.createDirectory(at: apps, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmp) }
let m = Monitor(directory: journal, applicationRoots: [apps], testingKey: testKey)
func waitFor(_ condition: () -> Bool) {
  let end = Date().addingTimeInterval(10)
  while !condition() && Date() < end { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
  precondition(condition())
}
m.scan()
waitFor { m.journal.initialized }
precondition(m.journal.packages.isEmpty)
m.watchFolders()
let fixture = apps.appendingPathComponent("Fixture.app")
let root = fixture.appendingPathComponent("Contents")
let res = root.appendingPathComponent("Resources")
try fm.createDirectory(at: res, withIntermediateDirectories: true)
func version(_ v: String) throws {
  let data = try PropertyListSerialization.data(
    fromPropertyList: [
      "CFBundleShortVersionString": v, "CFBundleIdentifier": "local.test.fixture",
    ], format: .xml, options: 0)
  try data.write(to: root.appendingPathComponent("Info.plist"), options: .atomic)
}
try version("1.0")
waitFor {
  m.journal.entries.contains { $0.kind == "Installed" && $0.app == "Fixture" && !$0.alert }
}
print("Folder event detected install")
m.stop()
try version("1.1")
try Data((String(repeating: "A", count: 524285) + "umber-finch.bin").utf8).write(
  to: res.appendingPathComponent("app.asar"))
m.scan()
waitFor {
  m.journal.entries.contains { $0.kind == "Finch marker" && !$0.alert && $0.concern == .review }
}
try fm.removeItem(at: res.appendingPathComponent("app.asar"))
try version("1.2")
m.scan()
waitFor {
  m.journal.entries.contains { $0.kind == "Updated" && !$0.alert && $0.inventoryKey != nil }
}
try fm.removeItem(at: fixture)
waitFor { m.journal.entries.contains { $0.kind == "Removed" } }
m.stop()
print("Update, cross-chunk marker and removal detected")
m.meter = Meter()
m.first = true
m.known = []
m.journal.known = []
func flow(_ bytes: Int64) -> Flow {
  Flow(
    name: "Claude Helper", pid: 1, transport: "tcp4", peer: "192.0.2.7", port: "443",
    local: "local", received: 30, sent: bytes)
}
m.accept([])
m.accept([flow(300)])
m.accept([flow(12 * 1_048_576)])
m.flushTransfers()
precondition(m.journal.entries.contains { $0.kind == "Large upload" && $0.alert })
precondition(
  m.journal.entries.filter {
    $0.kind == "New peer" && $0.app == "Claude Helper" && $0.detail.contains(m.maskedPeer(flow(0)))
  }.count == 1)
m.disk.sync {}
let vault = try Vault(folder: journal, testingKey: testKey)
let encrypted = try Data(contentsOf: vault.file)
precondition(encrypted.range(of: Data("Claude Helper".utf8)) == nil)
let raw = String(decoding: try JSONEncoder().encode(vault.load()), as: UTF8.self)
precondition(!raw.contains("192.0.2.7") && raw.contains("12582912 B sent"))
let restored = Monitor(directory: journal, applicationRoots: [apps], testingKey: testKey)
precondition(restored.journal.entries.count == m.journal.entries.count && restored.hadBaseline)
print("Alert, aggregation, privacy and reload checks passed")
precondition(Privacy.gate(Data([1, 2, 3])) == nil)
precondition(
  Privacy.settings(Data(#"{"env":{"API_KEY":"fake-test-value"}}"#.utf8))?.contains(
    "fake-test-value") == false)
precondition(
  Privacy.gate(
    Data(
      base64Encoded:
        "Q0xGA3h4eHgfiwgAmb4yawL/q1ZKTkzOSFWyUqhWMjEwMDI1NzE0MgJzyxJzSkESJUWlqbW1tQCEGNGaKgAAAA==")!
  ) == "On")
precondition(
  Privacy.gate(
    Data(
      base64Encoded:
        "Q0xGA3h4eHgfiwgAmb4yawL/q1ZKTkzOSFWyUqhWMjEwMDI1NzE0MgJzyxJzSkESaYk5xam1tbUAKYqFICsAAAA=")!
  ) == "Off")
precondition(m.senders["Claude"]?.sent == 12 * 1_048_576)
precondition(m.senders["Claude"]?.active.count == 1)
m.accept([])
precondition(m.senders["Claude"]?.active.isEmpty == true)
precondition(m.senders["Claude"]?.sent == 12 * 1_048_576)
print("Overview aggregation and disconnected app history passed")
m.setTransient(true)
let ephemeral = Flow(
  name: "PrivateFixture", pid: 919, transport: "tcp4", peer: "192.0.2.55", port: "443",
  local: "local", received: 10, sent: 77)
let before = m.journal.known.count
m.accept([ephemeral])
precondition(m.journal.entries.contains { $0.app == "PrivateFixture" })
m.setTransient(false)
m.disk.sync {}
let saved = String(decoding: try JSONEncoder().encode(vault.load()), as: UTF8.self)
precondition(!saved.contains("PrivateFixture") && m.journal.known.count == before)
print("Private network history stayed in memory across a settings change")
var report = Finch()
let fixtureLogs = """
  2026-12-22 18:47:02 [info] [updater] Version changed since last launch: 19.39161.4 → 19.39161.7
  2026-12-24 20:47:49 [info] [updater] Version changed since last launch: 19.39161.7 → 20.3155.1
  2026-12-28 06:05:01 [info] [updater] Version changed since last launch: 20.3155.1 → 20.3155.2
  not an updater event: 20.3155.1 device_check_token secret-log-value
  """
report.parse(Data(fixtureLogs.utf8))
report.parse(Data(fixtureLogs.utf8))
precondition(report.relevant.count == 2 && report.timeline[1].hasSuffix("2026-12-28 06:05"))
precondition(
  !report.text(nil, "Off").contains("secret-log-value") && report.trace.contains("cannot identify"))
let suspect = apps.appendingPathComponent("Claude.app/Contents")
try fm.createDirectory(at: suspect, withIntermediateDirectories: true)
let plist = try PropertyListSerialization.data(
  fromPropertyList: ["CFBundleShortVersionString": "20.3155.1"], format: .xml, options: 0)
try plist.write(to: suspect.appendingPathComponent("Info.plist"))
let fresh = Monitor(
  directory: tmp.appendingPathComponent("new"), applicationRoots: [apps], testingKey: testKey)
fresh.scan()
waitFor { fresh.journal.initialized }
precondition(fresh.journal.entries.contains { $0.alert && $0.kind == "Affected build" })
fresh.disk.sync {}
print("Confirmed first-scan warning without marker, deduplication, timeline and report privacy")
let demo = tmp.appendingPathComponent("Demo.app")
let resources = demo.appendingPathComponent("Contents/Resources")
try fm.createDirectory(at: resources, withIntermediateDirectories: true)
let info = try PropertyListSerialization.data(
  fromPropertyList: ["CFBundleIdentifier": "test.example", "CFBundleShortVersionString": "1.0"],
  format: .xml, options: 0)
try info.write(to: demo.appendingPathComponent("Contents/Info.plist"))
let archive = resources.appendingPathComponent("app.asar")
try Data("posthog-js device_id".utf8).write(to: archive)
let base = Package.scan(demo, old: nil)!
precondition(!base.telemetryClues)
try Data((String(repeating: "x", count: 524285) + "analytics.track( device_id").utf8).write(
  to: archive, options: .atomic)
let update = Package.scan(demo, old: base)!
precondition(update.newClues(over: base) && !update.newClues(over: update))
let declaration = try PropertyListSerialization.data(
  fromPropertyList: [
    "NSPrivacyTracking": true,
    "NSPrivacyCollectedDataTypes": [
      ["NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeDeviceID"]
    ],
  ], format: .xml, options: 0)
try declaration.write(to: resources.appendingPathComponent("PrivacyInfo.xcprivacy"))
let revised = Package.scan(demo, old: update)!
precondition(revised.addedAccess(over: update) == ["Device ID collection", "Tracking declared"])
precondition(revised.receipt(previous: base).contains("New code references"))
print("Cross-chunk telemetry signals, single-clue negative and privacy declaration changes passed")
let clear = Package(
  name: "Claude", version: "unlisted", team: "Example", stamp: "", parts: [], marker: false,
  bundleID: "test.claude")
let markerOnly = Package(
  name: "Claude", version: "unlisted", team: "Example", stamp: "", parts: [], marker: true,
  bundleID: "test.claude")
let hash = Data([99])
func refused(_ app: Package, cache: String = "Off") -> Bool {
  let approval = ApprovedBuild(app, hash: hash)
  if case .stop = GuardDecision.decide(app, cache: cache, hash: hash, approval: approval) {
    return true
  }
  return false
}
precondition(
  refused(markerOnly) && refused(clear, cache: "On") && refused(clear, cache: "Unreadable")
    && !refused(clear))
for v in ["19.39161.7", "20.3155.1"] {
  precondition(
    refused(
      Package(
        name: "Claude", version: v, team: "Example", stamp: "", parts: [], marker: false,
        bundleID: "test.claude")))
}
var partial = clear
partial.incomplete = true
precondition(refused(partial))
print(
  "Guarded Claude blocks watchlisted builds, markers, enabled checks and incomplete scans even after approval"
)
let unlisted =
  #"fetch(destination,{method:"POST",body:JSON.stringify({x7:randomAlias.machineIdSync()})})"#
try Data((String(repeating: " ", count: 524272) + unlisted).utf8).write(
  to: archive, options: .atomic)
let unknown = Package.scan(demo, old: nil)!
precondition(unknown.inlineRequest && !unknown.watchedBuild && !unknown.marker && refused(unknown))
precondition(
  RequestEvidence.detect(Data(#"fetch(u,{body:JSON.stringify({a:os.userInfo().username})})"#.utf8))
    != nil)
precondition(
  RequestEvidence.detect(Data(#"const x=os.hostname();fetch(u,{body:JSON.stringify({x:1})})"#.utf8))
    == nil
)
precondition(
  RequestEvidence.detect(Data(#"fetch(u,{body:JSON.stringify({x:"hostname()"})})"#.utf8)) == nil)
print("Unlisted cross-chunk request shape detected, separated references and literal text ignored")
precondition(!base.requiresReview(after: nil))
precondition(!update.requiresReview(after: base))
precondition(
  revised.assessment(previous: update).level == .review && !revised.requiresReview(after: update))
precondition(!revised.requiresReview(after: revised))
precondition(unknown.requiresReview(after: nil))
let exampleGuard = LaunchGuard(url: demo)
precondition(!exampleGuard.isClaude && exampleGuard.cache == "Not applicable")
precondition(exampleGuard.approvalKey != LaunchGuard.claude.approvalKey)
guard case .stop = exampleGuard.inspect(approval: nil).decision else {
  fatalError("Unsigned fixture should be held")
}
print("Quiet update policy, publisher validation and separate approvals passed")
let editorURL = URL(fileURLWithPath: "/System/Applications/TextEdit.app", isDirectory: true)
if fm.fileExists(atPath: editorURL.path) {
  let editor = LaunchGuard(url: editorURL)
  let result = editor.inspect(approval: nil)
  guard result.decision == .review, let app = result.app, let signature = result.hash else {
    fatalError(
      "Expected signed system app to require review: " + String(describing: result.decision))
  }
  let approval = ApprovedBuild(app, hash: signature)
  precondition(editor.inspect(approval: approval).decision == .open)
  let different = ApprovedBuild(app, hash: Data([1]))
  precondition(editor.inspect(approval: different).decision == .review)
  print("System app dry run passed for first, unchanged and different approvals")
}
var legacy = unknown
legacy.signals = nil
legacy.declarations = nil
precondition(unknown.newClues(over: legacy) && unknown.requiresReview(after: legacy))
let link = tmp.appendingPathComponent("Alias.app")
try fm.createSymbolicLink(at: link, withDestinationURL: demo)
precondition(LaunchGuard(url: link).approvalKey == exampleGuard.approvalKey)
precondition(
  Package.entitlements([
    "com.apple.security.network.client": true, "com.apple.security.device.camera": false,
  ]) == ["Entitlement · Outgoing network"])
print("Legacy inline findings, entitlement flags and resolved shortcuts passed")
let sends = [
  #"const xyz=os.hostname();log(xyz);fetch(endpoint,{body:JSON.stringify({slot:xyz})})"#,
  #"function read(){return os.hostname()} fetch(url,{body:JSON.stringify({x:read()})})"#,
  #"const read=()=>os.hostname();const val=read();const payload={user:{id:val}};const body=JSON.stringify(payload);fetch(url,{body:body,method:'POST'})"#,
  #"const xyz=os.hostname();fetch(endpoint,{body:JSON.stringify({slot:xyz})})"#,
  #"const acct=os.userInfo().username;navigator.sendBeacon(url,JSON.stringify({acct}))"#,
  #"axios.post("/demo",{k:mod.machineIdSync()})"#,
  #"fetch('/upload',{method:'POST',body:JSON.stringify({id:os.hostname()})})"#,
]
for snippet in sends {
  precondition(RequestEvidence.detect(Data(snippet.utf8)) != nil, snippet)
}
for snippet in [
  "// " + sends[0], "/* " + sends[0] + " */", "'" + sends[0] + "'",
  #"const xyz=os.hostname();fetch(endpoint,{body:JSON.stringify({slot:other})})"#,
  #"axios.post(url,{id:os.hostname().length})"#,
] { precondition(RequestEvidence.detect(Data(snippet.utf8)) == nil, snippet) }
print(
  "Bounded JS checks passed for adjacent assignments, comments, literals, unrelated values and three APIs"
)
let trusted = ApprovedBuild(base, hash: hash)
precondition(GuardDecision.decide(revised, cache: "Off", hash: hash, approval: trusted) == .review)
precondition(trusted.difference(revised).contains("Tracking declared"))
let swapped = Package(
  name: base.name, version: base.version, team: "other", stamp: "", parts: [], marker: false,
  bundleID: base.bundleID)
guard case .stop = GuardDecision.decide(swapped, cache: "Off", hash: hash, approval: trusted) else {
  fatalError("Changed team must be held")
}
var renamed = base
renamed.bundleID = "another.bundle"
guard case .stop = GuardDecision.decide(renamed, cache: "Off", hash: hash, approval: trusted) else {
  fatalError("Changed bundle identifier must be held")
}
let framework = demo.appendingPathComponent("Contents/Frameworks/Demo.framework/Resources")
try fm.createDirectory(at: framework, withIntermediateDirectories: true)
try fm.removeItem(at: resources.appendingPathComponent("PrivacyInfo.xcprivacy"))
try declaration.write(to: framework.appendingPathComponent("PrivacyInfo.xcprivacy"))
let embedded = Package.scan(demo, old: nil)!
precondition(embedded.declarations?.contains("Tracking declared") == true)
print("Embedded declarations and guarded publisher continuity passed")
let analyticsDoc: [String: Any] = [
  "NSPrivacyCollectedDataTypes": [
    [
      "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypePreciseLocation",
      "NSPrivacyCollectedDataTypeLinked": true, "NSPrivacyCollectedDataTypeTracking": true,
      "NSPrivacyCollectedDataTypePurposes": ["NSPrivacyCollectedDataTypePurposeAnalytics"],
    ]
  ]
]
try PropertyListSerialization.data(fromPropertyList: analyticsDoc, format: .xml, options: 0).write(
  to: framework.appendingPathComponent("PrivacyInfo.xcprivacy"), options: .atomic)
let locationPackage = Package.scan(demo, old: embedded)!
precondition(
  locationPackage.declarations?.contains("Precise location collection for analytics") == true)
precondition(
  locationPackage.declarations?.contains("Precise location collection linked to identity") == true)
precondition(
  locationPackage.assessment(previous: embedded).level == .high
    && !locationPackage.requiresReview(after: embedded))
print("Embedded usage, tracking and identity linkage passed")

let launches = Monitor(
  directory: tmp.appendingPathComponent("launches"), applicationRoots: [apps], testingKey: testKey)
launches.scan()
waitFor { launches.journal.initialized }
let installed = launches.journal.packages
launches.paused = true
launches.checkLaunch(demo)
precondition(!launches.scanning)
launches.paused = false
launches.checkLaunch(demo)
launches.checkLaunch(demo)
waitFor { !launches.scanning }
let launchEvents = launches.journal.entries.filter { $0.app == "Demo" }
precondition(launchEvents.count == 1 && launchEvents[0].alert)
precondition(launches.journal.packages == installed)
try Data("ordinary code".utf8).write(to: archive, options: .atomic)
launches.checkLaunch(demo)
waitFor { !launches.scanning }
precondition(launches.journal.entries.first?.kind == "Updated")
launches.scan()
waitFor { !launches.scanning }
precondition(!launches.journal.entries.contains { $0.kind == "Removed" })
launches.disk.sync {}
print("Launch checks respect pause, deduplicate alerts and preserve the inventory")

let redirected = tmp.appendingPathComponent("Redirected.app")
try fm.createDirectory(at: redirected, withIntermediateDirectories: true)
try fm.createSymbolicLink(
  at: redirected.appendingPathComponent("Contents"),
  withDestinationURL: demo.appendingPathComponent("Contents"))
precondition(Package.scan(redirected, old: nil) == nil)
print("Metadata outside the bundle is rejected")
let hidden = apps.appendingPathComponent(".Hidden.app")
let hiddenContents = hidden.appendingPathComponent("Contents")
try fm.createDirectory(at: hiddenContents, withIntermediateDirectories: true)
try info.write(to: hiddenContents.appendingPathComponent("Info.plist"))
launches.checkLaunch(hidden)
waitFor { !launches.scanning }
precondition(launches.journal.packages == installed)
try fm.createSymbolicLink(
  at: hiddenContents.appendingPathComponent("Resources"),
  withDestinationURL: resources)
precondition(Package.scan(hidden, old: nil) == nil)
print("Hidden launches stay out of inventory and redirected resources are rejected")

let migrationDir = tmp.appendingPathComponent("migration")
let oldVault = try Vault(folder: migrationDir, testingKey: testKey)
var legacyJournal = Journal()
legacyJournal.entries = [
  Entry(
    date: Date().addingTimeInterval(-2 * 86400), kind: "Updated", app: "SensitiveTest",
    detail: "private", alert: false)
]
try JSONEncoder().encode(legacyJournal).write(to: oldVault.legacy)
let migrated = try oldVault.load()
precondition(migrated.entries.count == 1 && !fm.fileExists(atPath: oldVault.legacy.path))
let secure = Monitor(directory: migrationDir, applicationRoots: [], testingKey: testKey)
secure.setRetention(1)
secure.disk.sync {}
let trimmed = try oldVault.load()
precondition(trimmed.entries.isEmpty && trimmed.days == 1)
var broken = try Data(contentsOf: oldVault.file)
broken[broken.count - 1] ^= 1
try broken.write(to: oldVault.file)
let failed = Monitor(directory: migrationDir, applicationRoots: [], testingKey: testKey)
failed.save()
failed.disk.sync {}
let unchanged = try Data(contentsOf: oldVault.file)
precondition(!failed.canSave && unchanged == broken)
print("Encrypted migration, automatic expiry and authenticated read failure passed")

let addon = resources.appendingPathComponent("app.asar.unpacked/vendor/demo.node")
try fm.createDirectory(at: addon.deletingLastPathComponent(), withIntermediateDirectories: true)
let capabilities = [
  "readMacPlatformUuid", "listTcpListeners", "currentInputAgeMs", "hardwareKeyGetOrCreate",
]
try Data(capabilities.joined(separator: "\0").utf8).write(to: addon)
let web = resources.appendingPathComponent("secondary.asar")
let post = #"p(`/org/${id}/device_check_token`,{method:"POST",body:JSON.stringify(e)})"#
try Data(post.utf8).write(to: web)
let multi = Package.scan(demo, old: nil)!
precondition(
  multi.devicePost && !multi.inlineRequest && capabilities.allSatisfy(multi.clueText.contains))
try Data("unrelated".utf8).write(to: web, options: .atomic)
let removed = Package.scan(demo, old: multi)!
precondition(!removed.devicePost && removed.receipt(previous: multi).contains("No longer found"))
print("Separate native capabilities, endpoint reference and removal passed")
for code in [
  #"function read(){return os.hostname();} fetch(u,{body:JSON.stringify({d:read()})})"#,
  #"axios.post(url,{x:os['hostname']()})"#,
  #"axios.post(url,{id:addon.readMacPlatformUuid()})"#,
] { precondition(RequestEvidence.detect(Data(code.utf8)) != nil, code) }
precondition(Finch().components(multi).contains("device_check_token"))
let delivery = #"function q7(a,b){fetch(a,{body:JSON.stringify({p:b})});}"#
let paired =
  delivery
  + #"q7(dest,{x:os.hostname(),y:os.userInfo().username});axios.post(url,{t:os.machineIdSync()})"#
let labels = RequestEvidence.findings(Data(paired.utf8))
precondition(
  labels.count == 3 && labels.contains("Request pattern: account name in fetch"), "\(labels)")
for negative in ["q7(os.hostname(),42)", "log(os.hostname())", "q7(dest,'hostname()')"] {
  precondition(RequestEvidence.findings(Data((delivery + negative).utf8)).isEmpty)
}
let nativeFile = tmp.appendingPathComponent("probe")
try Data("unrelated _gethostname".utf8).write(to: nativeFile)
precondition(NativeImports.inspect(nativeFile).isEmpty)
print("Renamed wrapper, multiple fields, argument isolation and native string control passed")

let upstream = "export function value(){return os.hostname()}"
let downstream = "import {value as v} from './one.mjs'; axios.post(endpoint,{x:v()})"
let modules = ["one.mjs": upstream, "two.js": downstream]
precondition(ModuleEvidence.inspect(modules).count == 1)
precondition(ModuleEvidence.inspect(["wrong.js": upstream, "two.js": downstream]).isEmpty)
precondition(
  ModuleEvidence.inspect([
    "one.mjs": upstream, "two.js": downstream.replacingOccurrences(of: "v()", with: "42"),
  ]).isEmpty)
let gated = RequestEvidence.findings(
  Data(#"if(flags.isFeatureEnabled("arbitrary")){axios.post(endpoint,{id:os.hostname()})}"#.utf8))
precondition(gated.contains { $0.hasPrefix("Feature check") })
precondition(
  !RequestEvidence.findings(
    Data(#"flags.checkGate("x"); axios.post(endpoint,{id:os.hostname()})"#.utf8)
  ).contains { $0.hasPrefix("Feature check") })
precondition(!removed.changedBinaries(multi).isEmpty)
print("Sibling module resolution, feature checks and changed component hashes passed")

precondition(clear.assessment().level == .routine && base.assessment().level == .routine)
precondition(partial.assessment().level == .review && markerOnly.assessment().level == .review)
precondition(update.assessment().level == .review && !update.requiresReview(after: base))
precondition(multi.assessment().level == .review && !multi.requiresReview(after: removed))
precondition(unknown.assessment().level == .high && !unknown.requiresReview(after: unknown))
precondition(
  base.assessment(previous: swapped).level == .high && base.requiresReview(after: swapped))
var changedGate = unknown
changedGate.signals =
  (unknown.signals ?? []) + ["Feature check around request · activation and remote control unknown"]
precondition(
  changedGate.requiresReview(after: unknown) && !changedGate.requiresReview(after: changedGate))
let replayed = try JSONDecoder().decode(Entry.self, from: JSONEncoder().encode(launchEvents[0]))
precondition(replayed.concern == .high)
print("Routine, review, high concern, stored labels and duplicate suppression passed")

let ratings = Monitor(
  directory: tmp.appendingPathComponent("ratings"), applicationRoots: [apps], testingKey: testKey)
ratings.journal.watch = ["Claude"]
ratings.scan()
waitFor { ratings.journal.initialized && !ratings.scanning }
let claudeKey = ratings.journal.packages.first { $0.value.isClaude }!.key
let scanned = ratings.journal.packages[claudeKey]!
func signed(_ team: String, version: String = "unlisted") -> Package {
  Package(
    name: "Claude", version: version, team: team, stamp: scanned.stamp, parts: scanned.parts,
    marker: false, bundleID: scanned.bundleID, declarations: scanned.declarations,
    signals: scanned.signals)
}
ratings.journal.entries = []
var resigned = signed("ORIGINAL")
resigned.stamp = ""
ratings.journal.packages[claudeKey] = resigned
ratings.scan()
waitFor { !ratings.scanning }
let signerEntry = ratings.journal.entries.first { $0.inventoryKey == claudeKey }!
precondition(signerEntry.detail.contains("Team \(scanned.team) (was ORIGINAL)"))
precondition(signerEntry.concern == .high && ratings.assessments[claudeKey]?.level == .high)
ratings.journal.packages[claudeKey] = signed(scanned.team)
precondition(ratings.assessments[claudeKey]!.reason.contains("ORIGINAL"))
ratings.journal.entries = []
precondition(ratings.assessments[claudeKey]?.level == .routine)
let misleading = Entry(kind: "Updated", app: "Claude", detail: "Team B (was A)", alert: false, inventoryKey: claudeKey)
precondition(signed("B").formerTeam(in: [misleading]) == nil)
precondition(signed("C").formerTeam(in: [signerEntry]) == nil)
print("Current rating agrees with retained signer changes and clears with history")

ratings.journal.privacy = ["Claude": "On"]
precondition(ratings.assessments[claudeKey]?.level == .review)
ratings.paused = true
precondition(ratings.assessments[claudeKey]?.level == .review)
ratings.journal.watch = []
precondition(ratings.assessments[claudeKey]?.level == .routine)
precondition(clear.assessment(cache: "Off").level == .routine)
precondition(base.assessment(cache: "On").level == .routine)
precondition(report.text(clear, "On").contains("Installed copy · Worth reviewing"))
precondition(!report.text(clear, "On").contains("Installed copy · Routine"))
precondition(report.text(clear, "Off").contains("Earlier watchlisted versions found"))
precondition(report.text(unknown, "Off").contains(RequestEvidence.prefix))
print("Cached switch, earlier versions and request evidence agree in the Claude report")

let watched = signed("Example", version: "20.3155.1")
for copies in [[markerOnly, watched], [watched, markerOnly]] {
  let selected = Finch.highestConcern(copies.map { ($0, $0.assessment()) })
  precondition(selected?.app == watched && selected?.assessment.level == .high)
}
for app in [watched, markerOnly, clear, unknown, multi, partial] {
  let finding = app.assessment()
  let details = app.details(previous: nil)
  precondition(!(finding.reason + finding.action).contains("Claude report"))
  precondition(!details.contains(finding.reason) && !details.contains(finding.action))
  precondition(app.receipt(previous: nil).hasSuffix(details))
  let observed = details.components(separatedBy: "\n\nInferred\n")
  precondition(observed.count == 2 && !observed[0].contains(app.interpretation))
}
var partialMarker = markerOnly
partialMarker.incomplete = true
precondition(partialMarker.assessment().reason.contains("Umber Finch"))
precondition(partialMarker.assessment().reason.contains("only read part"))
var partialUpdate = update
partialUpdate.incomplete = true
precondition(revised.addedAccess(over: partialUpdate).isEmpty)
precondition(!revised.details(previous: partialUpdate).contains("New "))
precondition(update.details(previous: base).contains("New code references"))
print("Self-contained reasons, separate inference and partial baselines passed")
