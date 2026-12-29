import Foundation
import SwiftUI

struct LaunchRecord: Hashable {
  let time: String, version: String
  var affected: Bool { Finch.builds.contains(version) }
  var display: String { String(time.prefix(16)) }
}
struct Finch {
  typealias Copy = (app: Package, assessment: Assessment)

  static func highestConcern(_ copies: [Copy]) -> Copy? {
    copies.max { lhs, rhs in
      let left = lhs.assessment.level.displayRank
      let right = rhs.assessment.level.displayRank
      if left != right { return left < right }
      if lhs.app.watchedBuild != rhs.app.watchedBuild { return rhs.app.watchedBuild }
      return lhs.app.stamp < rhs.app.stamp
    }
  }

  static let builds: Set<String> = ["19.39161.7", "20.3155.1"]
  static let research =
    "https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/claude-desktop-risk-control.md"
  static let release = "https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/README.en.md"
  static let mac = "https://xenospectrum.com/en/claude-desktop-device-check-test/"
  static let lulu = "https://objective-see.org/products/lulu.html"
  static let update = try! NSRegularExpression(
    pattern:
      #"(?m)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[info\] \[updater\] Version changed since last launch: [0-9.]+ → ([0-9]+\.[0-9]+\.[0-9]+)\r?$"#
  )
  var launches = [LaunchRecord]()
  var files = 0, skipped = 0, mentions = 0
  var date = Date()
  var relevant: [LaunchRecord] { launches.filter(\.affected) }
  mutating func parse(_ data: Data) {
    files += 1
    let text = String(decoding: data, as: UTF8.self)
    let ns = text as NSString
    for hit in Self.update.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
      let event = LaunchRecord(
        time: ns.substring(with: hit.range(at: 1)), version: ns.substring(with: hit.range(at: 2)))
      if !launches.contains(event) { launches.append(event) }
    }
    if data.range(of: Data("device_check_token".utf8)) != nil { mentions += 1 }
  }
  static func scan(folder: URL) -> Finch {
    var report = Finch()
    for i in 0..<10 {
      let file = folder.appendingPathComponent(i == 0 ? "main.log" : "main\(i).log")
      guard FileManager.default.fileExists(atPath: file.path) else { continue }
      autoreleasepool {
        guard
          let meta = try? file.resourceValues(forKeys: [
            .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey,
          ]), meta.isRegularFile == true, meta.isSymbolicLink == false,
          (meta.fileSize ?? Int.max) <= 16 * 1024 * 1024,
          let data = try? Data(contentsOf: file, options: .mappedIfSafe)
        else {
          report.skipped += 1
          return
        }
        report.parse(data)
      }
    }
    report.launches.sort { $0.time < $1.time }
    return report
  }
  static var local: Finch {
    scan(
      folder: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
        "Library/Logs/Claude"))
  }
  var timeline: [String] {
    launches.enumerated().compactMap { i, e in
      guard e.affected else { return nil }
      let end =
        launches.indices.contains(i + 1)
        ? " to " + launches[i + 1].display : ", next launch unknown"
      return "\(e.version)    \(e.display)\(end)"
    }
  }
  var trace: String {
    if files == 0 { return "No readable Claude updater logs. Earlier activity is unknown." }
    return mentions > 0
      ? "Endpoint text appeared in \(mentions) log files. Other checks share this endpoint. A match cannot identify a device report."
      : "No device-check endpoint found in \(files) readable logs. Requests can go unlogged."
  }
  static var targets: [URL] {
    let fm = FileManager.default
    return [
      URL(fileURLWithPath: "/Applications"),
      fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications"),
    ].flatMap { root -> [URL] in
      let app = root.appendingPathComponent("Claude.app")
      let folder = app.appendingPathComponent("Contents/Frameworks")
      let helpers =
        ((try? fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []).filter {
          $0.pathExtension == "app" && $0.lastPathComponent.hasPrefix("Claude Helper")
        }.sorted { $0.path < $1.path }
      return ([app] + helpers).compactMap { Bundle(url: $0)?.executableURL }.filter {
        fm.isExecutableFile(atPath: $0.path)
      }
    }
  }
  static let steps = [
    "Save your work. Quit Claude Desktop and its helpers before making rules. Stop any Claude Code sessions you also want offline.",
    "Install LuLu from Objective-See. Approve its system extension and network filter in macOS. Leave “Allow Installed Programs” off if you want existing apps to prompt.",
    "Open LuLu → Rules → Show. Review existing allow rules for Claude and its helpers. Remove conflicting allows only for the verified Claude processes. In All or User, choose Add Rule. Browse to each Claude executable, select all addresses and ports, then Block → Add.",
    "Disable Passive mode so unknown connections prompt. With filtering active, relaunch Claude. Block any new Claude or helper prompts for all destinations. Choose a persistent rule. Claude Code runs separately and may need its own rule.",
    "Verify the blocks in LuLu and try a fresh online action with no sensitive input. It should fail. If it succeeds, quit the app and check for other allowed helpers.",
  ]
  static let impact =
    "A full block stops online chats, sync and possibly updates. Blocking one IP can miss other servers. Canary cannot enforce or verify firewall rules."
  var history: String {
    if !relevant.isEmpty { return "Earlier watchlisted versions found" }
    return files == 0 ? "Earlier versions unknown" : "No listed version found in these logs"
  }
  func components(_ p: Package?) -> String {
    guard let p, let signals = p.signals, p.stamp.hasPrefix(Package.scanPrefix) else {
      return "No current component scan."
    }
    let relevant = signals.filter {
      $0.contains(".node ·") || $0.contains("device_check_token")
        || $0.contains("switch identifier") || $0.hasPrefix(RequestEvidence.prefix)
        || $0.hasPrefix(ModuleEvidence.prefix) || $0.hasPrefix("Feature check around request")
        || $0 == Package.inlineLabel
    }
    let summary =
      relevant.isEmpty
      ? "No selected binding, endpoint or request references found."
      : relevant.joined(separator: "\n")
    return (p.incomplete == true ? "Partial scan. " : "") + summary
  }
  func text(_ p: Package?, _ flag: String, assessment: Assessment? = nil) -> String {
    let list =
      timeline.isEmpty ? "No matching launch records available." : timeline.joined(separator: "\n")
    let concern =
      (assessment ?? p?.assessment(cache: flag)).map {
        "Installed copy · \($0.level.rawValue)\n\($0.reason)\n\($0.action)"
      } ?? "No installed copy of Claude found."
    return """
      Canary · Claude Desktop · Umber Finch
      Checked \(date.formatted(date:.long,time:.standard))

      \(concern)
      \(history)

      Observed on this Mac
      Last inventory    \(p?.version ?? "Unavailable")
      Signing team    \(p?.team ?? "Unavailable")
      Name marker    \(p.map{$0.marker ? "Matched":"No match recorded"} ?? "Unknown")
      Cached switch    \(flag) · current cache cannot establish a past setting

      Installed code references
      \(components(p))

      Launch history · local time
      \(list)
      Each end time is the next recorded version change, not continuous use.
      \(trace) Skipped files · \(skipped)
      Only 19.39161.7 and 20.3155.1 are on this Mac watchlist. Other builds are unclassified.
      Version 20.3155.2 was reported to remove the component.

      Not established
      Device inspection and upload are both unconfirmed. A native capability and a request in a separate archive do not establish which fields were sent.
      Published research describes device identifiers, proxy settings and counts of interactions. The full Windows field list is not established for macOS. No specific fields are confirmed sent from this Mac.
      Traffic totals cannot identify an encrypted report. To investigate further, ask Anthropic whether your account received a device check during these dates, what was received and what is retained.

      How to block future connections
      \(Self.steps.enumerated().map{"\($0.offset+1). \($0.element)"}.joined(separator:"\n"))
      \(Self.impact)

      Programs found on this Mac
      \(Self.targets.map{$0.path.replacingOccurrences(of:FileManager.default.homeDirectoryForCurrentUser.path+"/",with:"~/")}.joined(separator:"\n"))
      Other tools, including the Claude Code CLI, can connect independently.

      Sources
      Claude Desktop updater logs and local inventory
      \(Self.research)
      \(Self.mac)
      \(Self.release)
      \(Self.lulu)
      """
  }
}

struct ReportView: View {
  @ObservedObject var m: Monitor
  @State var result: Finch?
  @State var block = false
  @State var savingError = ""
  @State var loading = false
  @State var paths = [URL]()
  @State var copied: URL?
  init(m: Monitor) {
    self.m = m
    #if CANARY_PREVIEW
      if !m.watchLocalPrivacy {
        _result = State(
          initialValue: Finch(
            launches: [
              LaunchRecord(time: "2026-12-24 20:47:49", version: "20.3155.1"),
              LaunchRecord(time: "2026-12-28 06:05:01", version: "20.3155.2"),
            ], files: 5))
      }
    #endif
  }
  var installed: Finch.Copy? {
    Finch.highestConcern(m.assessments.compactMap { key, assessment in
      m.journal.packages[key].flatMap { $0.isClaude ? ($0, assessment) : nil }
    })
  }
  func refresh() {
    guard !loading else { return }
    loading = true
    if !m.paused {
      m.scan()
      m.inspectPrivacy()
    }
    DispatchQueue.global(qos: .utility).async {
      let r = Finch.local
      let targets = Finch.targets
      DispatchQueue.main.async {
        result = r
        paths = targets
        loading = false
      }
    }
  }
  func save(_ r: Finch) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Canary-Claude-report.txt"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let installed = installed
      try r.text(installed?.app, m.claudeCache, assessment: installed?.assessment).write(
        to: url, atomically: true, encoding: .utf8)
      savingError = ""
    } catch { savingError = "Couldn’t save the report. Choose another location." }
  }
  func fact(_ name: String, _ value: String, _ annotation: String) -> some View {
    HStack(alignment: .top, spacing: 14) {
      Text(name).foregroundStyle(subtle).frame(width: 135, alignment: .leading)
      VStack(alignment: .leading, spacing: 4) {
        Text(value).fontWeight(.medium)
        Text(annotation).note().fixedSize(horizontal: false, vertical: true)
      }
      Spacer(minLength: 0)
    }.padding(.horizontal, 20).padding(.vertical, 14)
  }
  var body: some View {
    let installed = installed
    let current = installed?.app
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Segments(
          label: "View", selection: $block, options: [(false, "Findings"), (true, "How to block")])
        Spacer()
        Button(loading ? "Checking…" : "Check again") { refresh() }.disabled(loading)
        Button("Save report…") { if let result { save(result) } }.disabled(result == nil || loading)
      }.buttonStyle(ActionStyle())
      if !savingError.isEmpty { Text(savingError).foregroundStyle(warning) }
      ScrollView {
        VStack(alignment: .leading, spacing: 16) {
          if block {
            Text("Stop Claude from going online").font(.title3.bold())
            Text(
              "Canary monitors connections. A separate outbound firewall can block them before data leaves."
            ).foregroundStyle(subtle)
            VStack(spacing: 0) {
              ForEach(Finch.steps.indices, id: \.self) { i in
                if i > 0 { Rule() }
                HStack(alignment: .top, spacing: 12) {
                  Text(String(i + 1)).fontWeight(.bold).frame(width: 22, height: 22).background(
                    Color.primary.opacity(0.06), in: Circle())
                  Text(Finch.steps[i]).lineSpacing(3).fixedSize(horizontal: false, vertical: true)
                  Spacer(minLength: 0)
                }.padding(.horizontal, 20).padding(.vertical, 14)
              }
            }.card()
            if !paths.isEmpty {
              Text("Programs found on this Mac").font(.headline)
              Text(
                "Check each path in LuLu. This list covers the app and its bundled Electron helpers. Other tools can connect independently."
              ).note()
              ForEach(paths, id: \.self) { path in
                HStack {
                  Text(path.lastPathComponent).lineLimit(1).help(path.path)
                  Spacer()
                  Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([path])
                  }
                  Button(copied == path ? "Copied" : "Copy path") {
                    let p = NSPasteboard.general
                    p.clearContents()
                    if p.setString(path.path, forType: .string) { copied = path }
                  }
                }.buttonStyle(ActionStyle())
              }
            }
            Link("Open official LuLu guide", destination: URL(string: Finch.lulu)!).buttonStyle(
              ActionStyle())
            Text(Finch.impact).note()
          } else if let r = result {
            VStack(alignment: .leading, spacing: 5) {
              if let installed {
                ConcernSummary(assessment: installed.assessment)
              } else {
                Text("No installed copy of Claude in the last scan.")
                  .font(.system(size: 15, weight: .semibold))
              }
              if installed == nil || !r.relevant.isEmpty { Text(r.history + ".").note() }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(20).card()
            Text("What Canary found").font(.headline).accessibilityAddTraits(.isHeader)
            VStack(spacing: 0) {
              fact(
                "Installed version", current?.version ?? "Unavailable",
                current?.version == "20.3155.2"
                  ? "Researchers report that this release removed Umber Finch."
                  : "Based on the last application scan. Unlisted versions remain unclassified.")
              Rule()
              fact(
                "Component",
                current.map { $0.marker ? "Name detected" : "No name match recorded" } ?? "Unknown",
                "A filename or archive string can indicate presence. It cannot prove execution.")
              Rule()
              fact(
                "Cached switch", m.claudeCache,
                "The last local setting does not tell us whether the check was enabled earlier.")
              Rule()
              fact(
                "Code references",
                current?.inlineRequest == true
                  ? "Device or account data in a request"
                  : current?.devicePost == true
                    ? "Device-check POST found" : "Installed components",
                r.components(current))
              Rule()
              fact(
                "Data sent", "Unknown",
                "The fields in a request cannot be inferred from separate native functions. "
                  + r.trace)
            }.card()
            Text("Watchlisted versions in updater logs").font(.headline)
            if r.timeline.isEmpty {
              Text("No matching launch records available.").foregroundStyle(subtle)
            }
            ForEach(r.timeline, id: \.self) { line in
              Text(line).monospacedDigit().textSelection(.enabled)
            }
            Text(
              "Local times end at the next recorded version change. Only builds 19.39161.7 and 20.3155.1 are checked. \(r.files) logs read · \(r.skipped) skipped."
            ).note()
            Text("What might have been collected?").font(.headline)
            Text(
              "Researchers describe device identifiers, proxy settings and interaction counts. The full macOS field list is unknown. To confirm receipt, ask Anthropic for device-check records for the dates above."
            ).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
              Link("Technical analysis", destination: URL(string: Finch.research)!)
              Link("macOS findings", destination: URL(string: Finch.mac)!)
              Link("Removal report", destination: URL(string: Finch.release)!)
            }.buttonStyle(ActionStyle())
          } else {
            ProgressView().frame(maxWidth: .infinity)
          }
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.bottom, 16)
      }
    }.onAppear { if result == nil { refresh() } }
  }
}
