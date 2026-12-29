import CryptoKit
import SwiftUI

struct Sender: Identifiable {
  let id: String
  var sent: Int64 = 0, received: Int64 = 0
  var latest: Date?, names = Set<String>()
  var active: [Flow] = []
  var icon: NSImage?
  var volume = Volume()
  var localSent: Int64 = 0
  var inventoryKeys = Set<String>()
  var missingPath = false
  var comparison: String {
    if let median = volume.typical {
      return
        "\(bytes(volume.recent)) in the last minute. The usual active minute is about \(bytes(median))."
    }
    return "Not enough activity to compare yet. Five earlier active minutes are needed."
  }
}

extension Monitor {
  func groupTraffic(_ flows: [Flow], previous: [String: Flow], primed: Bool) {
    var rows = senders
    for key in rows.keys { rows[key]?.active = [] }
    var visible = Set<String>()
    for f in flows where visible.insert(f.id).inserted {
      let process = "\(f.pid) \(f.name)"
      if identities[process] == nil {
        var path = [CChar](repeating: 0, count: 4096)
        var name = f.name.trimmingCharacters(in: .whitespaces)
        var icon: NSImage?
        var pathKey: String?
        if watchLocalPrivacy && proc_pidpath(Int32(clamping: f.pid), &path, 4096) > 0 {
          let full = String(cString: path)
          if let r = full.range(of: ".app/") {
            let bundle = String(full[..<r.upperBound].dropLast())
            pathKey = alias(bundle, key: SymmetricKey(data: journal.salt))
            name = URL(fileURLWithPath: bundle).deletingPathExtension().lastPathComponent
            icon = rows[name]?.icon ?? NSWorkspace.shared.icon(forFile: bundle)
          }
        }
        if name == "claude" { name = "Claude Code" }
        if name == "codex" { name = "Codex CLI" }
        if name.hasSuffix(" Helper") { name = String(name.dropLast(7)) }
        identities[process] = (name, icon, pathKey)
      }
      guard let (title, icon, pathKey) = identities[process] else { continue }
      var row = rows[title] ?? Sender(id: title)
      if let pathKey { row.inventoryKeys.insert(pathKey) } else { row.missingPath = true }
      row.names.insert(f.name)
      row.icon = icon ?? row.icon
      row.active.append(f)
      if primed {
        let delta = max(0, f.sent - (previous[f.id]?.sent ?? 0))
        row.sent += delta
        if f.privateAddress { row.localSent += delta }
        row.received += max(0, f.received - (previous[f.id]?.received ?? 0))
        if delta > 0 { row.latest = sampleTime }
      }
      rows[title] = row
    }
    let living = Set(flows.map { "\($0.pid) \($0.name)" })
    identities = identities.filter { living.contains($0.key) }
    rows = rows.filter { !$0.value.active.isEmpty || $0.value.sent > 0 || $0.value.received > 0 }
    if rows.count > 256 {
      for r in rows.values.filter({ $0.active.isEmpty }).sorted(by: { $0.sent < $1.sent }).prefix(
        rows.count - 256)
      { rows.removeValue(forKey: r.id) }
    }
    for id in rows.keys {
      let delta = rows[id]!.sent - (senders[id]?.sent ?? 0)
      rows[id]?.volume.record(delta, at: sampleTime ?? Date())
    }
    senders = rows
  }
}

extension Entry {
  var context: String? {
    switch kind {
    case "Telemetry clues":
      return
        "A device or activity reference and event code coexist. This does not prove a link or transmission."
    case "New access":
      return
        "The app added a privacy declaration. This does not mean access was granted. Check System Settings → Privacy & Security."
    case "Volume spike":
      return
        "This app sent at least four times its typical volume. File uploads and sync can explain a spike. Canary cannot determine the content."
    case "New peer":
      return
        "First time Canary saw this process use this address and port. Apps often change servers. This alone doesn’t identify tracking."
    case "Large upload":
      return
        "The amount sent on one connection exceeded your alert threshold. Check whether you were uploading or syncing files."
    case "Finch marker":
      return
        "A matching name was found inside the app. It doesn’t tell us whether the component ran."
    case "Signer changed":
      return
        "The signing team differs from the previous scan. Verify the update source before using this app."
    case "Device check":
      return "This is Claude’s saved setting. It can’t confirm whether a check ran."
    case "Installed":
      return
        "Canary noticed this app in an Applications folder. That doesn’t mean the app was opened."
    default: return nil
    }
  }
  var summary: String {
    switch kind {
    case "Telemetry clues": return "\(app) contains possible telemetry code"
    case "New access": return "\(app) added a privacy declaration"
    case "Volume spike": return "\(app) sent more than usual"
    case "New peer": return "\(app) connected to a new address"
    case "Transfer": return "\(app) exchanged data"
    case "Large upload":
      return "\(app) sent \(detail.components(separatedBy:" sent").first ?? "a large amount")"
    case "Installed": return "\(app) appeared in Applications"
    case "Updated": return "\(app) was updated"
    case "Removed": return "\(app) left Applications"
    case "Signer changed": return "\(app)’s signing team changed"
    case "Affected build": return "Claude Desktop matches the Umber Finch watchlist"
    case "Finch marker": return "Found the name Umber Finch in \(app)"
    case "Privacy settings": return "Claude Code privacy settings checked"
    case "Device check":
      return
        "Claude’s cached device check is \(detail.components(separatedBy:" · ").dropFirst().first?.lowercased() ?? "unknown")"
    default: return "Canary checked your installed apps"
    }
  }
}

struct Overview: View {
  @ObservedObject var m: Monitor
  @Binding var query: String
  @Binding var focus: String?
  var review: (String) -> Void = { _ in }
  @State var watched = false
  @State var showIdle = false
  @State var info = false
  var rows: [Sender] {
    m.senders.values.filter { row in
      (!watched || row.names.contains(where: m.watches))
        && (query.isEmpty || row.id.localizedCaseInsensitiveContains(query)
          || row.names.contains { $0.localizedCaseInsensitiveContains(query) })
    }.sorted {
      if $0.volume.high != $1.volume.high { return $0.volume.high }
      if $0.volume.recent != $1.volume.recent { return $0.volume.recent > $1.volume.recent }
      return $0.sent == $1.sent
        ? $0.id.localizedCaseInsensitiveCompare($1.id) == .orderedAscending : $0.sent > $1.sent
    }
  }
  var flagged: (key: String, app: Package, assessment: Assessment)? {
    let cacheOn = m.claudeCache == "On"
    let found = m.assessments.compactMap {
      key, assessment -> (key: String, app: Package, assessment: Assessment)? in
      guard let app = m.journal.packages[key],
        assessment.level == .high || app.marker || (app.isClaude && cacheOn)
      else { return nil }
      return (key, app, assessment)
    }
    return found.min {
      let left = $0.assessment.level.displayRank
      let right = $1.assessment.level.displayRank
      return left == right ? $0.app.name < $1.app.name : left > right
    }
  }
  var body: some View {
    let recent = m.senders.values.reduce(Int64(0)) { $0 + $1.volume.recent }
    let spikes = m.senders.values.filter { $0.volume.high }.sorted {
      $0.volume.recent > $1.volume.recent
    }
    let learning = m.senders.values.contains { $0.volume.recent > 0 && $0.volume.typical == nil }
    let all = rows
    let idle = all.filter { $0.sent == 0 }.count
    let filtered =
      showIdle || !query.isEmpty || watched || idle == all.count ? all : all.filter { $0.sent > 0 }
    VStack(alignment: .leading, spacing: 14) {
      HStack(alignment: .bottom, spacing: 36) {
        VStack(alignment: .leading, spacing: 6) {
          HStack(spacing: 5) {
            Text("Sent in the last minute").foregroundStyle(subtle)
            Button {
              info.toggle()
            } label: {
              Image(systemName: "info.circle").foregroundStyle(subtle)
            }.buttonStyle(.plain)
              .accessibilityLabel("What counts as sent?").popover(isPresented: $info) {
                VStack(alignment: .leading, spacing: 12) {
                  Text("What counts as sent?").font(.headline)
                  Text(
                    "Everything sent over sampled connections counts, including requests to load a page, connection checks, file sync and uploads. Some addresses may be on your local network."
                  )
                  Text(
                    "An app can send data while idle. The size alone cannot tell you whether it shared personal information."
                  )
                  Text(
                    "After five active minutes, Canary compares the last minute with the median of up to 30 earlier active minutes. It flags at least 256 KiB and four times the median. Gaps over 45 seconds restart learning."
                  )
                  Text("Monitoring only. Canary can’t read encrypted content or stop a request.")
                    .fontWeight(.medium)
                }.padding(20).frame(width: 350).fixedSize(horizontal: false, vertical: true)
              }
          }
          Text(m.paused ? "Paused" : m.status == "Live" ? bytes(recent) : m.status).font(
            .system(size: 44, weight: .semibold)
          ).tracking(-1.6).monospacedDigit()
          Text("\(bytes(m.up)) in total since \(m.began.formatted(date:.omitted,time:.shortened))")
            .note()
        }.frame(minWidth: 180, alignment: .leading)
        if !m.paused && m.history.count > 1 {
          TrafficChart(history: m.history).help(
            "Bytes sent at each check. Sampling intervals vary.")
        } else {
          Spacer()
        }
      }.padding(.top, 3)
      if let (key, risk, assessment) = flagged {
        Button {
          query = ""
          if risk.isClaude {
            m.page = "Claude report"
          } else {
            review(key)
          }
        } label: {
          HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
              HStack(spacing: 10) {
                Text(risk.name + " " + risk.version).fontWeight(.semibold)
                ConcernLabel(level: assessment.level)
              }
              Text(assessment.reason).note().multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            ReviewPill()
          }.padding(.horizontal, 20).padding(.vertical, 15).card()
        }.buttonStyle(.plain).help(assessment.action)
      } else if let top = spikes.first, !m.paused, m.status == "Live" {
        Button {
          focus = top.id
        } label: {
          HStack(spacing: 14) {
            Circle().fill(warning).frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 3) {
              Text("\(top.id) sent more than usual").fontWeight(.semibold)
              Text(top.comparison).note()
            }
            Spacer()
            ReviewPill()
          }.padding(.horizontal, 20).padding(.vertical, 15).card()
        }.buttonStyle(.plain)
      } else {
        HStack(spacing: 8) {
          Text(
            m.paused
              ? "Monitoring paused"
              : m.status != "Live"
                ? "Waiting for a network sample"
                : learning
                  ? "Learning each app’s usual activity. Five active minutes are needed."
                  : "No large spikes detected in the last minute."
          ).note()
          Spacer()
        }
      }
      HStack {
        Text("Sent by app").font(.system(size: 20, weight: .semibold)).tracking(-0.5)
        Spacer()
        SearchBox(query: $query)
        Segments(
          label: "Show", selection: $watched, options: [(false, "All"), (true, "Watched")])
      }
      VStack(spacing: 0) {
        HStack(spacing: 12) {
          Text("App or service").frame(maxWidth: .infinity, alignment: .leading)
          Text("Last minute").frame(width: 90, alignment: .trailing)
          Text("Compared to usual").frame(width: 126, alignment: .leading).padding(.leading, 12)
          Text("Since launch").frame(width: 88, alignment: .trailing)
          RowHint().hidden()
        }.note().padding(.horizontal, 16).frame(height: 34)
        Rule()
        ScrollView {
          LazyVStack(spacing: 0) {
            if filtered.isEmpty {
              EmptyNote(
                icon: "network",
                text: m.paused
                  ? "Monitoring is paused"
                  : m.status == "Sampling" ? "Checking connections…" : "No matching apps")
            }
            ForEach(filtered) { row in
              Button {
                focus = row.id
              } label: {
                HStack(spacing: 12) {
                  AppMark(icon: row.icon, name: row.id, size: 24)
                  Text(row.id).fontWeight(.medium).lineLimit(1).frame(
                    maxWidth: .infinity, alignment: .leading)
                  Text(m.paused ? "—" : bytes(row.volume.recent)).monospacedDigit().frame(
                    width: 90, alignment: .trailing)
                  Text(m.paused ? "Paused" : row.volume.label).font(.system(size: 12))
                    .foregroundStyle(row.volume.high ? warning : subtle)
                    .frame(width: 126, alignment: .leading).padding(.leading, 12).help(
                      row.comparison)
                  Text(bytes(row.sent)).monospacedDigit().frame(width: 88, alignment: .trailing)
                  RowHint()
                }.padding(.horizontal, 16).frame(height: 40)
              }.buttonStyle(RowStyle())
              Rule().padding(.leading, 52)
            }
          }
          if idle > 0 && idle < all.count && query.isEmpty && !watched {
            Button(
              showIdle
                ? "Hide apps with no observed uploads"
                : "Show \(idle) more with no observed uploads"
            ) { showIdle.toggle() }.buttonStyle(ActionStyle()).padding(14)
          }
        }
      }.card()
      HStack {
        Text(
          m.paused
            ? "Monitoring paused"
            : "Estimates include background requests. Canary can’t read or block traffic."
        ).note().fixedSize(horizontal: false, vertical: true)
        Spacer()
        if let sampled = m.sampleTime, !m.paused, m.status == "Live" {
          Text("Checked " + sampled.formatted(date: .omitted, time: .standard)).note()
            .monospacedDigit()
        }
      }
    }
  }
}
struct ReviewPill: View {
  var body: some View {
    Text("Review").font(.system(size: 12, weight: .medium)).padding(.horizontal, 16)
      .frame(height: 34).background(Color.primary.opacity(0.1), in: Capsule())
  }
}
struct AppMark: View {
  let icon: NSImage?, name: String
  let size: CGFloat
  var fallback = "gearshape.fill"
  var body: some View {
    Group {
      if let icon {
        Image(nsImage: icon).resizable().scaledToFit()
      } else {
        Image(
          systemName: name.contains("Code") || name.contains("CLI")
            ? "terminal.fill" : fallback
        ).font(.system(size: size * 0.68)).foregroundStyle(subtle)
      }
    }.frame(width: size, height: size).accessibilityHidden(true)
  }
}
struct AppReview: View {
  @ObservedObject var m: Monitor
  let row: Sender
  @Binding var picked: Flow?
  let history: () -> Void
  @AppStorage("volumeAlerts") var volumeAlerts = false
  @AppStorage("addressAlerts") var newAddressAlerts = false
  var recent: [Entry] {
    Array(
      m.journal.entries.lazy.filter {
        ($0.app == row.id || row.names.contains($0.app)) && $0.kind != "Transfer"
      }.prefix(4))
  }
  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        HStack(alignment: .bottom, spacing: 28) {
          VStack(alignment: .leading, spacing: 5) {
            Text("Sent in the last minute").note()
            Text(m.paused ? "Paused" : bytes(row.volume.recent)).font(
              .system(size: 44, weight: .semibold)
            ).tracking(-1.6).monospacedDigit()
          }
          Spacer()
          summary("Sent since launch", bytes(row.sent))
          summary("Received", bytes(row.received))
          summary("Addresses now", String(Set(row.active.map(\.peer)).count))
        }
        VStack(alignment: .leading, spacing: 6) {
          Text(m.paused ? "Monitoring paused" : row.volume.label).fontWeight(.semibold)
            .foregroundStyle(row.volume.high && !m.paused ? warning : Color.primary)
          Text(row.comparison).fixedSize(horizontal: false, vertical: true)
          Text(
            row.volume.high
              ? "A file upload or sync can cause a spike. Check what you were doing at the time."
              : "Requests and background checks count too. Traffic size cannot identify the contents."
          ).note().fixedSize(horizontal: false, vertical: true)
          if row.localSent > 0 {
            Text(
              bytes(row.localSent)
                + " sent to private or shared addresses. VPNs and proxies can forward these requests."
            ).note()
          }
        }.frame(maxWidth: .infinity, alignment: .leading).padding(20).card()
        let packages = m.journal.packages.filter {
          $0.value.name == row.id
            && (!m.watchLocalPrivacy
              || (row.inventoryKeys.count == 1 && row.inventoryKeys.contains($0.key)))
        }
        if packages.count == 1, let (key, package) = packages.first {
          HStack {
            Text("Installed version").fontWeight(.medium)
            Text(package.version).foregroundStyle(subtle)
            Spacer()
            if let assessment = m.assessments[key] {
              ConcernLabel(level: assessment.level).help(assessment.reason)
            }
          }
          if let timeline = ChangeWindow(events: m.journal.entries, inventoryKey: key) {
            VStack(alignment: .leading, spacing: 10) {
              Text("Since the last app change").font(.headline)
              ChangeFacts(detail: timeline.change.detail)
              Text(timeline.summary).fontWeight(.medium)
              Text(
                "Observed after "
                  + timeline.change.date.formatted(date: .abbreviated, time: .shortened)
                  + ". Timing alone can’t link traffic to a change."
              ).note()
            }.padding(20).frame(maxWidth: .infinity, alignment: .leading).card()
          }
        }
        if row.id == "Claude" {
          Button {
            m.page = "Claude report"
          } label: {
            Text("Check Claude versions and blocking steps")
          }.buttonStyle(ActionStyle())
        }
        HStack {
          Text("Recent activity").font(.headline)
          Spacer()
          Button("Open in History", action: history).buttonStyle(ActionStyle())
        }
        if recent.isEmpty { Text("No matching events in retained history.").note() }
        ForEach(recent) { e in
          let alert = e.needsAttention(includeNewAddresses: newAddressAlerts, volume: volumeAlerts)
          HStack(spacing: 10) {
            Circle().fill(e.concern?.color ?? (alert ? warning : subtle)).frame(width: 8, height: 8)
              .opacity(alert || (e.concern ?? .routine) != .routine ? 1 : 0.5)
              .accessibilityLabel(alert ? "Alert" : "Event")
            Text(e.summary).lineLimit(2)
            Spacer()
            if let level = e.concern { ConcernLabel(level: level) }
            Text(e.date.formatted(date: .abbreviated, time: .shortened)).note()
          }
        }
        Rule()
        HStack {
          Text("Connections").font(.headline)
          Spacer()
          Toggle("Mask IPs", isOn: $m.masked).toggleStyle(.switch).controlSize(.small)
        }
        if row.active.isEmpty { Text("No connections observed on the latest check.").note() }
        ForEach(row.active) { f in
          Button {
            picked = f
          } label: {
            HStack {
              Text(f.name).lineLimit(1)
              Spacer()
              Text(m.masked ? m.maskedPeer(f) : f.peer)
              Text(f.port).frame(width: 54)
              RowHint()
            }.frame(height: 36)
          }.buttonStyle(RowStyle())
        }
      }.padding(.bottom, 12)
    }
  }
  func summary(_ name: String, _ value: String) -> some View {
    VStack(alignment: .trailing, spacing: 5) {
      Text(name).note()
      Text(value).fontWeight(.medium).monospacedDigit()
    }
  }
}
