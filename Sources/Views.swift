import CryptoKit
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers
import UserNotifications

// MARK: Design tokens

func adaptive(_ light: Int, _ dark: Int) -> Color {
  Color(
    nsColor: NSColor(name: nil) { look in
      let hex = look.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
      return NSColor(
        srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255,
        blue: CGFloat(hex & 255) / 255, alpha: 1)
    })
}
let gold = adaptive(0xC98A00, 0xFFCC3D)
let warning = adaptive(0xB54708, 0xFF9F43)
let danger = adaptive(0xC0261C, 0xFF6B5E)
let traffic = adaptive(0x7F9FD6, 0x6F95D6)
let canvas = adaptive(0xFFFFFF, 0x161616)
let surface = adaptive(0xF5F5F3, 0x232323)
let subtle = adaptive(0x666663, 0xA6A6A3)
let hairline = Color.primary.opacity(0.08)

func bytes(_ n: Int64) -> String {
  n == 0 ? "0 B" : ByteCountFormatter.string(fromByteCount: n, countStyle: .file)
}

extension View {
  func card() -> some View {
    background(surface).clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
  }
  func note() -> some View { font(.system(size: 12)).foregroundStyle(subtle) }
}
struct Rule: View {
  var body: some View { Rectangle().fill(hairline).frame(height: 0.5) }
}
struct ActionStyle: ButtonStyle {
  enum Kind { case quiet, primary, danger }
  var kind = Kind.quiet
  @Environment(\.isEnabled) var enabled
  func makeBody(configuration c: Configuration) -> some View {
    c.label.font(.system(size: 12, weight: .medium)).lineLimit(1).fixedSize()
      .foregroundStyle(kind == .primary ? canvas : kind == .danger ? Color.red : Color.primary)
      .padding(.horizontal, 16).frame(height: 34)
      .background(
        Color.primary.opacity(
          kind == .primary ? (c.isPressed ? 0.75 : 0.9) : (c.isPressed ? 0.13 : 0.07)),
        in: RoundedRectangle(cornerRadius: 17, style: .continuous)
      )
      .contentShape(Rectangle()).opacity(enabled ? 1 : 0.4)
  }
}
struct RowStyle: ButtonStyle {
  @State private var hover = false
  func makeBody(configuration c: Configuration) -> some View {
    c.label.contentShape(Rectangle()).background(
      Color.primary.opacity(c.isPressed ? 0.08 : hover ? 0.04 : 0)
    ).onHover { hover = $0 }
  }
}
struct RowHint: View {
  var open = false
  var body: some View {
    Text(open ? "Close" : "Details").font(.system(size: 12, weight: .medium))
      .foregroundStyle(subtle).frame(width: 46, alignment: .trailing).accessibilityHidden(true)
  }
}
struct Reveal<Content: View>: View {
  let title: String
  @ViewBuilder let content: () -> Content
  @State private var open = false
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Button((open ? "Hide " : "Show ") + title) { open.toggle() }.buttonStyle(ActionStyle())
        .accessibilityValue(open ? "Expanded" : "Collapsed")
      if open { content() }
    }
  }
}
struct Segments<Value: Hashable>: View {
  let label: String
  @Binding var selection: Value
  let options: [(Value, String)]
  var body: some View {
    HStack(spacing: 2) {
      ForEach(options, id: \.0) { value, title in
        let on = value == selection
        Button {
          selection = value
        } label: {
          Text(title).font(.system(size: 12, weight: .medium)).lineLimit(1).fixedSize()
            .foregroundStyle(on ? Color.primary : subtle).padding(.horizontal, 14)
            .frame(height: 34).background(Color.primary.opacity(on ? 0.1 : 0), in: Capsule())
            .contentShape(Capsule())
        }.buttonStyle(.plain).accessibilityAddTraits(on ? .isSelected : [])
      }
    }.accessibilityElement(children: .contain).accessibilityLabel(label)
  }
}
func plain(_ text: String) -> String {
  text.replacingOccurrences(of: " → ", with: " to ").replacingOccurrences(of: "↑ ", with: "")
    .replacingOccurrences(of: "↓ ", with: "")
}

// MARK: Concern levels

extension Concern {
  var color: Color {
    switch self {
    case .high: return danger
    case .review: return warning
    case .routine: return subtle
    }
  }
  var displayRank: Int {
    switch self {
    case .high: return 2
    case .review: return 1
    case .routine: return 0
    }
  }
}
struct ConcernLabel: View {
  let level: Concern
  var body: some View {
    Text(level.rawValue).font(.system(size: 12, weight: .medium)).foregroundStyle(level.color)
      .lineLimit(1).fixedSize()
  }
}
struct ConcernSummary: View {
  let assessment: Assessment
  var body: some View {
    VStack(alignment: .leading, spacing: 5) {
      Text(assessment.level.rawValue).font(.system(size: 15, weight: .semibold))
        .foregroundStyle(assessment.level.color)
      Text(assessment.reason)
      Text(assessment.action).foregroundStyle(subtle)
    }.fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
      .accessibilityElement(children: .combine)
  }
}

// MARK: Privacy changelog

struct ChangeFact {
  let label: String, value: String
  static func read(_ detail: String) -> [ChangeFact] {
    let prefixes = [
      ("Newly declared: ", "Now declares"), ("No longer declared: ", "No longer declares"),
      ("Removed components: ", "Components removed"),
    ]
    let parts = detail.replacingOccurrences(of: "Entitlement · ", with: "Entitlement: ")
    return parts.components(separatedBy: " · ").flatMap { part -> [ChangeFact] in
      for (prefix, label) in prefixes where part.hasPrefix(prefix) {
        return [ChangeFact(label: label, value: String(part.dropFirst(prefix.count)))]
      }
      if part.hasPrefix("v"), part.dropFirst().first?.isNumber == true {
        let version = part.components(separatedBy: " → ").map {
          $0.hasPrefix("v") ? String($0.dropFirst()) : $0
        }.joined(separator: " to ")
        return [ChangeFact(label: "Version", value: version)]
      }
      if part.hasPrefix("Team ") {
        guard part.contains(" (was ") else { return [] }
        return [ChangeFact(label: "Signing team", value: String(part.dropFirst(5)))]
      }
      if part.hasPrefix("+"), let split = part.range(of: " components: ") {
        let count = part[..<split.lowerBound].dropFirst()
        return [
          ChangeFact(label: "Components added", value: "\(count) · \(part[split.upperBound...])")
        ]
      }
      if part == "No longer in Applications" { return [ChangeFact(label: "Status", value: part)] }
      return part.split(separator: "\n").map { ChangeFact(label: "Found", value: String($0)) }
    }
  }
}
struct ChangeFacts: View {
  let detail: String
  var body: some View {
    let facts = ChangeFact.read(detail)
    VStack(alignment: .leading, spacing: 5) {
      ForEach(facts.indices, id: \.self) { i in
        HStack(alignment: .firstTextBaseline, spacing: 12) {
          Text(i > 0 && facts[i - 1].label == facts[i].label ? "" : facts[i].label)
            .foregroundStyle(subtle).frame(width: 128, alignment: .leading)
          Text(facts[i].value).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }.accessibilityElement(children: .combine)
      }
    }.font(.system(size: 12))
  }
}
extension Entry {
  var changeTitle: String {
    switch kind {
    case "Telemetry clues": return "Possible telemetry code"
    case "New access": return "New privacy declaration"
    case "Signer changed": return "Signing team changed"
    case "Affected build": return "Watchlisted version"
    case "Finch marker": return "Umber Finch name found"
    case "Installed": return "First seen"
    case "Removed": return "Removed from Applications"
    case "Updated":
      return detail.contains("No longer declared: ") ? "Privacy declaration removed" : "Updated"
    default: return kind
    }
  }
}
struct Changelog: View {
  let changes: [Entry]
  @State private var all = false
  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      VStack(alignment: .leading, spacing: 4) {
        Text("Privacy changelog").font(.system(size: 15, weight: .semibold))
          .accessibilityAddTraits(.isHeader)
        Text(
          changes.isEmpty
            ? "No changes recorded in retained history."
            : "Each level describes that change when it was recorded."
        ).note()
      }
      ForEach(all ? changes : Array(changes.prefix(5))) { change in
        VStack(alignment: .leading, spacing: 7) {
          HStack(spacing: 10) {
            Text(change.changeTitle).fontWeight(.medium)
            if let level = change.concern { ConcernLabel(level: level) }
            Spacer()
            Text(change.date.formatted(date: .abbreviated, time: .shortened)).note()
              .monospacedDigit()
          }
          ChangeFacts(detail: change.detail)
        }
      }
      if changes.count > 5 {
        Button(all ? "Show fewer changes" : "Show \(changes.count - 5) older changes") {
          all.toggle()
        }.buttonStyle(ActionStyle())
      }
    }
  }
}
struct CanaryMark: View {
  var body: some View {
    Canvas { context, size in
      let pixels = [
        "......oooo....", ".....oyyyyo...", "....oyyyyko...", "....oyyyyyorr.", "....oyyyywo...",
        "...oyyyyyyo...", "o.ooyyyyyyo...", "oyggggyywwo...", ".oyggyywwo....", "..ooywwwo.....",
        "....oooo......", ".....o.o......", "....oo.oo.....",
      ]
      let ink = adaptive(0x28251E, 0xF7EED1)
      let palette: [Character: Color] = [
        "o": ink, "k": .black, "y": Color(red: 1, green: 0.81, blue: 0.2), "r": .orange,
        "g": Color(red: 0.9, green: 0.55, blue: 0.09), "w": Color(red: 1, green: 0.94, blue: 0.63),
      ]
      for (y, line) in pixels.enumerated() {
        for (x, c) in line.enumerated() {
          if let color = palette[c] {
            context.fill(Path(CGRect(x: x * 3, y: y * 3, width: 3, height: 3)), with: .color(color))
          }
        }
      }
    }.frame(width: 42, height: 39).accessibilityHidden(true)
  }
}
struct EmptyNote: View {
  let icon: String, text: String
  var body: some View {
    VStack(spacing: 10) {
      Image(systemName: icon).font(.system(size: 22)).foregroundStyle(subtle)
      Text(text).font(.system(size: 13)).foregroundStyle(subtle)
    }.frame(maxWidth: .infinity).padding(.vertical, 44)
  }
}

// MARK: Traffic chart

struct TrafficChart: View {
  let history: [Int64]
  @State private var hovered: Int?
  var body: some View {
    let lead = 60 - history.count
    let shown = hovered.flatMap { $0 >= lead && $0 < 60 ? history[$0 - lead] : nil }
    VStack(spacing: 10) {
      HStack {
        Text(shown.map { "\(bytes($0)) sent in this check" } ?? "Sent per check")
        Spacer()
        Text("Peak " + bytes(history.max() ?? 0))
      }.note().monospacedDigit()
      GeometryReader { geo in
        Canvas { ctx, size in
          let peak = Double(max(1, history.max() ?? 1))
          let step = size.width / 60
          for slot in 0..<60 {
            let n = slot >= lead ? Double(history[slot - lead]) : 0
            let h = n > 0 ? max(3, size.height * n / peak) : 2
            let bar = Path(
              roundedRect: CGRect(
                x: step * Double(slot), y: size.height - h, width: max(step - 3, 1), height: h),
              cornerRadius: min(3, h / 2))
            let faded = hovered != nil && hovered != slot
            ctx.fill(
              bar,
              with: .color(n > 0 ? traffic.opacity(faded ? 0.45 : 1) : Color.primary.opacity(0.12)))
          }
        }.contentShape(Rectangle()).onContinuousHover { phase in
          if case .active(let point) = phase {
            hovered = min(59, max(0, Int(point.x / max(1, geo.size.width) * 60)))
          } else {
            hovered = nil
          }
        }
      }.frame(height: 58)
    }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel("Bytes sent per sample, last 60 samples")
    .accessibilityValue("Latest \(bytes(history.last ?? 0)), peak \(bytes(history.max() ?? 0))")
  }
}

// MARK: Dashboard

struct Dashboard: View {
  @ObservedObject var m: Monitor
  @State var query = ""
  @State var watched = false
  @State var onlyAlerts = true
  @State var technical = false
  @State var expandedEvent: UUID?
  @State var picked: Flow?
  @State var confirm = false
  @State var expanded = Set<String>()
  @State var login = SMAppService.mainApp.status == .enabled
  @AppStorage("volumeAlerts") var volumeAlerts = false
  @AppStorage("addressAlerts") var newAddressAlerts = false
  @AppStorage("banners") var banners = false
  let pages = ["Live", "Activity", "Claude report", "Applications", "Redact", "Settings", "Check"]
  var body: some View {
    ZStack {
      canvas.ignoresSafeArea()
      VStack(alignment: .leading, spacing: 20) {
        header
        if !m.problem.isEmpty {
          Label(m.problem, systemImage: "exclamationmark.triangle.fill").font(
            .system(size: 12, weight: .medium)
          ).foregroundStyle(warning)
            .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            .padding(.horizontal, 12).padding(.vertical, 9).frame(
              maxWidth: .infinity, alignment: .leading
            )
            .background(
              warning.opacity(0.1), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        switch m.page {
        case "Live":
          if let focus, let row = m.senders[focus] {
            AppReview(
              m: m, row: row, picked: $picked,
              history: {
                go(1)
                onlyAlerts = false
                query = row.id
              })
          } else if technical {
            live
          } else {
            Overview(
              m: m, query: $query, focus: $focus,
              review: { key in
                changesOnly = false
                expanded = [key]
                query = m.journal.packages[key]?.name ?? ""
                m.page = "Applications"
              })
          }
        case "Activity": activity
        case "Claude report": ReportView(m: m)
        case "Applications": applications
        case "Check": Preflight(m: m)
        case "Redact": Redactor()
        default: settings
        }
      }
      // Controls start below the 28 pt titlebar strip, which only drags the window.
      .padding(.top, 40).padding([.horizontal, .bottom], 32)
      .frame(maxWidth: 920, maxHeight: .infinity, alignment: .topLeading)
    }
    .font(.system(size: 14)).tint(gold)
    // The hosting view adds the 32 pt titlebar inset, making the window minimum 900 x 560.
    .frame(minWidth: 900, minHeight: 528).ignoresSafeArea()
    .preferredColorScheme(appearance == "Dark" ? .dark : appearance == "Light" ? .light : nil)
    .onChange(of: m.page) {
      if m.page != "Live" {
        focus = nil
        technical = false
      }
    }
    .onChange(of: m.senders.keys.sorted()) {
      if let focus, m.senders[focus] == nil { self.focus = nil }
    }
    .sheet(item: $picked) { peer($0) }
  }

  @State var loginProblem = ""
  @State var focus: String?
  @AppStorage("appearance") var appearance = "System"
  let titles = [
    "Overview", "History", "Claude report", "Installed apps", "Redact text", "Settings",
    "Check an app",
  ]
  func go(_ index: Int) {
    focus = nil
    technical = false
    query = ""
    m.page = pages[index]
    if index == 1 {
      onlyAlerts = true
      m.unread = 0
      m.badge?(0)
    }
  }
  @ViewBuilder var header: some View {
    HStack(spacing: 20) {
      Button {
        go(0)
      } label: {
        CanaryMark()
      }.buttonStyle(.plain).help("Canary overview").accessibilityLabel("Canary overview")
      ForEach([0, 1, 3], id: \.self) { i in
        let selected = m.page == pages[i] && !technical && focus == nil
        Button {
          go(i)
        } label: {
          HStack(spacing: 5) {
            Text(i == 3 ? "Apps" : titles[i]).font(.system(size: 26, weight: .semibold)).tracking(
              -0.9)
            if i == 1 && m.unread > 0 {
              Text(String(m.unread)).font(.system(size: 12, weight: .semibold)).foregroundStyle(
                canvas
              ).padding(.horizontal, 6).frame(height: 19).background(Color.primary, in: Capsule())
            }
          }.foregroundStyle(selected ? Color.primary : subtle)
        }.buttonStyle(.plain).accessibilityAddTraits(selected ? .isSelected : [])
      }
      Spacer()
      Button {
        m.paused.toggle()
        m.restart()
        if !m.paused { m.scan() }
      } label: {
        HStack(spacing: 7) {
          Circle().fill(m.status == "Live" && !m.paused ? adaptive(0x2F7D4A, 0x5CC07E) : gold)
            .frame(width: 8, height: 8)
          Text(m.paused ? "Paused" : m.status == "Live" ? "Monitoring" : m.status)
          Image(systemName: m.paused ? "play.fill" : "pause.fill").font(.caption2)
        }
      }.buttonStyle(ActionStyle()).help(m.paused ? "Resume" : "Pause").padding(.trailing, -12)
      HStack(spacing: 8) {
        Menu {
          Button("Check an app") { go(6) }
          Button("Connections") {
            go(0)
            technical = true
          }
          Button("Claude report") { go(2) }
          Button("Redact text") { go(4) }
        } label: {
          Text("Tools")
        }.menuStyle(.button).menuIndicator(.hidden).buttonStyle(ActionStyle()).fixedSize()
          .help("Tools").accessibilityLabel("Tools")
        Button("Settings") { go(5) }.buttonStyle(ActionStyle())
      }
    }.frame(height: 42)
    if focus != nil || technical
      || ["Settings", "Redact", "Claude report", "Check"].contains(m.page)
    {
      HStack(spacing: 10) {
        if let focus, let row = m.senders[focus] { AppMark(icon: row.icon, name: row.id, size: 28) }
        Text(focus ?? (technical ? "Connections" : titles[pages.firstIndex(of: m.page) ?? 0])).font(
          .system(size: 22, weight: .semibold)
        ).lineLimit(1)
        Spacer()
        if technical { searchBox }
        Button("Back to Overview") { go(0) }.buttonStyle(ActionStyle())
      }
    }
  }
  var searchBox: some View { SearchBox(query: $query) }
  func matches(_ text: String) -> Bool {
    query.isEmpty || text.localizedCaseInsensitiveContains(query)
  }
  func shownPeer(_ f: Flow) -> String { m.masked ? m.maskedPeer(f) : f.peer }

  // MARK: Live

  func metric(_ title: String, _ value: String) -> some View {
    VStack(alignment: .leading, spacing: 3) {
      Text(title).note()
      Text(value).font(.system(size: 22, weight: .semibold)).monospacedDigit().lineLimit(1)
        .minimumScaleFactor(0.7)
    }.accessibilityElement(children: .combine)
  }
  var live: some View {
    let items = m.flows.filter {
      (!watched || m.watches($0.name)) && matches($0.name + " " + $0.port + " " + shownPeer($0))
    }
    return VStack(alignment: .leading, spacing: 16) {
      HStack(alignment: .bottom, spacing: 28) {
        VStack(alignment: .leading, spacing: 14) {
          metric("Sent since launch", bytes(m.up))
          metric("Received since launch", bytes(m.down))
        }.frame(width: 150, alignment: .leading).help("Estimated from periodic samples")
        TrafficChart(history: m.history)
      }.padding(18).card()
      HStack(spacing: 18) {
        HStack(spacing: 7) {
          Text("Connections").font(.system(size: 15, weight: .semibold))
          Text(String(items.count)).font(.system(size: 15)).foregroundStyle(subtle)
            .monospacedDigit()
        }.accessibilityElement(children: .combine)
        Spacer()
        Toggle("Watched only", isOn: $watched)
        Toggle("Mask IPs", isOn: $m.masked)
      }.toggleStyle(.switch).controlSize(.small)
      VStack(spacing: 0) {
        columns(
          Text("Process"), Text("Remote peer"), Text("Port"), Text("Sent"), Text("Received"),
          open: false
        )
        .note().frame(height: 34)
        Rule()
        ScrollView {
          LazyVStack(spacing: 0) {
            if items.isEmpty {
              EmptyNote(
                icon: m.paused ? "pause.circle" : "network",
                text: m.paused
                  ? "Monitoring is paused"
                  : m.status == "Sampling"
                    ? "Waiting for a complete network sample…" : "No matching connections")
            }
            ForEach(items) { f in
              Button {
                picked = f
              } label: {
                columns(
                  HStack(spacing: 6) {
                    Text(f.name).fontWeight(.medium).truncationMode(.middle)
                    if m.watches(f.name) {
                      Image(systemName: "eye.fill").font(.system(size: 10)).foregroundStyle(gold)
                        .help("Watched").accessibilityLabel("Watched")
                    }
                  },
                  Text(shownPeer(f)).foregroundStyle(subtle).truncationMode(.middle).help(
                    shownPeer(f)),
                  Text(f.port).foregroundStyle(subtle),
                  Text(bytes(f.sent)),
                  Text(bytes(f.received)), open: true
                ).lineLimit(1).monospacedDigit().frame(height: 36)
              }.buttonStyle(RowStyle())
              Rule().padding(.leading, 16)
            }
          }
        }
        Rule()
        Text(
          "Sampled every 5s here, 20s in background. Short connections can be missed. No payload capture."
        )
        .note().lineLimit(1).minimumScaleFactor(0.85).padding(.horizontal, 16).frame(
          maxWidth: .infinity, minHeight: 34, alignment: .leading)
      }.card()
    }
  }
  func columns(
    _ name: some View, _ peer: some View, _ port: some View, _ sent: some View,
    _ received: some View, open: Bool
  ) -> some View {
    HStack(spacing: 12) {
      name.frame(maxWidth: .infinity, alignment: .leading)
      peer.frame(maxWidth: .infinity, alignment: .leading)
      port.frame(width: 48, alignment: .trailing)
      sent.frame(width: 78, alignment: .trailing)
      received.frame(width: 78, alignment: .trailing)
      RowHint().opacity(open ? 1 : 0)
    }.padding(.horizontal, 16)
  }

  // MARK: Connection sheet

  func peer(_ f: Flow) -> some View {
    VStack(alignment: .leading, spacing: 18) {
      VStack(alignment: .leading, spacing: 3) {
        Text(f.name).font(.system(size: 18, weight: .semibold)).lineLimit(2).textSelection(.enabled)
          .accessibilityAddTraits(.isHeader)
        Text("Connection snapshot").note()
      }
      VStack(spacing: 0) {
        fact("Process ID", String(f.pid))
        Rule()
        fact("Peer", shownPeer(f))
        Rule()
        fact("Transport", f.transport.uppercased())
        Rule()
        fact("Port", f.port)
        Rule()
        fact("Port hint", f.service)
        Rule()
        fact("Socket sent", bytes(f.sent))
        Rule()
        fact("Socket received", bytes(f.received))
      }.card()
      Text(
        "Port numbers are hints. Canary cannot see request bodies, URLs or the contents of encrypted traffic. A connection alone does not establish a telemetry upload."
      )
      .note().lineSpacing(2).fixedSize(horizontal: false, vertical: true)
      HStack {
        if let group = m.journal.watch.first(where: { f.name == $0 || f.name.hasPrefix($0 + " ") })
        {
          Button("Stop watching \(group) and helpers") {
            m.journal.watch.removeAll { $0 == group || $0.hasPrefix(group + " ") }
            m.save()
          }
        } else {
          Button("Watch \(f.name)") {
            m.journal.watch.append(f.name)
            m.save()
          }
        }
        Spacer()
        Button("Done") { picked = nil }.keyboardShortcut(.defaultAction).buttonStyle(
          ActionStyle(kind: .primary))
      }.buttonStyle(ActionStyle())
    }.font(.system(size: 13)).padding(24).frame(width: 440).background(canvas)
  }
  func fact(_ label: String, _ value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 16) {
      Text(label).foregroundStyle(subtle)
      Spacer()
      Text(value).monospacedDigit().multilineTextAlignment(.trailing).textSelection(.enabled)
    }.padding(.horizontal, 14).padding(.vertical, 8).accessibilityElement(children: .combine)
  }

  // MARK: Activity

  struct Day: Identifiable {
    let id: Date
    var rows: [Entry]
  }
  func days(_ rows: [Entry]) -> [Day] {
    var found = [Day]()
    var index = [Date: Int]()
    for e in rows {
      let day = Calendar.current.startOfDay(for: e.date)
      if let i = index[day] {
        found[i].rows.append(e)
      } else {
        index[day] = found.count
        found.append(Day(id: day, rows: [e]))
      }
    }
    return found
  }
  func title(_ day: Date) -> String {
    if Calendar.current.isDateInToday(day) { return "Today" }
    if Calendar.current.isDateInYesterday(day) { return "Yesterday" }
    return day.formatted(.dateTime.weekday(.wide).month(.wide).day())
  }
  var activity: some View {
    let rows = m.journal.entries.filter {
      (!onlyAlerts
        || $0.needsAttention(includeNewAddresses: newAddressAlerts, volume: volumeAlerts))
        && matches($0.app + " " + $0.kind + " " + $0.detail)
    }
    return VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 10) {
        searchBox
        Toggle("Alerts only", isOn: $onlyAlerts).toggleStyle(.switch).controlSize(.small)
          .padding(.leading, 6)
        Spacer()
        Text(rows.count == 1 ? "1 event" : "\(rows.count) events").foregroundStyle(subtle)
          .monospacedDigit().padding(.trailing, 4)
        Button("Mark read") {
          m.unread = 0
          m.badge?(0)
        }.disabled(m.unread == 0)
        Button("Export masked log") { export(rows) }.disabled(rows.isEmpty)
      }.buttonStyle(ActionStyle())
      ScrollView {
        LazyVStack(alignment: .leading, spacing: 0, pinnedViews: .sectionHeaders) {
          if rows.isEmpty {
            EmptyNote(
              icon: "clock",
              text: onlyAlerts && query.isEmpty
                ? "No alerts yet. Turn off Alerts only to see all activity." : "No matching events")
          }
          ForEach(days(rows)) { day in
            Section {
              ForEach(day.rows) { e in
                event(e)
                Rule().padding(.leading, 38)
              }
            } header: {
              VStack(spacing: 0) {
                Text(title(day.id)).font(.system(size: 12, weight: .semibold)).padding(
                  .horizontal, 16
                ).frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
                Rule()
              }.background(surface)
            }
          }
        }
      }.card()
    }
  }
  func event(_ e: Entry) -> some View {
    let alert = e.needsAttention(includeNewAddresses: newAddressAlerts, volume: volumeAlerts)
    let open = expandedEvent == e.id
    return VStack(alignment: .leading, spacing: 0) {
      Button {
        expandedEvent = open ? nil : e.id
      } label: {
        HStack(spacing: 14) {
          Circle().fill(e.concern?.color ?? (alert ? warning : subtle)).frame(width: 8, height: 8)
            .opacity(alert || (e.concern ?? .routine) != .routine ? 1 : 0.5)
            .accessibilityLabel(alert ? "Alert" : "Event")
          Text(e.summary).fontWeight(.medium)
          Spacer()
          if let level = e.concern { ConcernLabel(level: level) }
          Text(e.date.formatted(date: .omitted, time: .shortened)).note().monospacedDigit().help(
            e.date.formatted(date: .complete, time: .standard))
          RowHint(open: open)
        }.lineLimit(1).padding(.horizontal, 16).frame(height: 44)
      }.buttonStyle(RowStyle()).accessibilityValue(open ? "Expanded" : "Collapsed")
      if open {
        VStack(alignment: .leading, spacing: 10) {
          if let why = e.context { Text(why).fixedSize(horizontal: false, vertical: true) }
          if e.inventoryKey != nil {
            ChangeFacts(detail: e.detail)
          } else {
            Text(plain(e.detail)).note().textSelection(.enabled).fixedSize(
              horizontal: false, vertical: true)
          }
        }.padding(.leading, 38).padding(.trailing, 16).padding(.top, 2).padding(.bottom, 16)
      }
    }
  }
  func export(_ rows: [Entry]) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Canary-masked.json"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    let key = SymmetricKey(size: .bits256)
    let data = rows.map {
      [
        "app": "app-" + alias($0.app, key: key), "event": $0.kind,
        "hour": String(Int($0.date.timeIntervalSince1970 / 3600)),
        "alert": String(
          $0.needsAttention(includeNewAddresses: newAddressAlerts, volume: volumeAlerts)),
      ]
    }
    do {
      try JSONSerialization.data(withJSONObject: data, options: [.prettyPrinted, .sortedKeys])
        .write(to: url, options: .atomic)
    } catch { m.problem = "Could not save export." }
  }

  // MARK: Applications

  @State var changesOnly = false
  var applications: some View {
    let changes = Dictionary(grouping: m.journal.entries.filter { $0.inventoryKey != nil }) {
      $0.inventoryKey ?? ""
    }
    let assessments = m.assessments
    let keys = m.journal.packages.filter {
      (!changesOnly || changes[$0.key] != nil) && matches($0.value.name + " " + $0.value.team)
    }
    .sorted {
      let left = assessments[$0.key]?.level.displayRank ?? 0
      let right = assessments[$1.key]?.level.displayRank ?? 0
      if left != right { return left > right }
      return $0.value.name.localizedCaseInsensitiveCompare($1.value.name) == .orderedAscending
    }
    .map(\.key)
    return VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 8) {
        searchBox
        Segments(
          label: "Show apps", selection: $changesOnly,
          options: [(false, "All"), (true, "Recent changes")])
        Spacer()
        Button("Scan now") { m.scan() }.buttonStyle(ActionStyle()).disabled(m.paused)
        Button("Check an app") { go(6) }.buttonStyle(ActionStyle(kind: .primary))
      }
      VStack(spacing: 0) {
        appColumns(
          Text("App"), Text("Concern"), Text("Last change"), Text("Version"), hint: false
        ).note()
          .padding(.horizontal, 16).frame(height: 36)
        Rule()
        ScrollView {
          LazyVStack(alignment: .leading, spacing: 0) {
            if keys.isEmpty {
              EmptyNote(
                icon: "square.grid.2x2",
                text: m.journal.packages.isEmpty
                  ? "No applications recorded yet" : "No matching applications")
            }
            ForEach(keys, id: \.self) { k in
              if let p = m.journal.packages[k], let assessment = assessments[k] {
                application(k, p, assessment, changes[k] ?? [])
              }
            }
          }
        }
        Rule()
        Text(
          "Applications and Utilities folders"
            + (m.lastScan.map {
              ". Checked \($0.formatted(date: .abbreviated, time: .shortened))"
            } ?? "")
        )
        .note().lineLimit(1).minimumScaleFactor(0.85).padding(.horizontal, 16).frame(
          maxWidth: .infinity, minHeight: 34, alignment: .leading)
      }.card()
    }
  }
  func appColumns(
    _ name: some View, _ concern: some View, _ change: some View, _ version: some View,
    hint: Bool = true, open: Bool = false
  ) -> some View {
    HStack(spacing: 12) {
      name.frame(maxWidth: .infinity, alignment: .leading)
      concern.frame(width: 104, alignment: .leading)
      change.frame(width: 232, alignment: .leading)
      version.frame(width: 84, alignment: .leading)
      RowHint(open: open).opacity(hint ? 1 : 0)
    }
  }
  static var icons = [String: NSImage]()
  func icon(_ p: Package) -> NSImage? {
    if let live = m.senders[p.name]?.icon { return live }
    guard let id = p.bundleID else { return nil }
    if let saved = Self.icons[id] { return saved }
    guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) else {
      return nil
    }
    let found = NSWorkspace.shared.icon(forFile: url.path)
    Self.icons[id] = found
    return found
  }
  func application(_ k: String, _ p: Package, _ assessment: Assessment, _ changes: [Entry])
    -> some View
  {
    let open = expanded.contains(k)
    return VStack(alignment: .leading, spacing: 0) {
      Button {
        if open { expanded.remove(k) } else { expanded.insert(k) }
      } label: {
        appColumns(
          HStack(spacing: 12) {
            AppMark(icon: icon(p), name: p.name, size: 24, fallback: "app.fill")
            Text(p.name).fontWeight(.medium)
          },
          ConcernLabel(level: assessment.level).help(assessment.reason),
          HStack(spacing: 6) {
            if let last = changes.first {
              Text(last.changeTitle)
              Text(last.date.formatted(.dateTime.month(.abbreviated).day())).foregroundStyle(subtle)
            } else {
              Text("None recorded").foregroundStyle(subtle)
            }
          }.font(.system(size: 13)),
          Text(p.version).foregroundStyle(subtle).truncationMode(.middle).help(p.version),
          open: open
        ).lineLimit(1).monospacedDigit().padding(.horizontal, 16).frame(height: 44)
      }.buttonStyle(RowStyle()).accessibilityValue(open ? "Expanded" : "Collapsed")
        .accessibilityHint("Shows the concern level and privacy changelog")
      if open {
        VStack(alignment: .leading, spacing: 18) {
          ConcernSummary(assessment: assessment)
          Changelog(changes: changes)
          Reveal(title: "scan details") {
            VStack(alignment: .leading, spacing: 10) {
              Text(plain(p.details(previous: nil))).lineSpacing(3)
              Text("Team ID  " + p.team)
              if !p.parts.isEmpty { Text(p.parts.joined(separator: " · ")).note() }
            }.font(.system(size: 12)).textSelection(.enabled).fixedSize(
              horizontal: false, vertical: true)
          }
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 52)
          .padding(.trailing, 16).padding(.top, 8).padding(.bottom, 20)
      }
      Rule().padding(.leading, 52)
    }
  }

  // MARK: Settings

  func group(_ title: String, @ViewBuilder _ content: () -> some View) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      Text(title).font(.system(size: 13, weight: .semibold)).accessibilityAddTraits(.isHeader)
      VStack(alignment: .leading, spacing: 0, content: content).card()
    }
  }
  func setting(_ title: String, _ detail: String? = nil, @ViewBuilder _ control: () -> some View)
    -> some View
  {
    HStack(spacing: 24) {
      VStack(alignment: .leading, spacing: 3) {
        Text(title)
        if let detail {
          Text(detail).note().lineSpacing(2).fixedSize(horizontal: false, vertical: true)
        }
      }
      Spacer(minLength: 0)
      control()
    }.padding(.horizontal, 16).padding(.vertical, 11).frame(minHeight: 44)
  }
  func step(_ symbol: String, _ label: String, _ change: Int) -> some View {
    let next = m.journal.threshold + change
    return Button {
      m.journal.threshold = next
      m.save()
    } label: {
      Image(systemName: symbol).frame(width: 2)
    }.buttonStyle(ActionStyle()).buttonRepeatBehavior(.enabled).disabled(!(1...500).contains(next))
      .help(label).accessibilityLabel(label)
      .accessibilityValue("\(m.journal.threshold) MiB")
  }
  var settings: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 22) {
        group("Claude Code") {
          setting(
            "Start with optional telemetry off",
            "Copy this command into Terminal for a single Claude Code session. Remote Control may be unavailable. Claude Desktop is separate."
          ) {
            Button("Copy command") {
              let board = NSPasteboard.general
              board.clearContents()
              board.setString(Privacy.privateCommand, forType: .string)
            }.buttonStyle(ActionStyle())
          }
        }
        group("Privacy") {
          setting(
            "Keep new network events in memory",
            "New connection and transfer records disappear on quit. Existing history, app changes and preferences remain on disk. Banners omit app names while enabled."
          ) {
            Toggle(
              "Keep new network events in memory",
              isOn: Binding(
                get: { m.journal.transientNetwork == true }, set: { m.setTransient($0) })
            ).labelsHidden()
          }
          Rule().padding(.leading, 16)
          setting(
            "Block before sending",
            "Canary observes traffic after it happens. A macOS outbound firewall can stop new connections. Review existing allow rules for installed apps."
          ) {
            Link(
              "Open LuLu website",
              destination: URL(string: "https://objective-see.org/products/lulu.html")!
            ).buttonStyle(ActionStyle())
          }
        }
        group("General") {
          setting("Appearance") {
            Segments(
              label: "Appearance", selection: $appearance,
              options: ["System", "Light", "Dark"].map { ($0, $0) })
          }
          Rule().padding(.leading, 16)
          setting(
            "Notify on traffic spikes",
            "Large uploads and spikes stay in History even when alerts are off."
          ) {
            Toggle("Notify on traffic spikes", isOn: $volumeAlerts).labelsHidden()
          }
          Rule().padding(.leading, 16)
          setting(
            "Notify on new addresses",
            "Always logged for watched processes. Off keeps routine server changes out of the badge and notification banners."
          ) {
            Toggle("Notify on new addresses", isOn: $newAddressAlerts).labelsHidden()
          }
          Rule().padding(.leading, 16)
          setting("Open at login") {
            Toggle(
              "Open at login",
              isOn: Binding(
                get: { login },
                set: { value in
                  do {
                    if value {
                      try SMAppService.mainApp.register()
                    } else {
                      try SMAppService.mainApp.unregister()
                    }
                    if m.problem == loginProblem { m.problem = "" }
                    loginProblem = ""
                  } catch {
                    loginProblem = error.localizedDescription
                    m.problem = loginProblem
                  }
                  login = SMAppService.mainApp.status == .enabled
                  if value && !login && loginProblem.isEmpty {
                    loginProblem = "Check Login Items in System Settings."
                    m.problem = loginProblem
                  }
                })
            ).labelsHidden()
          }
          Rule().padding(.leading, 16)
          setting(
            "Notification banners",
            "System permission: \(m.notification). Alerts always appear in History. Banners are limited to one every 30 seconds."
          ) {
            Toggle(
              "Notification banners",
              isOn: Binding(
                get: { banners },
                set: { value in
                  banners = value
                  if value {
                    UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) {
                      _, _ in m.refreshNotifications()
                    }
                  }
                })
            ).labelsHidden()
          }
        }
        group("Alerts") {
          WatchList(m: m)
          Rule().padding(.leading, 16)
          setting("Large upload", "Alert when one socket sends this much in a single sample.") {
            HStack(spacing: 8) {
              step("minus", "Lower the threshold", -1)
              Text("\(m.journal.threshold) MiB").monospacedDigit().frame(width: 64)
              step("plus", "Raise the threshold", 1)
            }
          }
        }
        group("Local storage") {
          setting(
            "Keep activity for",
            "Shortening this period immediately expires older events. The inventory and known peers remain until cleared."
          ) {
            Picker(
              "Event retention",
              selection: Binding(get: { m.journal.days }, set: { m.setRetention($0) })
            ) {
              ForEach([1, 3, 7, 30], id: \.self) { days in
                Text(days == 1 ? "1 day" : "\(days) days").tag(days)
              }
            }.labelsHidden().fixedSize()
          }
          Rule().padding(.leading, 16)
          setting(
            "History and known peers",
            "Up to 2,000 events. The journal is encrypted with a local Keychain key. Clear removes events and known peers. The current app inventory stays."
          ) {
            Button("Clear…", role: .destructive) { confirm = true }.buttonStyle(
              ActionStyle(kind: .danger)
            ).accessibilityLabel("Clear activity and known peers")
          }
        }
        HStack {
          Spacer()
          Button("Quit Canary") { NSApp.terminate(nil) }.buttonStyle(ActionStyle())
        }
      }.toggleStyle(.switch).controlSize(.small).frame(maxWidth: 680, alignment: .leading).frame(
        maxWidth: .infinity, alignment: .leading)
    }.alert("Clear local history?", isPresented: $confirm) {
      Button("Cancel", role: .cancel) {}
      Button("Clear", role: .destructive) {
        m.transfers.removeAll()
        m.privateRoutes.removeAll()
        m.privateIDs.removeAll()
        m.journal.entries = []
        m.journal.known = []
        m.known = []
        m.first = true
        m.hadBaseline = false
        m.stamps.removeAll()
        m.journal.privacy = nil
        m.unread = 0
        m.badge?(0)
        m.save()
      }
    } message: {
      Text(
        "This includes every app’s privacy changelog. Canary will keep the app inventory and begin a fresh network baseline."
      )
    }
  }
}

struct WatchList: View {
  @ObservedObject var m: Monitor
  @State var name = ""
  var valid: Bool {
    !name.trimmingCharacters(in: .whitespaces).isEmpty
      && !m.watches(name.trimmingCharacters(in: .whitespaces))
  }
  func add() {
    guard valid else { return }
    m.journal.watch.append(name.trimmingCharacters(in: .whitespaces))
    m.save()
    name = ""
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      VStack(alignment: .leading, spacing: 3) {
        Text("Watched processes")
        Text(
          "Canary logs new addresses and flags large uploads for these names and their space-separated helpers. All observed processes contribute to the log. Watching Claude and claude also checks the cached device flag and local opt-outs."
        )
        .note().lineSpacing(2).fixedSize(horizontal: false, vertical: true)
      }
      if !m.journal.watch.isEmpty {
        LazyVGrid(
          columns: [GridItem(.adaptive(minimum: 148), spacing: 8)], alignment: .leading, spacing: 8
        ) {
          ForEach(m.journal.watch, id: \.self) { n in
            HStack(spacing: 4) {
              Text(n).lineLimit(1).truncationMode(.middle).help(n)
              Spacer(minLength: 0)
              Button {
                m.journal.watch.removeAll { $0 == n }
                m.save()
              } label: {
                Image(systemName: "xmark").font(.system(size: 9, weight: .bold)).foregroundStyle(
                  subtle
                ).frame(width: 24, height: 28).contentShape(Rectangle())
              }.buttonStyle(.plain).help("Stop watching \(n)").accessibilityLabel(
                "Stop watching \(n)")
            }.padding(.leading, 10).padding(.trailing, 2).frame(height: 28)
              .background(
                Color.primary.opacity(0.06),
                in: RoundedRectangle(cornerRadius: 17, style: .continuous))
          }
        }
      }
      HStack(spacing: 8) {
        TextField(
          "Exact process name", text: $name,
          prompt: Text("Exact process name").foregroundStyle(subtle)
        ).textFieldStyle(.plain).onSubmit(add)
          .padding(.horizontal, 14).frame(height: 34)
          .overlay(
            RoundedRectangle(cornerRadius: 17, style: .continuous).strokeBorder(
              Color.primary.opacity(0.1), lineWidth: 0.5))
        Button("Add", action: add).buttonStyle(ActionStyle()).disabled(!valid)
      }
    }.padding(.horizontal, 16).padding(.vertical, 12)
  }
}

// MARK: Redact

struct Redactor: View {
  @State var strict = false
  @State var invalid = false
  init() {
    #if CANARY_PREVIEW
      _strict = State(initialValue: true)
      _input = State(initialValue: PayloadPreview.example)
    #endif
  }
  struct Draft: Equatable {
    let source: String
    let custom: String
    let strict: Bool
  }
  var draft: Draft { Draft(source: input, custom: custom, strict: strict) }
  @State var rendered: Draft?
  @State var input = ""
  @State var output = ""
  @State var count = 0
  @State var copied = false
  @State var custom = ""
  var tooLong: Bool {
    input.utf8.count > 131072
      || (!strict && (custom.utf8.count > 1024 || custom.split(separator: ",").count > 32))
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack {
        Segments(
          label: "Mode", selection: $strict,
          options: [(false, "Text"), (true, "JSON, hide all values")]
        ).onChange(of: strict) {
          output = ""
          invalid = false
          copied = false
          count = 0
        }
        Spacer()
        if input.isEmpty {
          Button("Try sample payload") {
            strict = true
            input = PayloadPreview.example
          }.buttonStyle(ActionStyle())
        }
      }
      if strict {
        Text("Paste JSON to mask every value automatically. Only the preview changes.")
          .foregroundStyle(subtle)
      } else {
        TextField(
          "Also hide names, project titles or other phrases, separated by commas", text: $custom
        ).textFieldStyle(.plain).padding(.horizontal, 14).frame(height: 34).background(
          surface, in: Capsule()
        )
        .onChange(of: custom) {
          output = ""
          copied = false
          count = 0
        }
      }
      HStack(alignment: .top, spacing: 16) {
        pane(strict ? "Fields in the sample" : "Original") {
          Button("Clear") {
            custom = ""
            input = ""
            output = ""
            copied = false
          }.disabled(input.isEmpty && custom.isEmpty)
        } content: {
          TextEditor(text: $input).font(.system(size: 12, design: .monospaced)).lineSpacing(3)
            .scrollContentBackground(.hidden)
            .padding(.horizontal, 11).padding(.vertical, 12).accessibilityLabel("Original text")
            .overlay(alignment: .topLeading) {
              if input.isEmpty {
                Text("Paste a log, config or message").foregroundStyle(subtle).padding(
                  .horizontal, 16
                ).padding(.vertical, 12).allowsHitTesting(false).accessibilityHidden(true)
              }
            }
            .onChange(of: input) {
              invalid = false
              output = ""
              copied = false
              count = 0
            }
        }
        pane(
          strict
            ? "Masked copy"
            : output.isEmpty
              ? "Preview" : count == 1 ? "Preview, 1 replacement" : "Preview, \(count) replacements"
        ) {
          Button(copied ? "Copied" : "Copy preview") {
            guard rendered == draft else { return }
            let pb = NSPasteboard.general
            pb.clearContents()
            copied = pb.setString(output, forType: .string)
          }.disabled(output.isEmpty || rendered != draft)
        } content: {
          ScrollView {
            Text(output).font(.system(size: 12, design: .monospaced)).lineSpacing(3).textSelection(
              .enabled
            )
            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 16).padding(
              .vertical, 12)
          }.overlay {
            if output.isEmpty {
              Text("Masked preview appears automatically").foregroundStyle(subtle).allowsHitTesting(
                false)
            }
          }
        }
      }
      HStack(spacing: 20) {
        Group {
          if invalid {
            Text("Use a valid JSON object or array up to 32 levels deep. Nothing was copied.")
              .foregroundStyle(warning)
          } else if tooLong {
            Label(
              "Use up to 128 KiB of text and 32 phrases totaling 1 KiB.",
              systemImage: "exclamationmark.triangle.fill"
            )
            .foregroundStyle(warning)
          } else {
            Text(
              strict
                ? "Only if you share this preview. Field categories, structure and list lengths remain visible."
                : "Masks common secrets, paths, contact details, device IDs and hostnames. Check the preview before sharing."
            ).foregroundStyle(subtle)
          }
        }.font(.system(size: 12)).lineSpacing(2).fixedSize(horizontal: false, vertical: true)
        Spacer(minLength: 0)
        if rendered == draft && !output.isEmpty {
          Label(
            strict ? "Values hidden: " + String(count) : "Matches: " + String(count),
            systemImage: "checkmark.circle"
          ).font(.callout).fixedSize()
        }
      }
    }.task(id: draft) {
      let snapshot = draft
      rendered = nil
      guard !snapshot.source.isEmpty, !tooLong else { return }
      do { try await Task.sleep(for: .milliseconds(160)) } catch { return }
      let result = await Task.detached(priority: .userInitiated) { () -> (String, Int)? in
        if snapshot.strict { return PayloadPreview.mask(snapshot.source) }
        return Scrub.run(snapshot.source, hiding: snapshot.custom)
      }.value
      guard !Task.isCancelled, snapshot == draft else { return }
      invalid = result == nil
      (output, count) = result ?? ("", 0)
      rendered = snapshot
    }
  }
  func pane(
    _ title: String, @ViewBuilder action: () -> some View, @ViewBuilder content: () -> some View
  ) -> some View {
    VStack(spacing: 0) {
      HStack {
        Text(title).fontWeight(.semibold).monospacedDigit().lineLimit(1)
        Spacer()
        action().buttonStyle(ActionStyle())
      }
      .padding(.leading, 16).padding(.trailing, 8).frame(height: 44)
      Rule()
      content().frame(maxWidth: .infinity, maxHeight: .infinity)
    }.card()
  }
}

struct SearchBox: View {
  @Binding var query: String
  var body: some View {
    HStack(spacing: 7) {
      Image(systemName: "magnifyingglass").foregroundStyle(subtle)
      TextField("Search", text: $query).textFieldStyle(.plain)
      if !query.isEmpty {
        Button {
          query = ""
        } label: {
          Image(systemName: "xmark.circle.fill").foregroundStyle(subtle)
        }.buttonStyle(.plain).accessibilityLabel("Clear search")
      }
    }.padding(.horizontal, 14).frame(width: 166, height: 34).background(surface, in: Capsule())
  }
}

struct Preflight: View {
  @ObservedObject var m: Monitor
  @State var selection: Package?
  @State var previous: Package?
  @State var working = false
  @State var error = ""
  @State var example = false
  init(m: Monitor) {
    self.m = m
    #if CANARY_PREVIEW
      let pair = Self.demo
      _selection = State(initialValue: pair.1)
      _previous = State(initialValue: pair.0)
      _example = State(initialValue: true)
    #endif
  }
  static var demo: (Package, Package) {
    let before = Package(
      name: "Example", version: "1.0", team: "Example", stamp: "", parts: [], marker: false,
      bundleID: "example.demo", declarations: ["Camera"], signals: [])
    let after = Package(
      name: "Example", version: "1.1", team: "Example", stamp: "",
      parts: ["Resources/app.asar"], marker: false, bundleID: "example.demo",
      declarations: ["Camera", "Device ID collection"],
      signals: [Package.inlineLabel])
    return (before, after)
  }
  func fact(_ title: String, _ value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 16) {
      Text(title).foregroundStyle(subtle).frame(width: 164, alignment: .leading)
      Text(value).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
    }
  }
  func choose(older: Bool) {
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [.applicationBundle]
    panel.prompt = older ? "Compare" : "Check"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    working = true
    error = ""
    if !older {
      selection = nil
      previous = nil
      example = false
    }
    DispatchQueue.global(qos: .utility).async {
      let result = Package.scan(url, old: nil)
      DispatchQueue.main.async {
        working = false
        guard let result else {
          error = "Couldn’t read this app. Choose an unpacked .app bundle."
          return
        }
        if older {
          guard result.bundleID != nil, result.bundleID == selection?.bundleID else {
            error = "Choose a version with the same bundle identifier."
            return
          }
          previous = result
        } else {
          selection = result
          let matches = m.journal.packages.values.filter {
            $0.bundleID != nil && $0.bundleID == result.bundleID && $0.version != result.version
          }
          previous = matches.count == 1 ? matches.first : nil
        }
      }
    }
  }
  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        Text(
          "See what changed before you open an update. Canary reads it locally without launching it or adding it to History."
        ).foregroundStyle(subtle)
        HStack {
          Button("Choose app") { choose(older: false) }.buttonStyle(ActionStyle(kind: .primary))
          if selection != nil && !example {
            Button("Compare with another version") { choose(older: true) }.buttonStyle(
              ActionStyle())
          }
          Button("Try example") {
            let pair = Self.demo
            previous = pair.0
            selection = pair.1
            example = true
            error = ""
          }.buttonStyle(ActionStyle())
        }.disabled(working)
        if working { ProgressView("Checking files…").controlSize(.small) }
        if !error.isEmpty { Text(error).foregroundStyle(warning) }
        if let app = selection {
          VStack(alignment: .leading, spacing: 12) {
            HStack {
              Text(app.name).font(.title2.bold())
              Spacer()
              Text(example ? "Simulated update" : "Local scan").note()
            }
            ConcernSummary(assessment: app.assessment(previous: previous))
            Rule().padding(.vertical, 4)
            Text("What Canary found").fontWeight(.semibold).accessibilityAddTraits(.isHeader)
            let newAccess = app.addedAccess(over: previous)
            let names = app.references
            let added = app.newReferences(over: previous)
            fact(
              "Version",
              previous.map { $0.version + " to " + app.version } ?? app.version + " · No comparison"
            )
            if app.incomplete == true || previous?.incomplete == true {
              fact("Partial scan", "Some metadata or archive contents could not be read.")
            }
            if let previous, previous.team != app.team {
              fact("Signing team", previous.team + " to " + app.team)
            }
            if app.watchedBuild { fact("Watchlist", "Version matches the Claude watchlist") }
            if app.marker { fact("Name marker", "Umber Finch name found") }
            if !added.isEmpty {
              fact("New code references", added.joined(separator: ", "))
            } else if !names.isEmpty {
              fact("Code references", names.joined(separator: ", "))
            }
            if !newAccess.isEmpty { fact("New declarations", newAccess.joined(separator: ", ")) }
            if names.isEmpty { fact("Code references", "None found in the items checked") }
            fact("Execution", "Unknown. Canary did not run this app.")
            Reveal(title: "full comparison") {
              Text(plain(app.details(previous: previous))).font(.system(size: 13)).lineSpacing(5)
                .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }.padding(.top, 4)
          }.padding(22).frame(maxWidth: .infinity, alignment: .leading).card()
        }
        Text(
          "A match cannot prove collection or transmission. Other tracking may be present. Checks cover selected metadata, Electron archives and native library references. Code analysis is sampled."
        ).note().fixedSize(horizontal: false, vertical: true)
      }.frame(maxWidth: .infinity, alignment: .leading)
    }
  }
}
