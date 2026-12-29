import CryptoKit
import Foundation

struct Flow: Identifiable, Equatable {
  let name: String, pid: Int, transport: String, peer: String, port: String, local: String
  let received: Int64, sent: Int64
  var id: String { "\(pid)|\(transport)|\(local)|\(peer)|\(port)" }
  var route: String { "\(name)|\(transport)|\(peer)|\(port)" }
  var service: String {
    switch port {
    case "443": return transport.hasPrefix("udp") ? "Possible QUIC" : "Possible HTTPS"
    case "80": return "Possible HTTP"
    case "53": return "Possible DNS"
    case "22": return "Possible SSH"
    default: return "Unknown service"
    }
  }
}

struct Sample {
  var name = "", pid = 0, flows = [Flow]()
  mutating func parse(_ line: String) {
    let c = line.components(separatedBy: ",")
    guard c.count >= 4 else { return }
    guard let split = c[0].range(of: "<->") else {
      name = ""
      pid = 0
      let key = c.dropLast(4).joined(separator: ",")
      guard let dot = key.lastIndex(of: "."), let p = Int(key[key.index(after: dot)...]) else {
        return
      }
      pid = p
      name = String(key[..<dot])
      return
    }
    guard !name.isEmpty, c[1] != "Listen", c[1] != "Closed", c[1] != "TimeWait" else { return }
    let proto = String(c[0].prefix(4))
    let remote = c[0][split.upperBound...]
    guard ["tcp4", "tcp6", "udp4", "udp6"].contains(proto),
      let sep = remote.lastIndex(of: proto.hasSuffix("6") ? "." : ":")
    else { return }
    let host = String(remote[..<sep])
    let port = String(remote[remote.index(after: sep)...])
    guard !host.isEmpty, !host.hasPrefix("127."), !["*", "::1", "::", "0.0.0.0"].contains(host),
      !host.hasPrefix("::ffff:127."), UInt16(port) != nil
    else { return }
    flows.append(
      Flow(
        name: name, pid: pid, transport: proto, peer: host, port: port,
        local: String(c[0][..<split.lowerBound]), received: Int64(c[2]) ?? 0, sent: Int64(c[3]) ?? 0
      ))
  }
}

struct Meter {
  var previous = [String: Flow]()
  var primed = false
  mutating func update(_ flows: [Flow]) -> (Int64, Int64) {
    var up: Int64 = 0
    var down: Int64 = 0
    var next = [String: Flow]()
    for f in flows where next[f.id] == nil {
      if primed {
        up += max(0, f.sent - (previous[f.id]?.sent ?? 0))
        down += max(0, f.received - (previous[f.id]?.received ?? 0))
      }
      next[f.id] = f
    }
    previous = next
    primed = true
    return (up, down)
  }
}

enum Concern: String, Codable {
  case routine = "Routine"
  case review = "Worth reviewing"
  case high = "High concern"
}

struct Entry: Codable, Identifiable {
  func needsAttention(includeNewAddresses: Bool, volume: Bool = false) -> Bool {
    guard alert else { return false }
    switch kind {
    case "Installed", "Updated", "Removed": return false
    case "New peer": return includeNewAddresses
    case "Volume spike", "Large upload": return volume
    default: return true
    }
  }
  var id = UUID(), date = Date()
  let kind: String, app: String, detail: String, alert: Bool
  var inventoryKey: String?
  var observedKey: String?
  var routeKey: String?
  var concern: Concern?
  var formerTeam: String?
  var currentTeam: String?
}
func retained(_ rows: [Entry], now: Date = Date(), days: Int = 7) -> [Entry] {
  let live = rows.filter { now.timeIntervalSince($0.date) < Double(days) * 86400 }
  guard live.count > 2000 else { return live }
  var reserved = live.lazy.filter { $0.inventoryKey != nil }.prefix(256).count
  var capacity = 2000
  return live.filter { row in
    if row.inventoryKey != nil && reserved > 0 { reserved -= 1 }
    guard capacity > reserved else { return false }
    capacity -= 1
    return true
  }
}
func alias(_ input: String, key: SymmetricKey) -> String {
  HMAC<SHA256>.authenticationCode(for: Data(input.utf8), using: key).prefix(6).map {
    String(format: "%02x", $0)
  }.joined()
}
enum Scrub {
  private static let mark = #"(?:\\{0,8}["'])?"#
  private static let quoted = #"(?:"(?:\\.|[^"\\])*"|'[^']*'|\\"(?:[^"\\]|\\[^"\\]|\\{2}(?:\\["\\]|[^"\\]))*\\")"#
  private static let secret =
    #"(?:\#(quoted)|\[[^\]]*\]|[^,;}\r\n]+)"#
  static let rules: [(String, NSRegularExpression)] = [
    (
      "PRIVATE KEY",
      #"(?s)-----BEGIN [^-\n]*PRIVATE KEY-----.*?(?:-----END [^-\n]*PRIVATE KEY-----|\z)"#
    ),
    (
      "HEADER",
      #"(?im)\b(?:authorization|cookie|set-cookie|x-(?:api|auth)-key|proxy-authorization)\s*:[^\r\n]+"#
    ),
    (
      "CONNECTION",
      #"(?i)\b(?:postgres(?:ql)?|mysql|redis[s]?|mongodb(?:\+srv)?|amqps?|sftp|smb|wss?|file)://[^\s<>"]+"#
    ),
    ("CONNECTION", #"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s/@<>"]{1,512}@[^\s<>"]+"#),
    (
      "SECRET",
      #"(?im)(?:^|\s)--[\w-]{0,40}(?:password|passwd|secret|token|(?:api|access|private)[-_]key)(?:=|\s+)(?:\#(quoted)|\S+)"#
    ),
    (
      "SECRET",
      #"(?im)(?:^|\s)(?:-u|--user)(?:=|\s+)(?!\d+:\d+\b)(?:"[^"\s:]+:[^"\r\n]*"|'[^'\s:]+:[^'\r\n]*'|[^\s"':]+:\S+)"#
    ),
    ("SECRET", #"(?i)(?<=[?&])(?:code|sig|signature|key|auth)=[^\s&"'<>]+"#),
    (
      "SECRET",
      #"(?i)\#(mark)\b(?:session(?:[_-]?id)?|refresh[_-]?token|client[_-]?secret|authorization|cookie|passphrase|pin|otp|(?:private|signing|encryption|auth)[_-]?key|x-(?:api|auth)-key|pwd)\#(mark)\s*[:=]\s*\#(secret)"#
    ),
    (
      "SECRET",
      #"(?i)\#(mark)\b[\w-]{0,80}(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|credential)[\w-]{0,80}\#(mark)\s*[:=]\s*\#(secret)"#
    ),
    (
      "TOKEN",
      #"(?i)\b(?:bearer\s+\S+|(?:AIza|glpat-|npm_|pypi-|hf_|rk_live_|sk_live_|[sr]k_test_|whsec_|xapp-|ya29\.|shp(?:at|ca|pa|ss)_|ASIA|sk-|gh[pousr]_|github_pat_|xox[baprs]-|AKIA)[a-z0-9._-]{8,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)"#
    ),
    (
      "REPOSITORY",
      #"(?i)(?<![\w.@/-])(?:[\w.-]{1,128}@[\w.-]{1,255}:(?=[^\s"'<>]*(?:/|\.git\b))|[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}:(?=[^\s"'<>]*\.git\b))[^\s"'<>,;)]+"#
    ),
    ("IDENTITY", #"(?i)\\{0,8}["']name\\{0,8}["']\s*:\s*\#(quoted)"#),
    (
      "IDENTITY",
      #"(?i)\#(mark)\b(?:[a-z]+[_-])?(?:contact|phone|(?:first|last|given|family|display|real)[_ -]?name)\#(mark)\s*[:=]\s*(?:\#(quoted)|[^,;\r\n]+)"#
    ),
    (
      "CONTEXT",
      #"(?i)["']?\b(?:client|project|workspace|tenant|organization|repository|repo|team|customer)(?:[_-]?(?:name|id))?["']?(?:\s*[:=]\s*|[ \t]+)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[\w./@+-]+)"#
    ),
    (
      "DEVICE",
      #"(?i)["']?\b(?:hardware[_ -]?uuid|serial[_ -]?number|machine[_ -]?id|device[_ -]?(?:id|uuid|name)|advertising[_ -]?id|fingerprint|imei|udid|idfa|ssid|bssid|host(?:name)?|user(?:name)?|full[_ -]?name|account[_ -]?id|latitude|longitude|location|proxy|address)["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^,;\r\n]+)"#
    ),
    ("DEVICE", #"(?i)\b(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}\b"#),
    (
      "ACCOUNT",
      #"(?im)\b(?:user(?:name)?|account|host(?:name)?|ssid|serial(?:number)?|device[_-]?id)\s*[:=]\s*[^,;\r\n]+"#
    ),
    ("PATH", #"(?i)(?:~|\$HOME|%USERPROFILE%)[/\\][^\n\r\"<>]+"#),
    ("PATH", #"(?i)\b[a-z]:\\[^\r\n\"<>]+"#),
    ("URL", #"(?i)\b(?:https?|ssh|ftp)://[^\s<>"]+"#),
    ("PATH", #"/(?:Users|home|Volumes|private|var|etc|opt|tmp)/[^\n\r\"<>]+"#),
    ("EMAIL", #"(?i)[\w.+-]{1,128}%40[\w.-]{1,255}(?:\.|%2e)[a-z]{2,}"#),
    ("EMAIL", #"(?<![\w.%+-])[\w.%+-]{1,128}@[\w.-]{1,255}\.[a-zA-Z]{2,}"#),
    (
      "IP",
      #"(?i)(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<![\w:])(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}(?![\w:]))"#
    ),
    ("ID", #"(?i)\b(?:[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}|[a-f0-9]{24,})\b"#),
    (
      "HOST",
      #"(?i)\b(?:[a-z0-9][a-z0-9-]{0,62}\.){1,12}(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\b"#
    ),
    ("NUMBER", #"(?<!\w)\+?\d[\d ()-]{7,40}\d(?!\w)"#),
  ].map { ($0.0, try! NSRegularExpression(pattern: $0.1)) }
  static func run(_ input: String, hiding custom: String = "") -> (String, Int) {
    var text = input
    var count = 0
    let names = custom.split(separator: ",").prefix(32).map {
      String($0).trimmingCharacters(in: .whitespaces)
    }.filter { !$0.isEmpty }.sorted { $0.count > $1.count }
    for (label, re) in rules {
      let range = NSRange(text.startIndex..., in: text)
      let matches = re.matches(in: text, range: range)
      guard !matches.isEmpty else { continue }
      count += matches.count
      let buffer = NSMutableString(string: text)
      for match in matches.reversed() {
        buffer.replaceCharacters(in: match.range, with: "[\(label)]")
      }
      text = buffer as String
    }
    if !names.isEmpty,
      let re = try? NSRegularExpression(
        pattern: names.map(NSRegularExpression.escapedPattern).joined(separator: "|"),
        options: .caseInsensitive)
    {
      let range = NSRange(text.startIndex..., in: text)
      count += re.numberOfMatches(in: text, range: range)
      text = re.stringByReplacingMatches(in: text, range: range, withTemplate: "[HIDDEN]")
    }
    return (text, count)
  }
}

extension Flow {
  // A private address may be on a VPN or forward data to another network.
  var privateAddress: Bool {
    let a = peer.lowercased().components(separatedBy: "%")[0]
    if a.contains(":") && !a.hasPrefix("::ffff:") {
      let lead = UInt16(a.prefix(while: { $0 != ":" }), radix: 16) ?? 0
      return lead & 0xfe00 == 0xfc00 || lead & 0xffc0 == 0xfe80
    }
    let parts = a.replacingOccurrences(of: "::ffff:", with: "").split(separator: ".").compactMap {
      Int($0)
    }
    guard parts.count == 4 else { return false }
    return parts[0] == 10 || (parts[0] == 172 && (16...31).contains(parts[1]))
      || (parts[0] == 192 && parts[1] == 168) || (parts[0] == 169 && parts[1] == 254)
      || (parts[0] == 100 && (64...127).contains(parts[1]))
  }
}

struct Volume {
  var samples: [(Date, Int64)] = []
  var start: Date?
  var last: Date?
  var recent: Int64 = 0
  var typical: Int64?
  var high: Bool {
    guard let typical else { return false }
    return recent >= 262144 && Double(recent) >= Double(typical) * 4
  }
  var label: String {
    if recent == 0 { return "Quiet" }
    if high { return "Higher than usual" }
    return typical == nil ? "Learning" : "No spike"
  }
  mutating func record(_ sent: Int64, at time: Date) {
    if let last, time.timeIntervalSince(last) > 45 || time < last { self = Volume() }
    if start == nil { start = time }
    last = time
    if sent > 0 { samples.append((time, sent)) }
    samples.removeAll { time.timeIntervalSince($0.0) >= 1860 }
    var buckets = [Int64](repeating: 0, count: 31)
    for (date, n) in samples {
      let i = Int(time.timeIntervalSince(date) / 60)
      if buckets.indices.contains(i) { buckets[i] += n }
    }
    recent = buckets[0]
    let complete = min(31, Int(time.timeIntervalSince(start!) / 60))
    let active = buckets.prefix(complete).dropFirst().filter { $0 > 0 }.sorted()
    guard active.count >= 5 else {
      typical = nil
      return
    }
    let lo = active[(active.count - 1) / 2]
    let hi = active[active.count / 2]
    typical = lo + (hi - lo) / 2
  }
}

struct ChangeWindow {
  let change: Entry
  let routes: Int, spikes: Int
  let comparison: (minutes: Int, before: Int, after: Int)?
  let pairedAfterPrivacyChange: Bool
  let matchedUploads: Int

  init?(events: [Entry], inventoryKey: String, now: Date = Date()) {
    let changes: Set<String> = [
      "Updated", "Installed", "Finch marker", "Affected build", "Signer changed", "New access",
      "Telemetry clues", "Removed",
    ]
    func same(_ event: Entry) -> Bool {
      event.inventoryKey == inventoryKey && changes.contains(event.kind)
    }
    guard let change = events.first(where: same), change.kind != "Removed" else { return nil }
    self.change = change
    let span = min(86400, max(0, now.timeIntervalSince(change.date)))
    var routes = 0
    var spikes = 0
    var before = 0
    var after = 0
    var lastRoute: Date?
    var lastSpike: Date?
    var paired = false
    var firstSeen = [String: Date]()
    var uploads = [(String, Date)]()
    var validBaseline = change.kind != "Installed"
    for event in events {
      let delta = event.date.timeIntervalSince(change.date)
      guard event.date <= now, delta != 0 else { continue }
      if delta < 0 && delta >= -span && same(event) { validBaseline = false }
      guard event.observedKey == inventoryKey else { continue }
      if delta > 0, delta <= span, let route = event.routeKey {
        if event.kind == "New peer" { firstSeen[route] = event.date }
        if event.kind == "Large upload" { uploads.append((route, event.date)) }
      }
      guard event.kind == "New peer" || event.kind == "Volume spike" else { continue }
      if delta < 0 {
        if delta >= -span && event.kind == "New peer" { before += 1 }
        continue
      }
      if event.kind == "New peer" {
        routes += 1
        if delta <= span {
          after += 1
          lastRoute = event.date
        }
      } else {
        spikes += 1
        if delta <= span { lastSpike = event.date }
      }
      if let lastRoute, let lastSpike, abs(lastRoute.timeIntervalSince(lastSpike)) <= 600 {
        paired = true
      }
    }
    matchedUploads =
      uploads.filter { route, date in
        guard let seen = firstSeen[route] else { return false }
        return (0...600).contains(date.timeIntervalSince(seen))
      }.count
    self.routes = routes
    self.spikes = spikes
    comparison =
      validBaseline && span >= 3600 && before > 0
      ? (Int(span / 60), before, after) : nil
    pairedAfterPrivacyChange =
      paired
      && ["New access", "Telemetry clues", "Finch marker", "Affected build"].contains(change.kind)
  }

  var summary: String {
    var lines = [
      "New routes recorded  " + String(routes) + "     Traffic spikes  " + String(spikes)
    ]
    if let comparison {
      lines.append(
        "The new route count was \(comparison.before) before the change and \(comparison.after) after, measured over \(comparison.minutes) minutes each. Sampling gaps can affect counts."
      )
    }
    if matchedUploads > 0 {
      lines.append(
        "Large uploads on a newly observed route within ten minutes of first seeing it: \(matchedUploads). Same installation, address, port and protocol. The payload and reason are unknown."
      )
    } else if pairedAfterPrivacyChange {
      lines.append(
        "A new route and a spike occurred within ten minutes of each other after this privacy change. Check for an upload or sync. The payload is unknown."
      )
    } else if routes + spikes == 0 {
      lines.append("No matching events recorded. This does not rule out traffic.")
    }
    return lines.joined(separator: "\n")
  }
}

// A structural preview. Only fixed field categories and container shape survive.
enum PayloadPreview {
  static let example = """
    {
      "event": "editor_opened",
      "device_id": "sample-mac-897",
      "email": "sam@example.org",
      "network": {
        "ip": "192.0.2.78",
        "ssid": "Sample office"
      },
      "keypress_count": 43
    }
    """
  static func category(_ key: String) -> String {
    switch key.lowercased().filter({ $0.isLetter || $0.isNumber }) {
    case "deviceid", "serialnumber", "machineid", "hardwareuuid", "fingerprint", "udid":
      return "device"
    case "ip", "ipaddress", "ssid", "network", "proxy", "hostname", "macaddress": return "network"
    case "email", "user", "userid", "name", "account", "phone": return "identity"
    case "event", "keypresscount", "clicks", "activity", "timestamp": return "activity"
    case "password", "token", "apikey", "authorization", "cookie", "session": return "secret"
    case "latitude", "longitude", "location", "gps": return "location"
    default: return "field"
    }
  }
  static func mask(_ input: String) -> (String, Int)? {
    guard input.utf8.count <= 131072,
      let root = try? JSONSerialization.jsonObject(with: Data(input.utf8))
    else { return nil }
    var count = 0
    func visit(_ node: Any, _ depth: Int) throws -> Any {
      guard depth <= 32 else { throw CocoaError(.coderInvalidValue) }
      if let dict = node as? [String: Any] {
        var output = [String: Any]()
        for (index, key) in dict.keys.sorted().enumerated() {
          output[String(format: "%03d", index + 1) + "_" + category(key)] = try visit(
            dict[key]!, depth + 1)
        }
        return output
      }
      if let array = node as? [Any] { return try array.map { try visit($0, depth + 1) } }
      count += 1
      return "[hidden]"
    }
    guard let result = try? visit(root, 0),
      let data = try? JSONSerialization.data(
        withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
    else { return nil }
    return (String(decoding: data, as: UTF8.self), count)
  }
}
