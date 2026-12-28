import Foundation
import zlib

// Only these booleans and setting names may reach the activity log.
enum Privacy {
  static let privateCommand =
    "env CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 CLAUDE_CODE_ENABLE_TELEMETRY=0 claude"
  static func settings(_ bytes: Data) -> String? {
    guard let object = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
      return nil
    }
    let env = object["env"] as? [String: Any] ?? [:]
    let required = [
      "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
      "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1", "CLAUDE_CODE_ENABLE_TELEMETRY": "0",
      "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA": "0", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS": "1",
    ]
    let missing = required.keys.filter { env[$0] as? String != required[$0] }.sorted()
    return missing.isEmpty
      ? "All six local opt-out values present"
      : "Different or missing: " + missing.joined(separator: ", ")
  }
  static func gate(_ bytes: Data) -> String? {
    guard bytes.count > 10, bytes.prefix(4) == Data([67, 76, 70, 3]), bytes[8] == 31,
      bytes[9] == 139
    else { return nil }
    var stream = z_stream()
    guard inflateInit2_(&stream, 31, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK
    else { return nil }
    defer { inflateEnd(&stream) }
    let limit = 2 * 1024 * 1024
    var output = Data(count: limit)
    let result = bytes.withUnsafeBytes { (src: UnsafeRawBufferPointer) in
      output.withUnsafeMutableBytes { (dst: UnsafeMutableRawBufferPointer) in
        stream.next_in = UnsafeMutablePointer(
          mutating: src.bindMemory(to: Bytef.self).baseAddress!.advanced(by: 8))
        stream.avail_in = uInt(bytes.count - 8)
        stream.next_out = dst.bindMemory(to: Bytef.self).baseAddress!
        stream.avail_out = uInt(limit)
        return inflate(&stream, Z_FINISH)
      }
    }
    guard result == Z_STREAM_END else { return nil }
    output.count = Int(stream.total_out)
    guard let groups = try? JSONSerialization.jsonObject(with: output) as? [String: Any] else {
      return nil
    }
    for case let group as [String: Any] in groups.values {
      if let item = group["4002574122"] as? [String: Any], let value = item["value"] as? Bool {
        return value ? "On" : "Off"
      }
    }
    return "Absent"
  }
}

extension Monitor {
  func inspectPrivacy() {
    guard !paused, watchLocalPrivacy else { return }
    let home = FileManager.default.homeDirectoryForCurrentUser
    let paths = [".claude/settings.json", "Library/Application Support/Claude/fcache"]
    for (index, path) in paths.enumerated() {
      let name = index == 0 ? "claude" : "Claude"
      guard watches(name) else { continue }
      let url = home.appendingPathComponent(path)
      let meta = try? url.resourceValues(forKeys: [
        .contentModificationDateKey, .isRegularFileKey, .fileSizeKey,
      ])
      let stamp = meta?.contentModificationDate ?? Date.distantPast
      if stamps[index] == stamp { continue }
      stamps[index] = stamp
      if meta == nil && journal.privacy?[name] == nil { continue }
      let read = meta?.isRegularFile == true && (meta?.fileSize ?? 0) <= 1_048_576
      let data = read ? try? Data(contentsOf: url) : nil
      let value = data.flatMap(index == 0 ? Privacy.settings : Privacy.gate) ?? "Unavailable"
      let previous = journal.privacy?[name]
      if previous == value { continue }
      if journal.privacy == nil { journal.privacy = [:] }
      journal.privacy?[name] = value
      let warning = index == 0 ? (previous != nil && !value.hasPrefix("All six")) : value == "On"
      let detail =
        index == 0
        ? value : "Umber Finch cached flag · " + value + " · Does not establish execution or upload"
      notify([
        Entry(
          kind: index == 0 ? "Privacy settings" : "Device check", app: name, detail: detail,
          alert: warning)
      ])
      save()
    }
  }
}
