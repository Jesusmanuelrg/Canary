import Foundation
import MachO

// Read only the load commands and symbol tables. Never load the target image.
enum NativeImports {
  static let categories = [
    "_gethostname": "computer name", "_getlogin": "login name", "_NSUserName": "account name",
    "_getifaddrs": "network interfaces", "_SCDynamicStoreCopyProxies": "proxy settings",
    "_CFNetworkCopySystemProxySettings": "proxy settings",
    "_CGEventSourceSecondsSinceLastEventType": "time since input",
    "_CGEventSourceCounterForEventType": "input event counts",
    "_CGWindowListCopyWindowInfo": "window list", "_CGDisplayCreateImage": "screen capture",
    "_CGEventTapCreate": "event tap", "_SecItemCopyMatching": "Keychain queries",
    "_proc_listpids": "process enumeration", "_proc_pidinfo": "process information",
    "_IORegistryEntryCreateCFProperty": "I/O registry properties",
    "_IORegistryEntrySearchCFProperty": "I/O registry properties",
    "_connect": "socket connections", "_sendto": "socket writes",
  ]

  static func inspect(_ url: URL) -> [String] {
    guard
      let meta = try? url.resourceValues(forKeys: [
        .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey,
      ]),
      meta.isRegularFile == true, meta.isSymbolicLink == false, let size = meta.fileSize,
      let file = try? FileHandle(forReadingFrom: url)
    else { return [] }
    defer { try? file.close() }
    func read(_ start: Int, _ length: Int) -> Data? {
      guard start >= 0, length > 0, length <= size, start <= size - length else { return nil }
      do {
        try file.seek(toOffset: UInt64(start))
        let data = try file.read(upToCount: length)
        return data?.count == length ? data : nil
      } catch { return nil }
    }
    func word(_ data: Data, _ i: Int, big: Bool = false) -> Int {
      let x = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: i, as: UInt32.self) }
      return Int(big ? x.bigEndian : x.littleEndian)
    }
    guard let header = read(0, 8) else { return [] }
    var slices = [(0, size)]
    if word(header, 0, big: true) == FAT_MAGIC {
      let count = word(header, 4, big: true)
      guard count <= 8, let arch = read(8, count * 20) else { return [] }
      slices = (0..<count).map {
        (word(arch, $0 * 20 + 8, big: true), word(arch, $0 * 20 + 12, big: true))
      }
    }
    var hits = Set<String>()
    for (base, length) in slices where base + length <= size && length >= 32 {
      guard let h = read(base, 32), word(h, 0) == MH_MAGIC_64 else { continue }
      let bytes = word(h, 20)
      guard bytes <= 1024 * 1024, bytes <= length - 32, let commands = read(base + 32, bytes) else {
        continue
      }
      var cursor = 0
      for _ in 0..<min(4096, word(h, 16)) {
        guard cursor + 8 <= bytes else { break }
        let n = word(commands, cursor + 4)
        guard n >= 8, cursor + n <= bytes else { break }
        defer { cursor += n }
        guard word(commands, cursor) == LC_SYMTAB, n >= 24 else { continue }
        let sym = word(commands, cursor + 8)
        let count = word(commands, cursor + 12)
        let str = word(commands, cursor + 16)
        let len = word(commands, cursor + 20)
        guard count <= 262144, len <= 8 * 1024 * 1024, sym + count * 16 <= length,
          str + len <= length,
          let table = read(base + sym, count * 16), let strings = read(base + str, len)
        else { break }
        for i in stride(from: 0, to: table.count, by: 16) where table[i + 4] == 1 {
          let start = word(table, i)
          guard start < len, strings[start] == 95,
            let end = strings[start..<min(len, start + 80)].firstIndex(of: 0)
          else { continue }
          let name = String(decoding: strings[start..<end], as: UTF8.self)
          if let category = categories[name] {
            hits.insert("Native import · " + category + " (" + name.dropFirst() + ")")
          }
        }
        break
      }
    }
    return hits.sorted()
  }
}
