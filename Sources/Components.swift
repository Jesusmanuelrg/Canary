import Foundation

struct Components {
  private(set) var files = [URL]()
  private(set) var partial = false
  private static let capabilities = [
    "readMacPlatformUuid": "Mac hardware UUID", "listTcpListeners": "Listening TCP ports",
    "currentInputAgeMs": "Time since input", "hardwareKeyGetOrCreate": "Hardware key access",
    "IOPlatformUUID": "Hardware UUID", "CGEventSourceSecondsSinceLastEventType": "Time since input",
    "getifaddrs": "Network interfaces",
  ]

  init(resources: URL, frameworks: URL) {
    let fm = FileManager.default
    var unreadable = false
    func list(_ url: URL) -> [URL] {
      guard fm.fileExists(atPath: url.path) else { return [] }
      do { return try fm.contentsOfDirectory(at: url, includingPropertiesForKeys: nil) } catch {
        unreadable = true
        return []
      }
    }
    let entries = list(resources)
      .sorted { $0.lastPathComponent < $1.lastPathComponent }
    let archives = entries.filter { $0.pathExtension == "asar" }
    partial = archives.count > 16
    files = Array(archives.prefix(16))
    let libraries =
      list(frameworks)
      .filter { $0.pathExtension == "dylib" }
    files += libraries
    files += entries.filter { ["node", "dylib"].contains($0.pathExtension) }
    var visited = 0
    for folder in entries where folder.lastPathComponent.hasSuffix(".asar.unpacked") {
      guard (try? folder.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false,
        let walker = fm.enumerator(
          at: folder, includingPropertiesForKeys: [.isSymbolicLinkKey],
          options: [.skipsHiddenFiles],
          errorHandler: { _, _ in
            unreadable = true
            return false
          })
      else {
        partial = true
        continue
      }
      for case let file as URL in walker {
        visited += 1
        if visited > 4096 {
          partial = true
          break
        }
        if ["node", "dylib"].contains(file.pathExtension) { files.append(file) }
      }
      if visited > 4096 { break }
    }
    partial = partial || unreadable
    files.sort { $0.path < $1.path }
    if files.count > 80 {
      files = Array(files.prefix(80))
      partial = true
    }
  }

  mutating func inspect(root: String) -> [String] {
    var remaining = 768 * 1024 * 1024
    var evidence = Set<String>()
    for file in files {
      guard file.resolvingSymlinksInPath().path.hasPrefix(root),
        let meta = try? file.resourceValues(forKeys: [
          .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey,
        ]),
        meta.isSymbolicLink != true, meta.isRegularFile == true, let size = meta.fileSize,
        size <= remaining, let stream = try? FileHandle(forReadingFrom: file)
      else {
        partial = true
        continue
      }
      defer { try? stream.close() }
      remaining -= size
      let archive = file.pathExtension == "asar"
      let label =
        file.lastPathComponent.range(of: #"^[a-zA-Z0-9._-]{1,80}$"#, options: .regularExpression)
          == nil ? "component" : file.lastPathComponent
      let main = label == "app.asar"
      var needles = archive ? Package.indicators : Self.capabilities
      if archive { needles["4002574122"] = "Known device-check switch identifier" }
      var tail = Data()
      var offset = 0
      var requests = Set<String>()
      do {
        while offset < size {
          guard
            let chunk = try autoreleasepool(invoking: {
              try stream.read(upToCount: min(524288, size - offset))
            }), !chunk.isEmpty
          else {
            partial = true
            break
          }
          autoreleasepool {
            tail.append(chunk)
            let sample = offset < 16 * 1024 * 1024
            if archive && sample && requests.count < 16 {
              for hit in RequestEvidence.findings(tail).sorted() where requests.count < 16 {
                requests.insert(hit)
                evidence.insert(hit + (main ? "" : " · " + label))
              }
            }
            for (name, meaning) in needles {
              if archive && !sample
                && !["umber-finch", "4002574122", "device_check_token"].contains(name)
              {
                continue
              }
              guard let hit = tail.range(of: Data(name.utf8)) else { continue }
              if name == "device_check_token" {
                let context = String(
                  decoding: tail[hit.upperBound..<min(tail.endIndex, hit.upperBound + 192)],
                  as: UTF8.self)
                let post =
                  context.range(
                    of:
                      #"^['"\x60]\s*,\s*\{\s*method\s*:\s*['"]POST['"]\s*,\s*body\s*:\s*JSON\.stringify\("#,
                    options: .regularExpression) != nil
                evidence.insert(
                  label + " · device_check_token"
                    + (post ? " · POST with JSON body" : " · endpoint reference"))
                if !post { continue }
              } else if archive {
                evidence.insert(main || name == "umber-finch" ? meaning : label + " · " + meaning)
              } else {
                evidence.insert(label + " · " + meaning + " (" + name + ")")
              }
              needles.removeValue(forKey: name)
            }
            offset += chunk.count
            tail = Data(tail.suffix(4096))
          }
          if !archive && needles.isEmpty { break }
        }
      } catch { partial = true }
    }
    return evidence.sorted()
  }
}
