import Foundation

// Only join direct sibling imports to a complete, single-export module. Never resolve a path from code.
enum ModuleEvidence {
  static let prefix = "Module evidence · "
  static let export = try! NSRegularExpression(
    pattern:
      #"^\s*export\s+function\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\{\s*return[ \t]+((?:[\w$]+\.)?[\w$]+\(\)(?:\.username)?)\s*;?\s*\}\s*$"#
  )
  static let dependency = try! NSRegularExpression(
    pattern:
      #"^\s*import\s*\{\s*([\w$]+)(?:\s+as\s+([\w$]+))?\s*\}\s*from\s*['"]\./([\w.-]+\.m?js)['"]\s*;\s*"#
  )

  static func inspect(_ modules: [String: String]) -> [String] {
    var hits = Set<String>()
    for (name, code) in modules {
      let text = code as NSString
      guard
        let match = dependency.firstMatch(
          in: code, range: NSRange(location: 0, length: text.length))
      else { continue }
      let file = text.substring(with: match.range(at: 3))
      guard let source = modules[file], name != file else { continue }
      let original = source as NSString
      guard
        let body = export.firstMatch(
          in: source, range: NSRange(location: 0, length: original.length)),
        original.substring(with: body.range(at: 1)) == text.substring(with: match.range(at: 1))
      else { continue }
      let alias = text.substring(
        with: match.range(at: match.range(at: 2).location == NSNotFound ? 1 : 2))
      let read = original.substring(with: body.range(at: 2))
      let rest = text.substring(from: NSMaxRange(match.range))
      let unlinked = RequestEvidence.findings(Data(rest.utf8))
      let joined = "function " + alias + "(){return " + read + "}" + rest
      for hit in RequestEvidence.findings(Data(joined.utf8)).subtracting(unlinked) {
        hits.insert(prefix + file + " → " + name + " · " + hit)
      }
    }
    return hits.sorted()
  }
}
