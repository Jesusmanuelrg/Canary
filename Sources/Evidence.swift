import Foundation

// Small, deliberately restrictive JavaScript recognizer. Never executes inspected text.
// Match a direct read or an adjacent immutable binding in the actual body expression.
enum RequestEvidence {
  static let prefix = "Request pattern: "
  static let reads = [
    "machineIdSync": "machine ID", "hostname": "computer name",
    "userInfo": "account name",
  ]
  private static let tokens = try! NSRegularExpression(
    pattern:
      #"(?s)//[^\r\n]*|/\*.*?(?:\*/|\z)|"(?:\\.|[^"\\])*+"?|'(?:\\.|[^'\\])*+'?|`(?:\\.|[^`\\])*+`?|[a-zA-Z_$][a-zA-Z0-9_$]*|[^\s]"#
  )
  static func detect(_ data: Data) -> String? {
    guard reads.keys.contains(where: { data.range(of: Data($0.utf8)) != nil }),
      ["fetch", "sendBeacon", "axios"].contains(where: { data.range(of: Data($0.utf8)) != nil })
    else { return nil }
    // Bound tokenization on large or generated bundles. Skip excess candidates.
    var budget = 32
    for name in reads.keys.sorted() {
      let needle = Data(name.utf8)
      var cursor = data.startIndex
      while cursor < data.endIndex, let hit = data.range(of: needle, in: cursor..<data.endIndex) {
        let start = max(data.startIndex, hit.lowerBound - 2048)
        let end = min(data.endIndex, hit.upperBound + 2048)
        if let result = parse(String(decoding: data[start..<end], as: UTF8.self)) { return result }
        budget -= 1
        if budget == 0 { return nil }
        cursor = hit.upperBound
      }
    }
    return nil
  }
  private static func parse(_ text: String) -> String? {
    let ns = text as NSString
    var statement = [String]()
    var previous = [String]()
    var result: String?
    tokens.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) {
      match, _, stop in
      guard let match else { return }
      let first = ns.character(at: match.range.location)
      if first == 47 && match.range.length > 1 { return }
      var word = match.range.length > 80 ? "?" : ns.substring(with: match.range)
      if [34, 39, 96].contains(first) {
        word = ["'body'", "\"body\""].contains(word) ? "body" : "#literal"
      }
      if word == ";" || word == "\0" {
        previous = word == ";" ? statement : []
        statement = []
        return
      }
      if statement.count >= 256 {
        statement.removeFirst(128)
        previous = []
      }
      statement.append(word)
      if word == ")", let hit = matchCall(statement, previous) {
        result = hit
        stop.pointee = true
      }
    }
    return result
  }

  private static func source(_ value: ArraySlice<String>) -> String? {
    guard (3...8).contains(value.count) else { return nil }
    var v = Array(value)
    if v.count >= 5 && v[1] == "." { v.removeFirst(2) }
    guard let key = v.first, let kind = reads[key] else { return nil }
    let tail = key == "userInfo" ? ["(", ")", ".", "username"] : ["(", ")"]
    return v.dropFirst().elementsEqual(tail) ? kind : nil
  }
  private static func matchCall(_ s: [String], _ previous: [String]) -> String? {
    guard let i = s.lastIndex(where: { $0 == "fetch" || $0 == "sendBeacon" || $0 == "axios" }),
      s.count - i >= 7
    else { return nil }
    let api = s[i]
    var body = s[(i + 1)..<s.count - 1]
    if api == "axios" {
      guard body.starts(with: [".", "post"]) else { return nil }
      body = body.dropFirst(2)
    }
    guard body.first == "(", let comma = body.firstIndex(of: ","),
      comma - body.startIndex == 2
    else { return nil }
    body = body[(comma + 1)...]
    if api == "fetch" {
      guard body.first == "{", body.last == "}", let field = body.firstIndex(of: "body"),
        field > body.startIndex, ["{", ","].contains(s[field - 1]),
        body[field...].starts(with: ["body", ":"])
      else { return nil }
      body = body.dropLast()[(field + 2)...]
    }
    if body.starts(with: ["JSON", ".", "stringify", "("]), body.last == ")" {
      body = body.dropFirst(4).dropLast()
    } else if api == "fetch" {
      return nil
    }
    let binding = previous
    let endpoint = api == "axios" ? "axios.post" : api
    var variable: String?
    var bound: String?
    if let k = binding.lastIndex(of: "const"), binding.count - k >= 6, binding[k + 2] == "=" {
      variable = binding[k + 1]
      bound = source(binding[(k + 3)...])
    }
    if body.first != "{" {
      if body.count == 1, body.first == variable, let bound {
        return prefix + bound + " in " + endpoint
      }
      return nil
    }
    guard body.last == "}" else { return nil }
    let fields = body.dropFirst().dropLast()
    guard !fields.contains("{"), !fields.contains("["), !fields.contains("=") else { return nil }
    for field in fields.split(separator: ",") {
      let value = field.count >= 3 && field.dropFirst().first == ":" ? field.dropFirst(2) : field
      if let kind = source(value) { return prefix + kind + " in " + endpoint }
      if value.count == 1, value.first == variable, let bound {
        return prefix + bound + " in " + endpoint
      }
    }
    return nil
  }
}
