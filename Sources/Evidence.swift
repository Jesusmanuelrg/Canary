import Foundation

// Small, deliberately restrictive JavaScript recognizer. Never executes inspected text.
// Only connect a source to a request when its value reaches a supported body expression.
enum RequestEvidence {
  static let prefix = "Request pattern: "
  static let reads = [
    "machineIdSync": "machine ID", "hostname": "computer name",
    "userInfo": "account name", "readMacPlatformUuid": "Mac hardware UUID",
    "currentInputAgeMs": "time since input", "listTcpListeners": "listening TCP ports",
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
    var flow = FlowState()
    var result: String?
    tokens.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) {
      match, _, stop in
      guard let match else { return }
      let first = ns.character(at: match.range.location)
      if first == 47 && match.range.length > 1 { return }
      var word = match.range.length > 80 ? "?" : ns.substring(with: match.range)
      if [34, 39, 96].contains(first) {
        let literal = String(word.dropFirst().dropLast())
        if statement.last == "[", reads[literal] != nil {
          word = "#property:" + literal
        } else {
          word = literal == "body" ? "body" : "#literal"
        }
      }
      if word == "\0" || statement.count >= 256 {
        statement = []
        flow = FlowState()
        return
      }
      if word == ";" {
        if statement.contains("function"), statement.contains("return"), statement.last == ")" {
          return
        }
        flow.record(statement)
        statement = []
        return
      }
      statement.append(word)
      if word == "}", statement.contains("function"), statement.contains("return") {
        flow.record(statement)
        statement = []
        return
      }
      if word == ")", let hit = flow.request(statement) {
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
    if v.count >= 6 && v[1] == "[" && v[2].hasPrefix("#property:") && v[3] == "]" {
      v = [String(v[2].dropFirst(10))] + Array(v.dropFirst(4))
    }
    guard let key = v.first, let kind = reads[key] else { return nil }
    let tail = key == "userInfo" ? ["(", ")", ".", "username"] : ["(", ")"]
    return v.dropFirst().elementsEqual(tail) ? kind : nil
  }
  private struct FlowState {
    var values = [String: String]()
    var functions = [String: String]()

    mutating func record(_ s: [String]) {
      guard !s.isEmpty else { return }
      if let i = s.lastIndex(of: "function"), s.count - i >= 8,
        s[(i + 2)...].starts(with: ["(", ")", "{", "return"]), s.last == "}"
      {
        functions[s[i + 1]] = resolve(s[(i + 6)...].dropLast())
      } else if s.count >= 4, s[0] == "const", s[2] == "=" {
        let rhs = s.dropFirst(3)
        if rhs.starts(with: ["(", ")", "=", ">"]) {
          functions[s[1]] = resolve(rhs.dropFirst(4))
        } else {
          values[s[1]] = resolve(rhs)
        }
      } else if s.contains("{") || s.contains("}") || s.contains("=") || s.contains("function") {
        self = FlowState()
      }
    }

    // Only immutable bindings, zero-argument returns and literal containers propagate.
    func resolve(_ expr: ArraySlice<String>, depth: Int = 0) -> String? {
      guard let first = expr.first, depth < 8 else { return nil }
      if let label = RequestEvidence.source(expr) { return label }
      if expr.count == 1 { return values[first] }
      if expr.count == 3 && expr.suffix(2).elementsEqual(["(", ")"]) { return functions[first] }
      if expr.starts(with: ["JSON", ".", "stringify", "("]), expr.last == ")" {
        return resolve(expr.dropFirst(4).dropLast(), depth: depth + 1)
      }
      if first == "(", expr.last == ")" {
        return resolve(expr.dropFirst().dropLast(), depth: depth + 1)
      }
      guard (first == "{" && expr.last == "}") || (first == "[" && expr.last == "]") else {
        return nil
      }
      for field in split(expr.dropFirst().dropLast()) {
        let value = field.dropFirst().first == ":" ? field.dropFirst(2) : field
        if let label = resolve(value, depth: depth + 1) { return label }
      }
      return nil
    }

    func split(_ input: ArraySlice<String>) -> [ArraySlice<String>] {
      var level = 0
      var start = input.startIndex
      var parts = [ArraySlice<String>]()
      for i in input.indices {
        switch input[i] {
        case "{", "[", "(": level += 1
        case "}", "]", ")": level -= 1
        case "," where level == 0:
          parts.append(input[start..<i])
          start = i + 1
        default: break
        }
        if level < 0 { return [] }
      }
      guard level == 0 else { return [] }
      parts.append(input[start...])
      return parts
    }

    func request(_ s: [String]) -> String? {
      guard let i = s.lastIndex(where: { $0 == "fetch" || $0 == "sendBeacon" || $0 == "axios" }),
        i == 0 || s[i - 1] != "." || s[i] == "sendBeacon"
      else { return nil }
      var call = s.dropFirst(i + 1).dropLast()
      if s[i] == "axios" {
        guard call.starts(with: [".", "post"]) else { return nil }
        call = call.dropFirst(2)
      }
      guard call.first == "(" else { return nil }
      let args = split(call.dropFirst())
      guard args.count >= 2 else { return nil }
      var body = args[1]
      if s[i] == "fetch" {
        guard body.first == "{", body.last == "}" else { return nil }
        let fields = split(body.dropFirst().dropLast()).filter { $0.starts(with: ["body", ":"]) }
        guard fields.count == 1 else { return nil }
        body = fields[0].dropFirst(2)
      }
      guard let kind = resolve(body) else { return nil }
      return RequestEvidence.prefix + kind + " in " + (s[i] == "axios" ? "axios.post" : s[i])
    }
  }
}
