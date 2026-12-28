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
  static func detect(_ data: Data) -> String? { findings(data).sorted().first }
  static func findings(_ data: Data) -> Set<String> {
    var results = Set<String>()
    guard reads.keys.contains(where: { data.range(of: Data($0.utf8)) != nil }),
      ["fetch", "sendBeacon", "axios"].contains(where: { data.range(of: Data($0.utf8)) != nil })
    else { return [] }
    // Bound tokenization on large or generated bundles. Skip excess candidates.
    var budget = 32
    for name in reads.keys.sorted() {
      let needle = Data(name.utf8)
      var cursor = data.startIndex
      while cursor < data.endIndex, let hit = data.range(of: needle, in: cursor..<data.endIndex) {
        let start = max(data.startIndex, hit.lowerBound - 2048)
        let end = min(data.endIndex, hit.upperBound + 2048)
        results.formUnion(parse(String(decoding: data[start..<end], as: UTF8.self)))
        budget -= 1
        if budget == 0 { return results }
        cursor = hit.upperBound
      }
    }
    return results
  }
  private static func parse(_ text: String) -> Set<String> {
    let ns = text as NSString
    var statement = [String]()
    var flow = FlowState()
    var result = Set<String>()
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
        if statement.first == "function", statement.last == ")" {
          return
        }
        flow.record(statement)
        statement = []
        return
      }
      statement.append(word)
      if word == "}", statement.first == "function",
        statement.filter({ $0 == "{" }).count == statement.filter({ $0 == "}" }).count
      {
        if statement.count > 3 && statement[3] == ")" { flow.record(statement) }
        statement = []
        return
      }
      if word == ")" {
        let found = flow.requests(statement)
        result.formUnion(found)
        if !found.isEmpty, statement.starts(with: ["if", "("]),
          let end = statement.firstIndex(of: "{"), end > 4,
          statement[end - 1] == ")",
          statement[2..<end].contains(where: {
            ["getBooleanValue", "isFeatureEnabled", "checkGate", "getBoolean", "variation"]
              .contains($0)
          })
        {
          result.insert("Feature check around request · activation and remote control unknown")
        }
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
    var values = [String: Set<String>]()
    var functions = [String: Set<String>]()
    var forwarders = [String: ([Int], String)]()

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
    func resolve(_ expr: ArraySlice<String>, depth: Int = 0) -> Set<String> {
      guard let first = expr.first, depth < 8 else { return [] }
      if let label = RequestEvidence.source(expr) { return [label] }
      if expr.count == 1 { return values[first] ?? [] }
      if expr.count == 3 && expr.suffix(2).elementsEqual(["(", ")"]) {
        return functions[first] ?? []
      }
      if expr.starts(with: ["JSON", ".", "stringify", "("]), expr.last == ")" {
        return resolve(expr.dropFirst(4).dropLast(), depth: depth + 1)
      }
      if first == "(", expr.last == ")" {
        return resolve(expr.dropFirst().dropLast(), depth: depth + 1)
      }
      guard (first == "{" && expr.last == "}") || (first == "[" && expr.last == "]") else {
        return []
      }
      var found = Set<String>()
      for field in split(expr.dropFirst().dropLast()) {
        let value = field.dropFirst().first == ":" ? field.dropFirst(2) : field
        found.formUnion(resolve(value, depth: depth + 1))
      }
      return found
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

    mutating func requests(_ s: [String]) -> Set<String> {
      // A simple named wrapper may pass a parameter into the request body.
      if s.first == "function", s.count > 9, s[2] == "(", let end = s.firstIndex(of: ")"),
        end > 3, end + 1 < s.count, s[end + 1] == "{"
      {
        let params = split(s[3..<end])
        let call = Array(s.dropFirst(end + 2))
        guard params.count <= 8, params.allSatisfy({ $0.count == 1 }),
          let (body, api) = Self.requestBody(call)
        else { return [] }
        var local = FlowState()
        var indexes = [Int]()
        for (i, param) in params.enumerated() {
          local.values[param.first!] = ["parameter"]
          if local.resolve(body).contains("parameter") {
            indexes.append(i)
          }
          local.values.removeAll()
        }
        forwarders[s[1]] = (indexes, api)
        return FlowState().resolve(body).mapLabels(api)
      }
      if let (body, api) = Self.requestBody(s) { return resolve(body).mapLabels(api) }
      if s.count > 3, let (indexes, api) = forwarders[s[0]], s[1] == "(" {
        let args = split(s.dropFirst(2).dropLast())
        var labels = Set<String>()
        for index in indexes where args.indices.contains(index) {
          labels.formUnion(resolve(args[index]))
        }
        return labels.mapLabels(api)
      }
      return []
    }

    static func requestBody(_ s: [String]) -> (ArraySlice<String>, String)? {
      guard let i = s.lastIndex(where: { $0 == "fetch" || $0 == "sendBeacon" || $0 == "axios" }),
        i == 0 || s[i - 1] != "." || s[i] == "sendBeacon"
      else { return nil }
      var call = s.dropFirst(i + 1).dropLast()
      if s[i] == "axios" {
        guard call.starts(with: [".", "post"]) else { return nil }
        call = call.dropFirst(2)
      }
      guard call.first == "(" else { return nil }
      let args = FlowState().split(call.dropFirst())
      guard args.count >= 2 else { return nil }
      var body = args[1]
      if s[i] == "fetch" {
        guard body.first == "{", body.last == "}" else { return nil }
        let fields = FlowState().split(body.dropFirst().dropLast()).filter {
          $0.starts(with: ["body", ":"])
        }
        guard fields.count == 1 else { return nil }
        body = fields[0].dropFirst(2)
      }
      return (body, s[i] == "axios" ? "axios.post" : s[i])
    }
  }
}

extension Set where Element == String {
  fileprivate func mapLabels(_ api: String) -> Set<String> {
    Set(map { RequestEvidence.prefix + $0 + " in " + api })
  }
}
