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
  private static let sinks = ["fetch", "sendBeacon", "axios"]
  private static let tokens = try! NSRegularExpression(
    pattern:
      #"(?s)//[^\r\n]*|/\*.*?(?:\*/|\z)|"(?:\\.|[^"\\])*+"?|'(?:\\.|[^'\\])*+'?|`(?:\\.|[^`\\])*+`?|[a-zA-Z_$][a-zA-Z0-9_$]*|[^\s]"#
  )
  static func detect(_ data: Data) -> String? { findings(data).sorted().first }
  static func findings(_ data: Data) -> Set<String> {
    var results = Set<String>()
    func mentionsSink(_ part: Data) -> Bool {
      sinks.contains { part.range(of: Data($0.utf8)) != nil }
    }
    let present = reads.keys.sorted().filter { data.range(of: Data($0.utf8)) != nil }
    guard !present.isEmpty, mentionsSink(data) else { return [] }
    // Bound tokenization on large or generated bundles. Reads far from any request cost nothing.
    var budget = 32
    for name in present {
      let needle = Data(name.utf8)
      var cursor = data.startIndex
      while cursor < data.endIndex, let hit = data.range(of: needle, in: cursor..<data.endIndex) {
        cursor = hit.upperBound
        let start = max(data.startIndex, hit.lowerBound - 2048)
        let end = min(data.endIndex, hit.upperBound + 2048)
        let window = data[start..<end]
        guard mentionsSink(window) else { continue }
        for part in tokenize(String(decoding: window, as: UTF8.self)) {
          var flow = RequestFlow(part)
          results.formUnion(flow.run())
        }
        budget -= 1
        if budget == 0 { return results }
      }
    }
    return results
  }

  // Splits at NUL bytes so unrelated binary regions never share bindings.
  private static func tokenize(_ text: String) -> [[String]] {
    let ns = text as NSString
    var parts = [[String]]()
    var out = [String]()
    tokens.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) {
      match, _, _ in
      guard let match else { return }
      let first = ns.character(at: match.range.location)
      if first == 47 && match.range.length > 1 { return }
      var word = match.range.length > 80 ? "?" : ns.substring(with: match.range)
      if [34, 39, 96].contains(first) {
        let literal = String(word.dropFirst().dropLast())
        if out.last == "[", reads[literal] != nil {
          word = "#property:" + literal
        } else {
          word = literal == "body" ? "#body" : "#literal"
        }
      }
      if word == "\0" {
        parts.append(out)
        out = []
        return
      }
      if ["await", "async"].contains(word), out.last != "." { return }
      out.append(word)
      // Bundlers write (0, module.read)() for an imported call.
      if word == "(", out.count >= 8, out[out.count - 2] == ")",
        out[(out.count - 8)...].starts(with: ["(", "0", ","]), out[out.count - 4] == "."
      {
        out.replaceSubrange((out.count - 8)..., with: [out[out.count - 5], ".", out[out.count - 3], "("])
      }
    }
    return parts + [out]
  }
}

// One forward walk with lexical scopes. Unknown syntax drops a value instead of guessing.
private struct RequestFlow {
  private struct Scope {
    var end: Int
    var function: Int?
    var gated = false
    var declared = Set<String>()
    var values = [String: Set<String>]()
    var callables = [String: Int]()
    var opaque = Set<String>()
  }
  private static let gates: Set<String> = [
    "getBooleanValue", "isFeatureEnabled", "checkGate", "getBoolean", "variation",
  ]
  private static let operators: Set<String> = [
    "in", "instanceof", "of", "new", "typeof", "void", "delete", "return", "function", "class",
    "else", "yield",
  ]
  private let t: [String]
  private var pairs = [Int: Int]()
  private var scopes: [Scope]
  // Functions are identified by the token index where their parameters start.
  private var returns = [Int: Set<String>]()
  private var forwards = [Int: [Int: Set<String>]]()
  private var initialized = Set<Int>()
  private var result = Set<String>()

  init(_ tokens: [String]) {
    t = tokens
    scopes = [Scope(end: tokens.count)]
    var open = [Int]()
    for (i, word) in tokens.enumerated() {
      switch word {
      case "(", "[", "{": open.append(i)
      case ")", "]", "}":
        guard let start = open.last,
          ["(": ")", "[": "]", "{": "}"][tokens[start]] == word
        else {
          open = []
          continue
        }
        open.removeLast()
        pairs[start] = i
        pairs[i] = start
      default: break
      }
    }
  }

  mutating func run() -> Set<String> {
    for i in t.indices {
      while scopes.count > 1, scopes[scopes.count - 1].end <= i { scopes.removeLast() }
      let previous = i > 0 ? t[i - 1] : ""
      switch t[i] {
      case "}" where pairs[i] == nil: scopes = [Scope(end: t.count)]
      case "{": enterBlock(i)
      case "=" where word(i + 1) == ">" && word(i + 2) != "{":
        let end = expressionEnd(i + 2)
        enter(end: end, parameters: parametersBeforeArrow(i))
        if let function = scopes.last?.function {
          returns[function, default: []].formUnion(resolve(t[(i + 2)..<end]))
        }
      case "function" where previous != "." && word(i + 2) == "(":
        declare(t[i + 1])
        scopes[scopes.count - 1].callables[t[i + 1]] = i + 2
      case "const", "let", "var": if previous != "." { declarations(i + 1) }
      case "return" where previous != ".":
        if let function = scopes.last?.function {
          returns[function, default: []].formUnion(resolve(t[(i + 1)..<expressionEnd(i + 1)]))
        }
      case "fetch", "sendBeacon", "axios": request(i)
      default:
        if previous != "." && isName(t[i]) {
          if word(i + 1) == "(" { call(i) } else { assignment(i, deleted: previous == "delete") }
        }
      }
    }
    return result
  }

  private func word(_ i: Int) -> String { t.indices.contains(i) ? t[i] : "" }
  private func isName(_ s: String) -> Bool {
    guard let c = s.utf8.first else { return false }
    return (c | 32 >= 97 && c | 32 <= 122) || c == 95 || c == 36
  }

  // MARK: Scopes and bindings

  private mutating func enter(end: Int, parameters: Int?) {
    var scope = scopes[scopes.count - 1]
    scope.end = end
    scope.declared = []
    scopes.append(scope)
    guard let start = parameters else { return }
    scopes[scopes.count - 1].function = start
    guard t[start] == "(", let close = pairs[start] else {
      declare(t[start], [marker(start, 0)])
      return
    }
    for (index, item) in split(t[(start + 1)..<close]).enumerated() {
      let simple = item.count == 1 || item.dropFirst().first == "="
      for name in item where isName(name) {
        declare(name, simple && name == item.first ? [marker(start, index)] : [])
      }
    }
  }

  private mutating func enterBlock(_ i: Int) {
    let end = pairs[i] ?? t.count
    if word(i - 1) == ">" && word(i - 2) == "=" {
      enter(end: end, parameters: parametersBeforeArrow(i - 2))
    } else if word(i - 1) == ")", let start = pairs[i - 1] {
      let keyword = word(start - 1)
      let control = ["if", "for", "while", "switch", "with"].contains(keyword)
      enter(end: end, parameters: control ? nil : start)
      if keyword == "if", t[start..<i].contains(where: Self.gates.contains) {
        scopes[scopes.count - 1].gated = true
      }
    } else {
      enter(end: end, parameters: nil)
    }
  }

  private func parametersBeforeArrow(_ i: Int) -> Int? {
    word(i - 1) == ")" ? pairs[i - 1] : i > 0 ? i - 1 : nil
  }

  private mutating func declare(_ name: String, _ labels: Set<String> = []) {
    let top = scopes.count - 1
    forget(name, in: top)
    scopes[top].declared.insert(name)
    scopes[top].values[name] = labels
  }

  private mutating func forget(_ name: String, in level: Int) {
    scopes[level].callables[name] = nil
    scopes[level].opaque.remove(name)
    if scopes[level].values.removeValue(forKey: name) != nil {
      for key in scopes[level].values.keys where key.hasPrefix(name + ".") {
        scopes[level].values[key] = nil
      }
    }
  }

  private mutating func declarations(_ start: Int) {
    var i = start
    while i < t.count {
      let pattern = t[i] == "{" || t[i] == "["
      guard let close = pattern ? pairs[i] : i, pattern || isName(t[i]) else { return }
      initialized.insert(i)
      let hasValue = word(close + 1) == "="
      let end = hasValue ? expressionEnd(close + 2) : close + 1
      let value = hasValue ? t[(close + 2)..<end] : []
      if pattern {
        let fields = split(t[(i + 1)..<close])
        for name in t[i...close] where isName(name) { declare(name) }
        if t[i] == "{", isUserInfo(value) {
          for field in fields where field.first == "username" {
            if field.count == 1 || (field.count == 3 && field.dropFirst().first == ":") {
              declare(field.last!, [RequestEvidence.reads["userInfo"]!])
            }
          }
        }
      } else {
        bind(t[i], value)
      }
      guard word(end) == "," else { return }
      i = end + 1
    }
  }

  private mutating func bind(_ name: String, _ value: ArraySlice<String>) {
    let labels = resolve(value)
    declare(name, labels)
    let top = scopes.count - 1
    guard let first = value.first else { return }
    let start = value.startIndex
    if first == "function" {
      scopes[top].callables[name] = value.prefix(3).firstIndex(of: "(")
    } else if first == "(", let close = pairs[start], word(close + 1) == "=", word(close + 2) == ">" {
      scopes[top].callables[name] = start
    } else if value.count > 2, t[start + 1] == "=", t[start + 2] == ">" {
      scopes[top].callables[name] = start
    }
    if ["{", "new", "class"].contains(first) { scopes[top].opaque.insert(name) }
    if isUserInfo(value) {
      scopes[top].values[name + ".username"] = [RequestEvidence.reads["userInfo"]!]
    }
    bindFields(name, value)
  }

  private mutating func bindFields(_ name: String, _ value: ArraySlice<String>, depth: Int = 0) {
    guard depth < 4, value.first == "{", value.last == "}" else { return }
    let top = scopes.count - 1
    for field in split(value.dropFirst().dropLast()) {
      guard let key = field.first else { continue }
      if key == "." {
        // A spread may replace every earlier field.
        for old in scopes[top].values.keys where old.hasPrefix(name + ".") {
          scopes[top].values[old] = nil
        }
      } else if isName(key) || key == "#body" {
        let path = name + "." + (key == "#body" ? "body" : key)
        let content = field.dropFirst().first == ":" ? field.dropFirst(2) : field
        scopes[top].values[path] = resolve(content)
        bindFields(path, content, depth: depth + 1)
      }
    }
  }

  // Reassignment replaces what is known about a binding, including from an inner scope.
  private mutating func assignment(_ i: Int, deleted: Bool) {
    guard !initialized.contains(i), scopes.last?.values[t[i]] != nil else { return }
    let name = t[i]
    var path = name
    var computed = false
    var j = i + 1
    while true {
      if word(j) == ".", isName(word(j + 1)) {
        path += "." + t[j + 1]
        j += 2
      } else if word(j) == "[", let close = pairs[j] {
        computed = true
        j = close + 1
      } else {
        break
      }
    }
    let plain = word(j) == "=" && word(j + 1) != "=" && word(j + 1) != ">"
    let compound = ["+", "-", "*", "/", "%", "&", "|", "^"].contains(word(j)) && word(j + 1) == "="
    guard plain || compound || deleted else { return }
    let labels = plain ? resolve(t[(j + 1)..<expressionEnd(j + 1)]) : []
    let tracked = scopes[scopes.count - 1].values.filter {
      $0.key.hasPrefix(name + ".") && !$0.value.isEmpty
    }.keys
    let untouched =
      path != name && !computed && !tracked.isEmpty
      && !tracked.contains {
        $0 == path || $0.hasPrefix(path + ".") || path.hasPrefix($0 + ".")
      }
    for level in scopes.indices.reversed() {
      if !untouched {
        forget(name, in: level)
        scopes[level].values[name] = []
      }
      if !labels.isEmpty {
        scopes[level].values[name, default: []].formUnion(labels)
        if !computed { scopes[level].values[path] = labels }
      }
      if scopes[level].declared.contains(name) { break }
    }
  }

  // MARK: Expressions

  private func resolve(_ e: ArraySlice<String>, depth: Int = 0) -> Set<String> {
    guard let first = e.first, let last = e.last, depth < 8 else { return [] }
    if let label = source(e) { return [label] }
    if e.count % 2 == 1, e.count < 12,
      e.enumerated().allSatisfy({ $0.offset % 2 == 0 ? isName($0.element) : $0.element == "." })
    {
      return scopes[scopes.count - 1].values[e.joined()] ?? []
    }
    if let sides = alternatives(e) {
      return resolve(sides.0, depth: depth + 1).union(resolve(sides.1, depth: depth + 1))
    }
    if first == "{" || first == "[" {
      guard pairs[e.startIndex] == e.endIndex - 1 else { return [] }
      var found = Set<String>()
      for field in split(e.dropFirst().dropLast()) {
        let value =
          field.starts(with: [".", ".", "."])
          ? field.dropFirst(3) : field.dropFirst().first == ":" ? field.dropFirst(2) : field
        found.formUnion(resolve(value, depth: depth + 1))
      }
      return found
    }
    guard last == ")", let open = pairs[e.endIndex - 1], open >= e.startIndex else { return [] }
    let arguments = split(t[(open + 1)..<(e.endIndex - 1)])
    let callee = e[..<open]
    if callee.isEmpty || callee.elementsEqual(["String"])
      || callee.elementsEqual(["JSON", ".", "stringify"])
    {
      guard callee.isEmpty ? arguments.count == 1 : true, let value = arguments.first else {
        return []
      }
      return resolve(value, depth: depth + 1)
    }
    if callee.count == 1, let function = scopes[scopes.count - 1].callables[first] {
      return substitute(returns[function] ?? [], function, arguments, depth: depth + 1)
    }
    guard callee.count > 2, callee.dropLast().last == "." else { return [] }
    let receiver = callee.dropLast(2)
    if ["toString", "trim", "toLowerCase", "toUpperCase"].contains(callee.last!) {
      return resolve(receiver, depth: depth + 1)
    }
    // createHash(name).update(value).digest(encoding) still yields a stable identifier.
    if callee.last == "digest", receiver.last == ")", let update = pairs[receiver.endIndex - 1],
      update - 3 > e.startIndex, t[update - 1] == "update", t[update - 2] == ".",
      t[update - 3] == ")", let hash = pairs[update - 3], hash > e.startIndex,
      t[hash - 1] == "createHash",
      let value = split(t[(update + 1)..<(receiver.endIndex - 1)]).first
    {
      return Set(
        resolve(value, depth: depth + 1).map {
          $0.hasPrefix("#") || $0.hasPrefix("hashed ") ? $0 : "hashed " + $0
        })
    }
    return []
  }

  private func source(_ value: ArraySlice<String>) -> String? {
    guard (3...10).contains(value.count) else { return nil }
    var v = Array(value)
    let scope = scopes[scopes.count - 1]
    if v[1] == "." || (v[1] == "[" && v[2].hasPrefix("#property:")) {
      if scope.opaque.contains(v[0]) { return nil }
      if v.starts(with: [v[0], ".", "default", "."]) { v.removeFirst(2) }
      if v[1] == "." {
        v.removeFirst(2)
      } else if v.count > 3, v[2].hasPrefix("#property:"), v[3] == "]" {
        v = [String(v[2].dropFirst(10))] + v.dropFirst(4)
      }
    } else if ["hostname", "userInfo"].contains(v[0]), scope.callables[v[0]] != nil {
      return nil
    }
    guard let key = v.first, let kind = RequestEvidence.reads[key] else { return nil }
    let tail = key == "userInfo" ? ["(", ")", ".", "username"] : ["(", ")"]
    return v.dropFirst().elementsEqual(tail) ? kind : nil
  }

  private func isUserInfo(_ value: ArraySlice<String>) -> Bool {
    value.suffix(3).elementsEqual(["userInfo", "(", ")"])
      && source(value + [".", "username"]) != nil
  }

  // Either side of || or ?? can be the value.
  private func alternatives(_ e: ArraySlice<String>) -> (ArraySlice<String>, ArraySlice<String>)? {
    var i = e.startIndex
    while i < e.endIndex - 1 {
      if let close = pairs[i], close > i {
        i = close + 1
        continue
      }
      if (t[i] == "|" || t[i] == "?") && t[i + 1] == t[i] { return (e[..<i], e[(i + 2)...]) }
      i += 1
    }
    return nil
  }

  private func split(_ e: ArraySlice<String>) -> [ArraySlice<String>] {
    var parts = [ArraySlice<String>]()
    var start = e.startIndex
    var i = e.startIndex
    while i < e.endIndex {
      if t[i] == "," {
        parts.append(e[start..<i])
        start = i + 1
      } else if let close = pairs[i], close > i {
        i = close
      }
      i += 1
    }
    if start < e.endIndex { parts.append(e[start..<e.endIndex]) }
    return parts
  }

  // Ends at a separator, or where two operands touch because a semicolon was omitted.
  private func expressionEnd(_ start: Int) -> Int {
    var i = start
    while i < t.count {
      if [",", ";", ")", "]", "}"].contains(t[i]) { return i }
      if i > start, isName(t[i]), !Self.operators.contains(t[i]) {
        let last = t[i - 1]
        if [")", "]", "}"].contains(last) || last.hasPrefix("#")
          || (isName(last) && !Self.operators.contains(last))
        {
          return i
        }
      }
      if let close = pairs[i], close > i { i = close }
      i += 1
    }
    return t.count
  }

  // MARK: Requests

  private func marker(_ function: Int, _ index: Int) -> String { "#\(function):\(index)" }

  private func substitute(
    _ labels: Set<String>, _ function: Int, _ arguments: [ArraySlice<String>], depth: Int
  ) -> Set<String> {
    var found = labels
    for (index, argument) in arguments.enumerated()
    where found.remove(marker(function, index)) != nil {
      found.formUnion(resolve(argument, depth: depth))
    }
    return found.filter { !$0.hasPrefix("#\(function):") }
  }

  private mutating func request(_ i: Int) {
    var open = i + 1
    if t[i] == "axios" {
      guard word(i + 1) == ".", word(i + 2) == "post" else { return }
      open = i + 3
    }
    if t[i] != "sendBeacon", word(i - 1) == ".",
      !["globalThis", "window", "self", "net"].contains(word(i - 2))
    {
      return
    }
    guard word(i - 1) != "function", word(open) == "(", let close = pairs[open] else { return }
    let arguments = split(t[(open + 1)..<close])
    guard arguments.count >= 2 else { return }
    let body = arguments[1]
    let api = t[i] == "axios" ? "axios.post" : t[i]
    guard t[i] == "fetch" else {
      report(resolve(body), api)
      return
    }
    if body.count == 1, let options = body.first {
      report(scopes[scopes.count - 1].values[options + ".body"] ?? [], api)
    } else if body.first == "{" {
      let fields = split(body.dropFirst().dropLast()).filter {
        $0.first == "body" || $0.first == "#body"
      }
      guard fields.count == 1, let field = fields.first else { return }
      report(resolve(field.dropFirst().first == ":" ? field.dropFirst(2) : field), api)
    }
  }

  private mutating func call(_ i: Int) {
    guard let function = scopes.last?.callables[t[i]], function != i + 1,
      let sinks = forwards[function], let close = pairs[i + 1]
    else { return }
    let arguments = split(t[(i + 2)..<close])
    for (index, apis) in sinks where arguments.indices.contains(index) {
      let labels = resolve(arguments[index])
      for api in apis { report(labels, api) }
    }
  }

  private mutating func report(_ labels: Set<String>, _ api: String) {
    for label in labels {
      if label.hasPrefix("#") {
        // The body uses a parameter. Judge the arguments where the function is called.
        let parts = label.dropFirst().split(separator: ":").compactMap { Int($0) }
        if parts.count == 2 { forwards[parts[0], default: [:]][parts[1], default: []].insert(api) }
        continue
      }
      result.insert(RequestEvidence.prefix + label + " in " + api)
      if scopes.last?.gated == true {
        result.insert("Feature check around request · activation and remote control unknown")
      }
    }
  }
}
