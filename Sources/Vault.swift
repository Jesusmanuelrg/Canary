import CryptoKit
import Foundation
import Security

struct Vault {
  enum Failure: Error { case keyUnavailable, invalidStorage, verification }
  let key: SymmetricKey
  let file: URL
  let legacy: URL
  private let header = Data("CanaryJournal1".utf8)

  init(folder: URL, testingKey: SymmetricKey? = nil) throws {
    let fm = FileManager.default
    try fm.createDirectory(
      at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let attributes = try fm.attributesOfItem(atPath: folder.path)
    guard attributes[.type] as? FileAttributeType == .typeDirectory,
      attributes[.ownerAccountID] as? UInt32 == getuid()
    else { throw Failure.invalidStorage }
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
    file = folder.appendingPathComponent("journal.sealed")
    legacy = folder.appendingPathComponent("journal.json")
    key = try testingKey ?? Self.keychain(create: !fm.fileExists(atPath: file.path))
  }

  private static func keychain(create: Bool) throws -> SymmetricKey {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "local.canary.monitor.journal",
      kSecAttrAccount as String: "aes-gcm-v1",
      kSecAttrSynchronizable as String: false,
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(
      query.merging([kSecReturnData as String: true]) { _, v in v } as CFDictionary, &result)
    if status == errSecSuccess, let bytes = result as? Data, bytes.count == 32 {
      return SymmetricKey(data: bytes)
    }
    guard create, status == errSecItemNotFound else { throw Failure.keyUnavailable }
    let fresh = SymmetricKey(size: .bits256)
    var item = query
    item[kSecValueData as String] = fresh.withUnsafeBytes { Data($0) }
    item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let added = SecItemAdd(item as CFDictionary, nil)
    if added == errSecDuplicateItem { return try keychain(create: false) }
    guard added == errSecSuccess else { throw Failure.keyUnavailable }
    return fresh
  }

  private func read(_ path: URL) throws -> Data {
    guard
      try FileManager.default.attributesOfItem(atPath: path.path)[.type] as? FileAttributeType
        == .typeRegular
    else { throw Failure.invalidStorage }
    return try Data(contentsOf: path)
  }

  func load() throws -> Journal {
    let fm = FileManager.default
    let encrypted = fm.fileExists(atPath: file.path)
    let migrating = fm.fileExists(atPath: legacy.path)
    guard encrypted || migrating else { return Journal() }
    let bytes = try encrypted ? open() : read(legacy)
    var value = try JSONDecoder().decode(Journal.self, from: bytes)
    let count = value.entries.count
    value.prune()
    if !encrypted || count != value.entries.count { try store(value) }
    if migrating {
      if encrypted {
        let prior = try JSONDecoder().decode(Journal.self, from: read(legacy))
        guard prior.salt == value.salt else { throw Failure.verification }
      }
      guard try JSONDecoder().decode(Journal.self, from: open()).salt == value.salt else {
        throw Failure.verification
      }
      try fm.removeItem(at: legacy)
    }
    return value
  }

  private func open() throws -> Data {
    let bytes = try read(file)
    guard bytes.starts(with: header) else { throw Failure.verification }
    return try AES.GCM.open(
      AES.GCM.SealedBox(combined: bytes.dropFirst(header.count)), using: key, authenticating: header
    )
  }

  func store(_ journal: Journal) throws {
    let plain = try JSONEncoder().encode(journal)
    guard let box = try AES.GCM.seal(plain, using: key, authenticating: header).combined else {
      throw Failure.verification
    }
    try (header + box).write(to: file, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
  }
}
