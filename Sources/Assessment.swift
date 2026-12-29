import Foundation

struct Assessment {
  let level: Concern
  let reason: String
  let action: String

  init(_ level: Concern, _ reason: String, _ action: String) {
    self.level = level
    self.reason = reason
    self.action = action
  }
}

extension Package {
  private static let sensitive = Set([
    "Tracking declared", "Device ID collection", "User ID collection",
    "Precise location collection", "Browsing history collection",
  ])

  func assessment(
    previous: Package? = nil, formerTeam: String? = nil, cache: String = "Unknown"
  ) -> Assessment {
    let found = finding(
      previous: previous, formerTeam: previous?.team ?? formerTeam, cache: cache)
    if incomplete == true {
      guard let found else {
        return Assessment(
          .review, "Canary could only read part of this app.",
          "Check the source of the download and scan again.")
      }
      return Assessment(
        found.level, found.reason + " Canary could only read part of this app.", found.action)
    }
    return found
      ?? Assessment(
        .routine, "No higher-concern pattern found in the items checked.",
        "No action suggested from this scan.")
  }

  private func finding(previous: Package?, formerTeam: String?, cache: String) -> Assessment? {
    if let formerTeam, formerTeam != "unavailable", formerTeam != team {
      return Assessment(
        .high,
        team == "unavailable"
          ? "The app was signed by team \(formerTeam). Its signing team can no longer be identified."
          : "The signing team changed from \(formerTeam) to \(team).",
        "Confirm the change with the publisher before opening.")
    }
    if watchedBuild {
      return Assessment(
        .high, "Researchers link this Claude version to the Umber Finch device check.",
        "Update Claude from Anthropic, or block its connections before opening it.")
    }
    if inlineRequest {
      let gated = signals?.contains { $0.hasPrefix("Feature check around request") } == true
      return Assessment(
        .high,
        gated
          ? "A feature check appears around a request containing device or account data. Activation is unknown."
          : "Code appears to put device or account data in a request body. Delivery is unknown.",
        "Keep the app closed until you know why it needs this data.")
    }
    if marker {
      return Assessment(
        .review, "The Umber Finch name appears in the app. A name alone cannot show execution.",
        "Check for an update from the publisher.")
    }
    if isClaude && cache == "On" {
      return Assessment(
        .review, "Claude’s cached device check is on. This does not show that a check ran.",
        "Block Claude’s connections if you don’t want device checks.")
    }
    if linkedModule {
      return Assessment(
        .review, "A request appears to use data from a separate script.",
        "Ask the developer what this request sends.")
    }
    if devicePost {
      return Assessment(
        .review, "Device-check request code is present. The fields and delivery are unknown.",
        "Review the app’s privacy settings and ask the developer what the check sends.")
    }
    let added = addedAccess(over: previous)
    let items =
      added.isEmpty ? Set(declarations ?? []).intersection(Self.sensitive).sorted() : added
    if !items.isEmpty {
      let ordered =
        items.filter(Self.sensitive.contains) + items.filter { !Self.sensitive.contains($0) }
      return Assessment(
        .review,
        (added.isEmpty ? "Declared use · " : "New declaration · ")
          + ordered.prefix(2).joined(separator: ", ") + ".",
        "Check whether this access makes sense for the features you use.")
    }
    if telemetryClues {
      return Assessment(
        .review, "Identifier and analytics references appear together. They may be unrelated.",
        "Review optional analytics settings.")
    }
    return nil
  }

  func formerTeam(in entries: [Entry]) -> String? {
    entries.first { $0.currentTeam == team && $0.formerTeam != "unavailable" }?.formerTeam
  }

  func requiresReview(after old: Package?) -> Bool {
    guard assessment(previous: old).level == .high else { return false }
    if let old, old.team != "unavailable", old.team != team { return true }
    if watchedBuild && (old?.watchedBuild != true || old?.version != version) { return true }
    if inlineRequest && old?.inlineRequest != true { return true }
    guard let old, inlineRequest, old.stamp.hasPrefix(Package.scanPrefix) else { return false }
    return (signals ?? []).contains {
      ($0.hasPrefix(RequestEvidence.prefix) || $0.hasPrefix("Feature check around request"))
        && old.signals?.contains($0) != true
    }
  }
}

extension Monitor {
  var claudeCache: String {
    watches("Claude") ? journal.privacy?["Claude"] ?? "Unknown" : "Not monitored"
  }
  var assessments: [String: Assessment] {
    let signerChanges = Dictionary(
      grouping: journal.entries.filter { $0.inventoryKey != nil && $0.formerTeam != nil }
    ) { $0.inventoryKey ?? "" }
    let cache = claudeCache
    return Dictionary(
      uniqueKeysWithValues: journal.packages.map { key, app in
        (
          key,
          app.assessment(formerTeam: app.formerTeam(in: signerChanges[key] ?? []), cache: cache)
        )
      })
  }
}
