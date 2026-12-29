import CryptoKit
import Foundation

var s = Sample()
for l in [
  "Claude Helper.341,,0,0,", "tcp4 10.1.1.1:42<->10.1.1.2:443,Established,13,29,",
  "udp6 ::.21<->2001:db8::1.53,,4,5,", "tcp4 *:3<->*:*,Listen,,,",
  "tcp4 127.0.0.1:3<->127.0.0.1:22,Established,1,1,",
] { s.parse(l) }
precondition(
  s.flows.count == 2 && s.flows[1].peer == "2001:db8::1" && s.flows[0].name == "Claude Helper")
var m = Meter()
precondition(m.update(s.flows) == (0, 0))
s.parse("tcp4 10.1.1.1:44<->10.1.1.2:443,Established,11,45,")
precondition(m.update(s.flows) == (45, 11))
precondition(m.update(s.flows) == (0, 0))
let input =
  "☀️ test@domain.com 192.0.2.1 2001:db8::7\nAuthorization: Bearer test\nAPI_KEY='secret abc'\n/Users/person/docs\nhttps://abc.com/a?q=1\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----"
let result = Scrub.run(input)
precondition(result.1 == 8 && !result.0.contains("secret") && !result.0.contains("domain"))
precondition(Scrub.run("hello world").0 == "hello world")
let key = SymmetricKey(size: .bits256)
precondition(
  alias("A", key: key) == alias("A", key: key) && alias("B", key: key) != alias("A", key: key))
let e = Entry(kind: "test", app: "a", detail: "", alert: false)
precondition(
  retained(Array(repeating: e, count: 3000)).count == 2000
    && retained([e], now: Date().addingTimeInterval(8 * 86400)).isEmpty)
print("Core checks passed")
precondition(Scrub.run(String(repeating: "Q", count: 131072)).1 == 0)
precondition(
  Scrub.run("Cookie: private=hidden\nBearer ABCDEF\n{\"password\": \"hello\"}").0
    == "[HEADER]\n[TOKEN]\n{[SECRET]}")
var profile = Volume()
let epoch = Date(timeIntervalSince1970: 10000)
for step in 0...18 {
  profile.record(step == 0 ? 0 : 2000, at: epoch.addingTimeInterval(Double(step * 20)))
}
precondition(profile.typical == 6000 && !profile.high)
profile.record(500000, at: epoch.addingTimeInterval(380))
precondition(profile.high)
profile.record(1, at: epoch.addingTimeInterval(500))
precondition(profile.typical == nil && profile.recent == 1)
precondition(s.flows[0].privateAddress && !s.flows[1].privateAddress)
let clean = Scrub.run(
  "North Star for Jamie (AA:BB:CC:DD:EE:FF) test.internal", hiding: "Jamie,North Star")
precondition(clean.0 == "[HIDDEN] for [HIDDEN] ([DEVICE]) [HOST]")
print("Recent volume, private addressing and custom redaction passed")
let newPeer = Entry(kind: "New peer", app: "Example", detail: "", alert: true)
precondition(!newPeer.needsAttention(includeNewAddresses: false))
precondition(newPeer.needsAttention(includeNewAddresses: true))
for kind in ["Signer changed", "Device check", "Finch marker"] {
  precondition(
    Entry(kind: kind, app: "Example", detail: "", alert: true).needsAttention(
      includeNewAddresses: false))
}
print("Optional address alerts and priority events passed")
for value in [
  #"{"device_id":"hideMe","password":"with\"quotehideMe"}"#,
  "postgresql://dev:hideMe@host:5432/db", "name%40hideMe.example",
  "--token hideMe", "session_id=hideMe", "glpat-hideMe123456",
  "~/Library/hideMe", "hideMe.example", "hardware_uuid: hideMe",
  #"{"latitude": "hideMe", "longitude": "hideMe"}"#,
  "Authorization: Basic hideMe", "sk_live_" + "hideMe123456", "full name: hideMe",
  #"{"name": "a \"quoted\" hideMe"}"#, #"msg="{\"name\":\"two hideMe\"}""#,
  "password=two words hideMe", "DB_PASSWORD: many words hideMe", "passphrase=one hideMe",
  "contact: hideMe", #""contact": "Doe, hideMe""#, "first_name=hideMe",
  "git@github.com:hideMe/repo.git", "git@10.0.0.1:hideMe/repo", "github.com:hideMe/repo.git",
  "Authorization=Bearer hideMe", #"{"Authorization":["Bearer hideMe"]}"#,
  #"msg="{\"password\":\"two hideMe\"}""#, #"{\"password\":\"a\\\"b hideMe\"}"#, "--client-secret hideMe", "curl -u " + "dev:hideMe url",
  "ldap://dev:hideMe@directory/base", "GET /callback?code=hideMe&state=1", "X-Auth-Key: hideMe",
] {
  precondition(!Scrub.run(value).0.contains("hideMe"))
}
for value in [
  "Please contact support about the name field.", "name: build step finished",
  "image@sha256:abc loaded", "docker run -u 1000:1000 alpine", "exit code: 1, key=value",
  "react@18.3.1 installed at 12:34", "--max-tokens 100 --user dev",
] {
  precondition(Scrub.run(value).0 == value)
}
print("Additional credentials, account, location and device fixtures passed")
let shape = PayloadPreview.mask(
  #"{"hideMe":{"device_id":"hideMe","ip": ["hideMe",56789,true,null]},"email":"hideMe"}"#)!
precondition(
  shape.1 == 6 && !shape.0.contains("hideMe") && !shape.0.contains("56789")
    && shape.0.contains("_device"))
precondition(
  PayloadPreview.mask("{bad") == nil
    && PayloadPreview.mask(
      String(repeating: "[", count: 40) + "1" + String(repeating: "]", count: 40)) == nil
)
print("JSON shape masking passed")
for kind in ["Installed", "Updated", "Large upload", "Volume spike"] {
  let item = Entry(kind: kind, app: "App", detail: "", alert: true)
  precondition(!item.needsAttention(includeNewAddresses: false))
  precondition(
    item.needsAttention(includeNewAddresses: true, volume: true)
      == ["Large upload", "Volume spike"].contains(kind))
}
let change = Entry(kind: "Updated", app: "app", detail: "", alert: false, inventoryKey: "a")
let busy = retained(Array(repeating: e, count: 2200) + [change])
precondition(busy.count == 2000 && busy.last?.inventoryKey == "a")
precondition(retained(Array(repeating: change, count: 2200)).count == 2000)
precondition(retained([change], now: Date().addingTimeInterval(8 * 86400)).isEmpty)
print("Traffic bursts preserve bounded changelog and expiry")
let when = epoch
let now = when.addingTimeInterval(7200)
func observed(_ kind: String, _ offset: Double, _ key: String) -> Entry {
  Entry(
    date: when.addingTimeInterval(offset), kind: kind, app: "Alias Helper", detail: "",
    alert: false, observedKey: key)
}
let updated = Entry(
  date: when, kind: "New access", app: "Alias", detail: "", alert: true, inventoryKey: "a")
let observations = [
  observed("New peer", 220, "b"), observed("Volume spike", 210, "a"),
  observed("New peer", 100, "a"), updated, observed("New peer", -250, "a"),
]
let window = ChangeWindow(events: observations, inventoryKey: "a", now: now)!
precondition(window.routes == 1 && window.spikes == 1 && window.pairedAfterPrivacyChange)
precondition(window.comparison?.minutes == 120)
precondition(window.comparison?.before == 1 && window.comparison?.after == 1)
precondition(ChangeWindow(events: observations, inventoryKey: "b", now: now) == nil)
let unrelated = ChangeWindow(
  events: [observed("New peer", 220, "b"), observed("Volume spike", 210, "a"), updated],
  inventoryKey: "a", now: now)!
precondition(unrelated.routes == 0 && !unrelated.pairedAfterPrivacyChange)
let tooEarly = ChangeWindow(
  events: observations, inventoryKey: "a", now: when.addingTimeInterval(300))!
precondition(tooEarly.comparison == nil)
let outside = ChangeWindow(
  events: [
    observed("Volume spike", 701, "a"), observed("New peer", 100, "a"), updated,
    observed("New peer", -7201, "a"),
  ], inventoryKey: "a", now: now)!
precondition(!outside.pairedAfterPrivacyChange && outside.comparison == nil)
print("App identity isolation and equal-window evidence checks passed")
let shared = Scrub.run("alex@example.org client Stage-Fox-819 project Nimbus68").0
precondition(!shared.contains("Nimbus68") && !shared.contains("Stage-Fox") && !shared.contains("@"))

func routeEvent(_ kind: String, _ seconds: Double, _ route: String) -> Entry {
  var item = observed(kind, seconds, "a")
  item.routeKey = route
  return item
}
let sameRoute = ChangeWindow(
  events: [
    routeEvent("Large upload", 710, "r"), routeEvent("Large upload", 110, "other"),
    routeEvent("Large upload", 105, "r"), routeEvent("New peer", 100, "r"),
    routeEvent("Large upload", 90, "r"), updated,
  ], inventoryKey: "a", now: now)!
precondition(sameRoute.matchedUploads == 1)
let simultaneous = ChangeWindow(
  events: [
    routeEvent("Large upload", 10, "new"), routeEvent("New peer", 10, "new"), updated,
  ],
  inventoryKey: "a", now: now)!
precondition(simultaneous.matchedUploads == 1)
