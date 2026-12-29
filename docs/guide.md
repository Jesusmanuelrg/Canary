# Canary

A local menu-bar monitor for macOS 14 and later. No accounts, server, privileged helper, TLS certificate or third-party packages. Click the bird to open the window. Closing the window keeps the monitor running. Quit from Settings or press ⌘Q.

## Automatic launch checks

While running and unpaused, Canary listens for the [Finder launch notification](https://developer.apple.com/documentation/appkit/nsworkspace/willlaunchapplicationnotification) and the corresponding did-launch notification. It queues a check of the reported file URL when it points to an app bundle. One scan runs at a time. The scanner can reuse an unchanged metadata stamp. An unreadable bundle produces a quiet Unchecked entry.

The inventory stores baselines for watched folders. Other locations share a session cache of up to 128 apps. Findings can persist in History with an app name and a keyed path identifier. An outside app is never counted as installed or removed by a launch check.

These signals cannot suspend execution, guarantee coverage of helpers and command-line processes, or show whether data left the Mac. The app can start first. System-wide authorization would require a separate [Apple-approved Endpoint Security client](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client). This build has no privileged extension.

## First use

1. Open Canary. The first inventory and connection sample establish a baseline. A watchlisted version or direct identifier request can raise an alert on the first scan. A filename match alone is recorded quietly.
2. Open **History** for dated alerts. Select a row for more context or turn off **Alerts only** for all activity. A badge counts new alerts. Enable **Notification banners** in Settings to request permission from macOS. Banners include the app name and event type and are limited to one every 30 seconds. Enable **Open at login** if you want monitoring after a reboot.
3. In **Overview**, select an app to see recent traffic or open **Tools → Connections** and select a connection to see its process ID, protocol, port and socket totals. Turn off **Mask IPs** to see remote addresses for the current window. Choose **Watch** to log new addresses and flag large uploads. New addresses stay in History with **Alerts only** off. Enable **Notify on new addresses** in Settings to include them in alerts, badges and optional banners. Process matching uses exact names and names starting with the watched name and a space. The initial list includes Claude, ChatGPT, Cursor, Codex and T3 Code. A name is not proof of process identity.
4. In **Tools → Redact text**, paste plain text or select JSON. The preview updates automatically. Review it before copying. The original does not go into Canary’s journal. Copying uses the macOS clipboard, which other apps or Universal Clipboard might access. Avoid pasting secrets into third-party apps.

## Evidence and limits

- **Applications** watches immediate .app children of /Applications, ~/Applications, /Applications/Utilities, /System/Applications and /System/Applications/Utilities. A folder change triggers a scan after a brief debounce. Launch notifications also trigger checks. A five-minute scan catches some in-place updates. Canary compares modification dates, versions, reported signing team and selected component names. It reads selected Electron archives for the literal umber-finch marker. A signature team is metadata, not signature validation. Renamed or packed components, nested apps, scripts, inaccessible files, unchanged timestamps and quick changes can be missed.
- **Network** takes local nettop snapshots about every 5 seconds with the window visible or 20 seconds in the background, plus checks around app launches. Short connections, unconnected UDP, local proxies, loopback and inaccessible sockets can be missed. Socket totals may predate launch. Session estimates use counter differences, skipping the initial totals. A disappearing and returning socket may overcount. Watched transfers are grouped approximately once per minute and flushed on normal quit. Large upload alerts default to 10 MiB per socket per sample. New peers are keyed by process name, IP, protocol and port. Shared hosting and rotating IPs can generate benign alerts.
- **Claude** checks the six local opt-out settings in ~/.claude/settings.json while watching claude and the cached Umber Finch flag in ~/Library/Application Support/Claude/fcache while watching Claude. Only setting status and the historical flag status are recorded. The cache format and flag can change. Neither a flag nor a file proves execution or transmission.
- **Privacy** retains up to 2,000 events for 1, 3, 7 (default) or 30 days. Expiry runs on load, on changes to retention and periodically while running. The inventory, preferences and up to 12,000 keyed peer aliases have a separate lifetime. Clear removes events and known peers while keeping the inventory. Canary stores the journal at ~/Library/Application Support/CanaryLocal/journal.sealed with AES-GCM and a device-local Keychain key. First launch reads a legacy journal.json, writes and verifies the sealed file, then removes the original. Existing backups can remain. If the key or journal cannot be read, the monitor uses memory and displays a warning. A missing key cannot recover old records. Plaintext exports, launcher approvals and system notifications are outside this journal.
- **Scope** is observational. Canary doesn't intercept, rewrite or block another app’s traffic. Port hints do not reveal content. Redaction covers common tokens, credentials, private keys, URLs, paths, email addresses, IPs, UUIDs and long numbers. It may miss personal information and remove ordinary text. Review before sharing. No tool can recover packets it never observed.

## Build and verify

Run ./test.sh for parser, redaction, privacy, filesystem event and journal tests. Run ./build.sh to compile an ad-hoc signed build for the current architecture with Apple Command Line Tools. Open build/Canary.app or copy it to ~/Applications. Run ./render.sh to render SwiftUI views with generated sample data. The local build has no notarization or distribution signing.

Use `--mask-json` when you only need the structure of a JSON document. For free text, `--redact` recognizes patterns including credentials in commands, signed query parameters, Git remotes, and labeled names and contacts. It can miss unlabelled values or hide ordinary text. Review the copy before sharing. Neither command changes traffic or data already held by a service.

For explicit, local command-line redaction, pipe UTF-8 text up to 128 KiB to the executable. No clipboard access or background monitoring is started by this command.

```sh
printf '%s\n' 'Contact example@example.org' | ~/Applications/Canary.app/Contents/MacOS/Canary --redact
```

## Interpreting outgoing data

The Overview estimates bytes sent across sampled sockets, including private and shared addresses. Requests, background sync, connection checks and file transfers may all contribute. Private addresses can belong to a VPN or proxy. A port, an address or a byte count cannot identify the contents or establish that a transfer was harmless.

The latest 60 seconds are compared with the median of earlier active one-minute windows, up to 30. The comparison needs at least five complete earlier windows with traffic. A spike requires at least 256 KiB and at least four times the median. Gaps over 45 seconds reset the comparison. Spikes are logged for all observed senders. Spike and large upload notifications for watched processes require the traffic setting. The fixed per-sample upload threshold is independent.

Settings → Privacy → Keep new network events in memory excludes future network events and newly encountered route aliases from journal writes while enabled. Existing records remain, and app inventory and settings are still saved. Alert text in system banners omits names in this mode. Explicit exports can include masked events. No setting changes what other apps send. Redact text accepts up to 32 additional phrases separated by commas, matched literally without case sensitivity. Check the preview for anything missed.

## Claude Desktop investigation

**Tools → Claude report → Findings** reads local updater entries on demand and compares the new build on each recorded version transition against 19.39161.7 and 20.3155.1. It checks up to ten main logs of at most 16 MiB each. It reports whether the shared device-check endpoint name occurs without exporting raw log lines. The watchlist is specific to these reported macOS builds. Other releases are unclassified. Matching an installer, component name, feature flag or endpoint cannot prove that a device fingerprint was uploaded. Canary also flags a matching installed build during inventory, including on the first scan.

**How to block** lists the local Claude executable and bundled helper paths for review in an outbound firewall. Canary does not change firewall rules. A full block can interrupt chats, sync and updates. **Save report** includes version times, finding summaries, program paths with the home directory abbreviated, sources and instructions. Review before sharing. Run ~/Applications/Canary.app/Contents/MacOS/Canary --claude-report for the local text report without opening the dashboard.

## Before opening an app

**Tools → Check an app** reads an unpacked app without starting it. If exactly one different version with the same bundle identifier exists in the last inventory, Canary uses it for comparison. You can also select a second copy. Bundle identifiers and version strings are supplied by the app. A matching identifier does not authenticate the publisher. A manual check does not add a record to History. Automatic inventory continues independently when the monitor is on.

Canary reads selected usage descriptions from Info.plist and selected declarations from Contents/Resources/PrivacyInfo.xcprivacy. It groups data declarations outside its small dictionary under Other data collection. Changes inside a group may be missed. See [Apple’s privacy manifest documentation](https://developer.apple.com/documentation/bundleresources/privacy-manifest-files). Each metadata file is limited to 4 MiB. This check does not inspect every nested framework or check permission grants.

The main privacy manifest and up to 64 immediate frameworks under Contents/Frameworks are checked, with an 8 MiB total manifest parsing budget. Device and user identifiers, email, location, browsing and search history, contacts, product interactions and crash information are among the recognized categories. Linked-to-identity, tracking and analytics flags come from the publisher’s declarations. A declaration is not proof of collection.

The [component scanner](../Sources/Components.swift) reads up to 16 archives and 16 scripts directly under Resources, top-level Resources and Frameworks libraries and selected .node and .dylib files under .asar.unpacked. It caps traversal at 4,096 unpacked entries, 80 files and 768 MiB per scan. Check the partial-scan warning. It looks across included archives for the Umber Finch string, a known switch identifier and device_check_token, with an additional check for a nearby POST and JSON body. Generic archive string checks sample the first 16 MiB. The three targeted strings and request detector are checked beyond that boundary within the scan budget. A separate library scan checks selected symbol strings. These are references, not verified exports or runtime calls. A symbol and a request in different files never establish which fields were transmitted. Neither a missing encrypted component nor removal of a loader can be established solely by a missing name. Version comparisons show references no longer found and those still present.

The Claude watchlist is a review aid. The [independent analysis](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/claude-desktop-risk-control.md) distinguishes macOS static analysis from Windows execution tests. Do not extrapolate the Windows payload to a Mac. Canary’s fixtures simulate known versions and strings. They do not reconstruct a historical transmission.

**Since the last app change** counts retained first-seen route and spike events attributed to the same locally aliased application path. It excludes ambiguous spikes and events without a path match. After an hour it can compare equal windows before and after the change, up to 24 hours each, when a prior route was recorded and no intervening update invalidates the baseline. A spike and new route within ten minutes of each other after a privacy-related change warrant checking for an upload or sync. The summary is informational and does not trigger a block. Sampling gaps, reused process IDs, route rotation and installation moves can distort results. The switch to path-aware route identities can create fresh route observations after upgrading.

## Sharing a sample

The text tools accept up to 128 KiB of UTF-8. JSON mode requires an object or array and limits nesting to 32. JSON parsing can merge duplicate keys. Values become fixed placeholders and keys become numbered categories. Unknown names become generic fields. Recipients can still infer structure, list lengths and categories. Copy only after review. Examples are simulated. No live payload is captured.

## Approval and publisher continuity

Version 1.7 requests a fresh approval once because older records held only a signing hash. After successful opening, the shortcut stores the approved hash, team, bundle identifier, version, selected declaration categories and code reference labels in local preferences. A new build requires review. A change to the previously approved publisher or bundle identifier at that path refuses launch. A refusal keeps the prior baseline. Before resetting it, verify the publisher independently. The monitor cannot force apps to use a shortcut. Approvals are separate between launchers.

## Guarded Open

Choose Guarded Open from the Dock, then select an .app. The launcher resolves the selected path, checks Apple, Mac App Store or Developer ID signing requirements, and asks for approval on first use or a changed code directory hash. Unsigned, ad hoc signed, malformed and unsupported apps stay closed. Use Check an app for metadata without launching. Signing checks do not certify safety or notarization.

Approvals are stored separately by resolved installation path in each launcher’s preferences. Direct launches bypass the check. An already running app cannot be protected retroactively. Quit the relevant launcher before forgetting its approvals. To reset all approvals for the general picker use `defaults delete local.canary.guarded-open`. To inspect an arbitrary app with no launch, use `Canary --audit-guard /path/to/Example.app`. A dry run ignores saved approvals. Exit 1 means a review would be needed. Exit 2 means launch refused or invalid arguments.

## Privacy changelog

The scanner checks selected main executable entitlements for network access, camera, microphone, contacts, location, automation and Downloads write access. They are signing metadata. They do not prove a grant or runtime use. Electron string checks do not analyze native instructions. Each app’s history is associated with its locally aliased install path. Moves may appear as removal plus installation. Five recent changes appear initially. Expand the list to see additional retained changes. Of the 2,000 retained events, up to 256 places are reserved for recent inventory changes so a burst of connections cannot immediately evict them. The chosen expiry period and Clear local history apply to the changelog too. The current inventory survives clearing.

## Guarded Claude

The separate shortcut checks only /Applications/Claude.app. It starts no monitor. It verifies the bundle identifier and the Developer ID requirement for team Q6L2SF6YDW, including nested code and all architectures. It checks the main archive, version, selected metadata and the local cached device-check flag. It uses the same approval record as Guarded Open in its own preferences. The approval is local and can be altered by someone with access to the same user account.

A changed signing hash requires fresh approval. A version on the watchlist, the Umber Finch marker, an inline identifier request, a cached On value, an existing unreadable cache, a partial scan or failed signature verification stops the request. An absent cache or absent flag is inconclusive and does not by itself stop launch. Generic code references are presented during review because they can occur in legitimate code. A developer team change or new archive format can also cause refusal.

The check cannot protect direct launches, login items, deep links, an already running process or work done by other helpers. A file can change between the last check and launch. The app can also retrieve new settings after launch. No firewall rules are changed. This shortcut is not a system-wide execution policy.

Run `build/Canary.app/Contents/MacOS/Canary --audit-guard` for a read-only check. The dry run deliberately ignores saved approvals so it can show the first-use decision. It does not open Claude or authorize a build. To forget an approval, quit the shortcut and run `defaults delete local.canary.guarded-claude`.

## Unknown component checks

The [request detector](../Sources/Evidence.swift) examines included Electron archives and selected scripts in overlapping 512 KiB chunks. It checks up to 32 candidate reads per chunk in windows of about 4 KiB. It recognizes selected fetch, navigator.sendBeacon and axios.post bodies, direct reads, selected helpers, aliases, transformations and nested data. It skips common quoted strings and comments. The recognizer does not resolve full JavaScript scopes, arbitrary transports, native instructions or dynamically generated code. Dormant examples and lookalike methods may trigger a finding. No match is inconclusive.

For a reproducible check, run ./test.sh. The test uses an unfamiliar app, a synthetic request spanning a chunk boundary, and controls with unrelated references. There is no replay of the historical Umber Finch binary.

## Optional traffic in Claude Code

Canary --private-code passes its arguments to claude via /usr/bin/env with CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1, DISABLE_TELEMETRY=1, DISABLE_ERROR_REPORTING=1 and CLAUDE_CODE_ENABLE_TELEMETRY=0. Only use this with a trusted PATH. It does not edit your settings files. The settings copy action places the equivalent command on the clipboard. Review [Anthropic’s current documentation](https://code.claude.com/docs/en/data-usage) for exclusions such as WebFetch checks. This controls the session environment, without verifying the client’s actual outgoing traffic.

## Precision and coverage

Canary 1.10 also checks the main executable’s 64-bit Mach-O symbol table for selected undefined external symbols. The [import reader](../Sources/NativeImports.swift) supports thin binaries and standard universal containers, with bounded command, symbol and string table reads. An import indicates a dependency. It does not show that the app called the API or sent its output. Stripped, dynamically resolved and unsupported binaries can yield no findings. A library string reference is weaker evidence than an import. Neither alone triggers a guarded refusal.

The JavaScript check can follow several data categories through a simple named function that forwards arguments to a supported request body. It records distinct category and API pairs, up to 16 per archive. It omits arbitrary variable names, literal field values and destinations. This can miss changes that reuse the same data category and API. Reassignment, complex scopes, callbacks, unknown transports, native code and encrypted modules still need manual analysis. The tests include a renamed two-argument wrapper and verify that a read used only as its URL is not reported as body data.

## Reading an update

- **Changed contents** compares SHA-256 digests of selected archives, libraries and scripts at matching paths. The short identifier beside a filename distinguishes locations. For signed apps the code directory hash can also change after signing or a resource update. This indicates changed bytes or signing metadata. It cannot explain what a compiled function does. Cached inventories rely on size and timestamps. Use Check an app for a fresh scan.
- **Module evidence** follows a simple named import from a sibling JavaScript file with a single exported zero-argument helper into a supported request. The scan considers up to 16 top-level Resources scripts, with linking limited to files up to 64 KiB. No module is loaded. It does not resolve bundled module graphs or trace through native code. Module evidence alone does not force a guarded refusal.
- **Feature check around request** means a supported feature-check name occurs in a nearby conditional around a request pattern. It cannot establish where the setting came from or whether the branch ran. Both local options and remote settings can use the same APIs.
- **Large uploads on a newly observed route** counts threshold crossings on watched processes during the first 24 hours after the latest recorded change. A match needs the same installation, process name, address, protocol and port within ten minutes of first seeing that route. This differs from a general app traffic spike. It proves neither what was sent nor that the update caused the traffic. Known routes, missing process paths and sampling gaps limit coverage.
