# Canary 1.12 verification notes

## What the tests cover

- A temporary Applications folder receives a fixture app, an update with a marker across read boundaries, a later update and removal. Normal installs and updates stay quiet.
- A separate, unlisted fixture puts a machine identifier inside a request. Tests distinguish that code from a separate hostname read and an unrelated request. No historical Claude binary was executed.
- A simulated receipt includes new privacy declarations. A second identical scan stays quiet. Tests cover a journal without prior code signals, selected entitlement flags and aliases for app paths.
- More than 2,000 network entries are injected before an app update. The update survives the burst and expires after seven days.
- On a Mac with TextEdit, a read-only test verifies its signature. Simulated first use and a mismatched approval require review. The same signature passes with the matching approval. An unsigned fixture is refused.
- The CLI suite uses a stand-in executable for Claude Code. It verifies the opt-out environment, not the actual behavior of a third-party service.
- Launch fixtures exercise the bundle-check handler directly with pause, repeated notices, an external app change and an inventory refresh. Live notification timing still needs a Mac session.
- Additional fixtures cover framework declarations, adjacent const assignments, three JavaScript APIs, quoted examples and comments. Approval checks hold a different signing team. Same-name route observations at another installation path are excluded.

## Checking a report

Run `./test.sh`, then `./build.sh` and `./Tests/cli.sh`. Compare two copies of a signed application with the same bundle identifier using `--check-app NEW.app OLD.app`. A changed hash indicates changed content. Review new and removed references separately. A new hostname in a supported request body carries more weight than a library name alone.

For a reproducible check without the known Claude indicators, use `./Tests/blind.sh /path/to/Example.app`. The [benchmark notes](benchmark.md) describe what this test can establish. No current test establishes whether the original affected Mac build sent a device report.

## Storage and pre-execution checks

Tests inject temporary random keys for migration, expiry, authenticated corruption detection and reload. Real Keychain access across upgrades and login sessions still requires live testing. The regular app never starts an Endpoint Security client.

[Endpoint/guard.c](../Endpoint/guard.c) is an experimental separate executable. The build compiles it and tests its decision function without enrolling, installing or running it as root. The CLI option `--export-pin /Applications/Example.app` prints a reviewed candidate’s signing hash and executable path on separate lines after static checks. Export grants no approval. An administrator must review each candidate independently. The client accepts alternating hash and exact executable path arguments for up to 256 entries. Its authorization callback compares the executable code directory hash supplied by macOS and declines changes at enrolled paths. It allows unrelated or truncated paths. This does not cover moves, separate helpers, resource-only modifications, additional architecture slices or remote settings. There is no deployed system-wide policy.

A live trial requires the [Apple Endpoint Security entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client), a matching provisioning profile, signing, Full Disk Access and a controlled privileged deployment. Test approval, replacement, update recovery, permissions, timeouts and event coverage on a separate test Mac before considering distribution. The entitlements file alone grants no permission.

## Remaining release work

The local builds are ad hoc signed. A public release still needs Developer ID signing, notarization and testing on a clean Mac. Exercise the real picker, approval prompts, success and error callbacks, login items, and notifications. Measure idle resource use and false positives over a representative set of real updates. A dry run is not an end-to-end launch test.

The app does not intercept every launch or enforce a system-wide firewall. It cannot certify that an app is safe or prove that a particular field was transmitted. Approval identifies a particular signed build at a particular path. An app or its remote configuration can change after the final check.
