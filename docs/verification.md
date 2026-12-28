# Canary 1.8 verification notes

## What the tests cover

- A temporary Applications folder receives a fixture app, an update with a marker across read boundaries, a later update and removal. Normal installs and updates stay quiet.
- A separate, unlisted fixture puts a machine identifier inside a request. Tests distinguish that code from a separate hostname read and an unrelated request. No historical Claude binary was executed.
- A simulated receipt includes new privacy declarations. A second identical scan stays quiet. Tests cover a journal without prior code signals, selected entitlement flags and aliases for app paths.
- More than 2,000 network entries are injected before an app update. The update survives the burst and expires after seven days.
- On a Mac with TextEdit, a read-only test verifies its signature. Simulated first use and a mismatched approval require review. The same signature passes with the matching approval. An unsigned fixture is refused.
- The CLI suite uses a stand-in executable for Claude Code. It verifies the opt-out environment, not the actual behavior of a third-party service.
- Launch fixtures exercise the bundle-check handler directly with pause, repeated notices, an external app change and an inventory refresh. Live notification timing still needs a Mac session.
- Additional fixtures cover framework declarations, adjacent const assignments, three JavaScript APIs, quoted examples and comments. Approval checks hold a different signing team. Same-name route observations at another installation path are excluded.

## Remaining release work

The local builds are ad hoc signed. A public release still needs Developer ID signing, notarization and testing on a clean Mac. Exercise the real picker, approval prompts, success and error callbacks, login items, and notifications. Measure idle resource use and false positives over a representative set of real updates. A dry run is not an end-to-end launch test.

The app does not intercept every launch or enforce a system-wide firewall. It cannot certify that an app is safe or prove that a particular field was transmitted. Approval identifies a particular signed build at a particular path. An app or its remote configuration can change after the final check.
