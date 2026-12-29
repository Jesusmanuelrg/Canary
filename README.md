<div align="center">
  <img src="docs/canary.png" width="112" height="112" alt="Canary logo">

# Canary

### What changed when your Mac app updated?

Read a privacy changelog for your apps. Check a signed build before opening it.

**macOS 14+**　·　**Native Swift**　·　**Local only**　·　**No account**

[Watch the 23-second film](launch/Canary.mp4)　·　[Try it](#try-it)　·　[How it works](docs/guide.md)

</div>

![Canary shows changes in a simulated app update, including new device ID and analytics references](docs/check.png)

> **Try this first**　Open **Tools → Check an app → Try example**. A fictional editor has added a device ID declaration and code that puts an identifier into a request. See exactly what triggered the warning without installing a test app.

## How to run Canary

No LLM, account, API key or subscription. Local rules compare the evidence. Open **Canary** for monitoring or use a guarded shortcut on its own. [Start here](Start%20Here.txt) covers setup, login and quitting.

## Open apps as usual

While Canary is running, it checks the app named in macOS launch notifications, including apps opened outside Applications. It compares the bundle with prior evidence and flags meaningful changes in History. Unchanged apps stay quiet. Enable **Open at login** in Settings for everyday use.

**Timing matters.** macOS can start the app before the check finishes. Some launches produce no usable notification. For a decision before opening a specific build, use a guarded launcher.

## Put the check in your Dock

Drag **Guarded Open.app** to the Dock. Choose an app when you want to open it through Canary. It verifies supported Apple, App Store and Developer ID signatures, then asks you before opening a new build. The monitor can stay closed.

For Claude Desktop, **Guarded Claude.app** goes straight to `/Applications/Claude.app` and also checks the expected publisher and cached device-check setting.

| When you use a guarded launcher | What happens |
| --- | --- |
| First use or a changed signed build | The app stays closed until you approve that build. |
| Same approved build, checks pass | The app opens without another prompt. |
| Publisher or bundle identity change, watchlist match, identifier request, enabled cached check or failed verification | The shortcut refuses to launch the app, even if you previously approved it. |

**Scope**　Opening an app directly, at login or from a link bypasses the shortcut. It cannot stop a running app or filter network requests. A missing cache gives no evidence about future remote settings. [Read the exact checks](docs/guide.md#guarded-claude).

## Quiet by default

![A sample privacy changelog showing one alert and two quiet changes](docs/apps.png)

Every finding comes with a reason and a suggested action. The label describes how soon to review the code. It cannot establish that data left your Mac.

| Concern | Example | What happens |
| --- | --- | --- |
| Routine | An analytics library appears without a supported data flow | Recorded quietly |
| Worth reviewing | New tracking declaration or a device-check endpoint with unknown fields | Shown in the app |
| High concern | An identifier in a supported request body, a known watchlisted version or a changed signing team | New high-concern findings can trigger a banner if enabled |

**Guarded Open** applies separate launch rules. A partial scan may stop a guarded launch even if the privacy evidence is inconclusive. Address and volume alerts are optional.

## One update, three questions

**What changed?** Pick a downloaded `.app`. Canary checks the bundle without launching it. Compare it with another copy to see changes to the signing team, selected components, privacy declarations and references to telemetry code.

**Did its behavior change?** Open an app in Overview. Canary counts new routes and traffic spikes recorded since its last detected change. A sync or an upload can explain a spike. The timing helps you investigate, but cannot prove a connection.

**What can I share?** Paste a JSON sample under **Tools → Redact text**. Compare the original with a copy that replaces every value and groups field names into categories. You decide what leaves your Mac.

| Traffic after an update | What a recipient would see |
| --- | --- |
| [![Traffic review with simulated data](docs/inspect.png)](docs/inspect.png) | [![JSON with field names grouped and values hidden](docs/mask.png)](docs/mask.png) |

*All screenshots and the film use synthetic data. The example is illustrative. It makes no claim about an actual transmission.*

## What if nobody knows the tracker’s name?

Canary follows selected device reads through simple helper functions, immutable variables and nested request bodies in sampled Electron code. It also checks native library references and secondary archives separately. Imagine an update adds this line with an arbitrary field name.

```js
const machine = os.hostname();
fetch(destination, {method: "POST", body: JSON.stringify({x7: machine})})
```

Canary flags the computer name inside the request body. It does not need the module name, destination, or a known version. The guarded launchers refuse to start the selected app when they see this pattern. The code could also be a dormant example. This is a narrow static check, and indirect or encrypted code can evade it.

## Would it have caught Umber Finch?

Canary can flag a watchlisted Claude Desktop version even when the app is already installed. It also looks for the literal `umber-finch` in selected component names and the main Electron archive. A new combination of identifier or activity references and event code can raise a separate warning even without that name.

| What Canary found | What you can conclude |
| --- | --- |
| Watchlisted version or matching name | Review this build before opening it. |
| Device ID declaration and event code | Collection is plausible. The references could be unrelated. |
| A cached switch or an updater entry | There is local evidence of a setting or version change. |
| Outbound bytes | Network activity occurred. Contents and purpose remain unknown. |

**Canary cannot inspect encrypted requests or stop another app from sending them.** If the change concerns you, keep the app closed. Set outbound rules for the app and its helpers in a firewall such as [LuLu](https://objective-see.org/products/lulu.html) before opening it. **Tools → Claude report → How to block** helps identify the executables.

[Read the detection limits and local data policy](docs/guide.md) · [Review the independent Claude Desktop analysis](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/claude-desktop-risk-control.md)

## Try it

Build from source on a Mac with Apple Command Line Tools. The build is ad hoc signed for local testing. It has no Developer ID signature or notarization.

```sh
./build.sh
```

Open `build/Guarded Open.app` to choose an app or `build/Guarded Claude.app` for the Claude shortcut. Open `build/Canary.app` to start monitoring. Click the bird in the menu bar. Closing the window keeps the monitor running. **⌘Q** stops it.

### Start Claude Code with opt-outs

In **Settings → Claude Code**, copy the session command. You can also use the following wrapper with a trusted `claude` executable on your PATH.

```sh
./build/Canary.app/Contents/MacOS/Canary --private-code
```

This starts a real Claude Code session with [documented opt-outs](https://code.claude.com/docs/en/data-usage) for optional traffic, metrics and error reporting. Remote Control may be unavailable. Prompts can still go to the model provider. These flags apply only to the launched session and have no effect on Claude Desktop.

### Prefer a one-time check?

These commands run offline and exit without starting the monitor.

```sh
canary=./build/Canary.app/Contents/MacOS/Canary

# Inspect without opening or approving anything. Exit 1 means review, 2 means held.
"$canary" --audit-guard /System/Applications/TextEdit.app

# Compare a download with the installed copy
"$canary" --check-app ~/Downloads/Example.app /Applications/Example.app

# Replace all JSON values and group the keys
printf '%s' '{"device_id":"demo-23","email":"sam@example.org"}' | "$canary" --mask-json

# Review a redacted copy of a log
"$canary" --redact < example.log

# Withhold the entire input on a sensitive match
if "$canary" --guard < example.log > reviewed.txt; then
  echo "No pattern matched. Review reviewed.txt before sharing."
fi
```

`--check-app` returns **0** for no flagged match, **1** for review and **2** for an error or partial scan. A zero result cannot certify safety. For `--guard`, require success before using stdout. Never pipe it directly into a sender that could act on empty input.

Text matching is best effort. The JSON preview preserves shape, array lengths and field categories. It changes the schema and is intended for sharing examples. Neither tool alters another app’s traffic.

## Your data

No account, cloud service, root helper or installed TLS certificate. The local journal can contain app and process names, dates, version history, masked addresses and component names. Canary encrypts the journal using AES-GCM with a local Keychain key. Choose 1, 3, 7 or 30 days of event history in Settings. Plaintext exports, system notifications and launcher approvals are separate. Enable **Keep new network events in memory** to limit future network writes. Previously saved records stay on disk until cleared or expired.

[Storage, sampling and alert details](docs/guide.md) · [Detector source](Sources/Monitor.swift) · [Masking source](Sources/Core.swift)

## Verify the claims

```sh
./test.sh          # Synthetic app updates, privacy changes, traffic and masking
./build.sh         # Local release build
./Tests/cli.sh     # Check exit codes and withheld output
./render.sh        # Generate screenshots from synthetic data
```

The desktop app has no third-party package dependencies. The [film](launch/) has a separate toolchain and original synthesized audio.

[Detection benchmark](docs/benchmark.md) · [Verification notes and release limits](docs/verification.md) · [Related tools](docs/landscape.md)
