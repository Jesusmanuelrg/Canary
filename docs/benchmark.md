# Canary detection benchmark

Run `./build.sh` and then `python3 Tests/benchmark.py` on macOS. Append paths to readable app bundles to measure additional scans. The [fixture set](../Tests/benchmark.py) writes inert strings into temporary bundles and starts the Canary CLI only.

## Canary 1.12

Canary found **24 of 27** synthetic JavaScript flows into request bodies. **None of 26 controls** produced a request finding. The three misses used a custom transport, template interpolation and a helper called before its declaration. The benchmark lists these separately so they remain visible. These figures describe the fixtures, not a detection rate for real apps.

| Bundle inspected without launch | Default rules | Claude-specific indicators disabled |
| --- | --- | --- |
| Maccy 2.7.1 and 2.8.0 | Routine | Routine |
| Claude Desktop 20.3155.2 | Worth reviewing. Device-check request code | Worth reviewing. Identifier and analytics references may be unrelated |

The generic result gives someone a reason to look closer. It cannot identify the original module or establish what ran. The historical affected build was unavailable for replay. See the rule-removal procedure below.

## Earlier results on one Apple silicon Mac, version 1.9

Eight of nine synthetic requests were flagged. All eight negative examples stayed quiet. The scanner recognized a direct read, a named helper, an arrow function, immutable aliases, nested objects, an intervening statement, arrays and a literal bracket property. It missed a custom transport. Negative examples include unused helpers, unrelated fields, comments, a quoted example and an identifier length. These are small regression fixtures. They do not measure accuracy across desktop apps.

| Bundle inspected without launch | Finding | Elapsed |
| --- | --- | --- |
| Maccy 2.7.1 | No match in selected checks | 37 ms |
| Maccy 2.8.0 | No match in selected checks | 23 ms |
| TextEdit | No match in selected checks | 17 ms |
| Claude Desktop 20.3155.2 | Device-check POST code, unknown fields | 774 ms |

Largest child peak resident memory was 19.9 MiB. Timings include CLI startup and may benefit from filesystem caches. Idle monitoring, large inventories and notification timing were not measured.

The two [Maccy 2.7.1](https://github.com/p0deje/Maccy/releases/tag/2.7.1) and [2.8.0](https://github.com/p0deje/Maccy/releases/tag/2.8.0) release archives matched the GitHub release digests and passed local signature verification after extraction. Comparing these versions with `--check-app NEW.app OLD.app` found no new selected declarations. This is a real update comparison without a ground-truth label for telemetry.

The Claude sample contained four known symbol strings in the native binding and a separate JSON POST pattern in ion-dist.asar. These are targeted signatures added after external reporting. The scan does not demonstrate autonomous discovery of the original incident. It does not show that the native functions ran, identify the POST body, prove delivery or determine server retention. No historical Claude binary was available for a blind replay.

No personal logs, inspected application binaries or live payloads are included.

## 1.11 check without known product indicators

Run `./Tests/blind.sh /path/to/older.app /path/to/newer.app` to compile a disposable scanner that substitutes inert markers for the two Claude watchlist versions, component name, switch identifier, device-check endpoint and four reported binding names. It scans each argument independently. It uses standard OS APIs and generic identifier and event references. It runs only the test scanner. The input apps stay closed.

With these lookups disabled, the scanner flagged 8 of 9 synthetic flows and none of the 8 controls. The custom transport was missed. Maccy 2.7.1 and 2.8.0 produced no watchlist or telemetry warning. Claude Desktop 20.3155.2 produced a generic possible-telemetry finding. It did not establish the presence of Umber Finch, any particular request payload, or a reason to block that release. These samples were already familiar to the developer. This is a rule-removal experiment, not an independent blind evaluation. There is still no historical affected Claude build in the test set.
