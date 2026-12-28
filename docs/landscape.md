# Where Canary fits

A shortlist of 14 overlapping products, grouped by the job a Mac user might hire them to do. This is a sample from public product pages, not an exhaustive count or a hands-on benchmark. It counts separate products from the same vendor.

| Job | Products |
| --- | --- |
| Track permissions or local system changes | [PermitPeek](https://barframe.com/apps/permitpeek/), [SentryKit](https://github.com/NurikDz/SentryKit), [MacAudit](https://github.com/navjotk8690/macaudit) |
| Inspect software before opening it | [App Trust Preview](https://apptrustpreview.com/), [Apparency](https://mothersruin.com/software/Apparency/), [Suspicious Package](https://mothersruin.com/software/SuspiciousPackage/) |
| Monitor or control outgoing traffic | [Little Snitch](https://www.obdev.at/products/littlesnitch/index.html), [Little Snitch Mini](https://www.obdev.at/products/littlesnitch-mini/index.html), [LuLu](https://objective-see.org/products/lulu.html), [TripMode](https://tripmode.ch/) |
| Investigate requests in configured debugging environments | [Proxyman](https://proxyman.com/), [Charles](https://www.charlesproxy.com/), [mitmproxy](https://mitmproxy.org/), [Fiddler Everywhere](https://www.telerik.com/fiddler/fiddler-everywhere) |

[App Trust Preview](https://apptrustpreview.com/) already compares builds. [LuLu](https://objective-see.org/products/lulu.html) already blocks unknown outbound connections. Canary’s strongest angle is the short investigation that connects an app change to subsequently observed activity, explains uncertainty and helps someone share evidence with the sensitive values removed.

## What to validate next

1. Replay a labeled collection of benign and telemetry-changing updates. Publish detections, misses, false alerts per day, timing and memory use. Include renamed components and legitimate diagnostics.
2. Add a local evidence view for requests exported from a developer’s own test client. Show observed field names separately from inferred categories. Default to discarding raw input.
3. Explore an optional, separately authorized [macOS network filter](https://developer.apple.com/documentation/networkextension/nefilterdataprovider) for blocking connections. It needs the appropriate [entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension). Filtering a connection does not reveal the plaintext inside TLS.
