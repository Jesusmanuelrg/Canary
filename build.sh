#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
app=build/Canary.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" build/Canary.iconset
swiftc -target "$(uname -m)-apple-macos14.0" -Osize -whole-module-optimization Sources/*.swift -o "$app/Contents/MacOS/Canary"
cp Info.plist "$app/Contents/"
swift Icon.swift build/Canary.iconset
iconutil -c icns build/Canary.iconset -o "$app/Contents/Resources/Canary.icns"
codesign --force --sign - "$app"
codesign --verify --strict "$app"

# Same executable, distinct bundle and preferences. No background monitor in the shortcut.
for target in Claude Open; do
guarded="build/Guarded $target.app"
mkdir -p "$guarded/Contents/MacOS" "$guarded/Contents/Resources"
cp "$app/Contents/MacOS/Canary" "$guarded/Contents/MacOS/Canary"
cp "$app/Contents/Resources/Canary.icns" "$guarded/Contents/Resources/"
cp Info.plist "$guarded/Contents/"
plutil -replace CFBundleName -string "Guarded $target" "$guarded/Contents/Info.plist"
plutil -replace CFBundleIdentifier -string "local.canary.guarded-$(echo "$target" | tr A-Z a-z)" "$guarded/Contents/Info.plist"
codesign --force --sign - "$guarded"
codesign --verify --strict "$guarded"
done
