#!/bin/bash
# Build local test artifacts from an explicit allowlist. No installation or publishing.
set -euo pipefail
cd "$(dirname "$0")"
./test.sh
./build.sh
./Tests/cli.sh
version=$(plutil -extract CFBundleShortVersionString raw Info.plist)
base="Canary-$version"
out="$base-macOS-$(uname -m).zip"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
for app in Canary "Guarded Claude" "Guarded Open"; do
  codesign --verify --strict "build/$app.app"
  test "$(plutil -extract CFBundleShortVersionString raw "build/$app.app/Contents/Info.plist")" = "$version"
  mkdir -p "$stage/$app.app/Contents/"{MacOS,Resources}
  for path in Info.plist MacOS/Canary Resources/Canary.icns; do
    cp -p "build/$app.app/Contents/$path" "$stage/$app.app/Contents/$path"
  done
  cp -R "build/$app.app/Contents/_CodeSignature" "$stage/$app.app/Contents/"
  codesign --verify --strict "$stage/$app.app"
done
cp "Start Here.txt" "$stage/"
(cd "$stage" && zip -Xqr "$out" ./*.app "Start Here.txt")
zip -Xq "$stage/$base-source.zip" .gitignore README.md "Start Here.txt" docs/*.md docs/*.png Sources/*.swift Tests/main.swift Tests/Integration/main.swift Tests/Render/main.swift Tests/cli.sh Tests/benchmark.py Tests/blind.sh Endpoint/{check.sh,guard.c,entitlements.plist} build.sh test.sh render.sh release.sh Info.plist Icon.swift launch/{.gitignore,Canary.mp4,build.sh,cues.json,film.js,index.html,music.py,package.json,render.cjs,verify.py} launch/assets/*.png
for artifact in "$stage/"*.zip; do
  unzip -tq "$artifact"
  mv "$artifact" build/
done
