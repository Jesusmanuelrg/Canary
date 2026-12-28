#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
sources=()
for file in Sources/*.swift; do
  if [[ "$file" != Sources/main.swift ]]; then sources+=("$file"); fi
done
swiftc -D CANARY_PREVIEW -target "$(uname -m)-apple-macos14.0" "${sources[@]}" Tests/Render/main.swift -o build/render
build/render
build/render --small
