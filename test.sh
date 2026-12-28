#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
sources=()
for file in Sources/*.swift; do
  if [[ "$file" != Sources/main.swift ]]; then sources+=("$file"); fi
done
swiftc Sources/Core.swift Tests/main.swift -o build/check
build/check
swiftc "${sources[@]}" Tests/Integration/main.swift -o build/integration
build/integration
./Endpoint/check.sh
