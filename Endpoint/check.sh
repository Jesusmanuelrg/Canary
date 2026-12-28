#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
flags=(-mmacosx-version-min=14.0 -fblocks -Wall -Wextra -Werror -lEndpointSecurity)
clang "${flags[@]}" -DPOLICY_TEST Endpoint/guard.c -o build/policy-test
build/policy-test
clang "${flags[@]}" -Os Endpoint/guard.c -o build/CanaryEndpoint
