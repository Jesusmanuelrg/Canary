#!/bin/bash
# Compile a standalone offline scanner with product-specific lookup terms disabled.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp Sources/*.swift "$work/"
python3 - "$work" <<'PY'
from pathlib import Path
import sys
terms = ['umber-finch', 'device_check_token', '4002574122', '19.39161.7', '20.3155.1',
         'readMacPlatformUuid', 'currentInputAgeMs', 'listTcpListeners', 'hardwareKeyGetOrCreate']
for name in ['Components','Monitor','Evidence','Report','Privacy']:
    file = Path(sys.argv[1]) / (name + '.swift')
    text = file.read_text()
    for i, term in enumerate(terms):
        text = text.replace(term, '__disabled_canary_indicator_' + str(i))
    file.write_text(text)
PY
swiftc -target "$(uname -m)-apple-macos14.0" "$work"/*.swift -o "$work/scanner"
CANARY_TEST_BINARY="$work/scanner" python3 Tests/benchmark.py "$@"
