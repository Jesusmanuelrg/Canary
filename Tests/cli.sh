#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
bin=build/Canary.app/Contents/MacOS/Canary
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf 'plain text' | "$bin" --guard > "$work/out"
test "$(cat "$work/out")" = "plain text"
withheld() {
  local expected=$1 command=$2 input=$3 status=0
  printf '%s' "$input" | "$bin" "$command" > "$work/out" 2>"$work/err" || status=$?
  test "$status" = "$expected"
  test ! -s "$work/out"
  ! grep -q hideMe "$work/err"
}
withheld 1 --guard 'Authorization: Bearer hideMe'
withheld 2 --mask-json '{"hideMe":'
printf '{"email":"hideMe"}' | "$bin" --mask-json > "$work/out"
grep -q _identity "$work/out"
if grep -q hideMe "$work/out"; then exit 1; fi
printf '%s\n' '{"name":"hideMe"}' 'contact: hideMe' 'git@github.com:hideMe/repo.git' 'kept text' |
  "$bin" --redact > "$work/out"
grep -qx 'kept text' "$work/out"
if grep -q hideMe "$work/out"; then exit 1; fi
mkdir -p "$work/Claude.app/Contents"
plutil -create xml1 "$work/Claude.app/Contents/Info.plist"
plutil -insert CFBundleShortVersionString -string 20.3155.1 "$work/Claude.app/Contents/Info.plist"
status=0
"$bin" --check-app "$work/Claude.app" > "$work/out" || status=$?
test "$status" = 1
grep -q watchlist "$work/out"
echo 'CLI guard, JSON masking and offline app check passed.'
cat > "$work/claude" <<'STUB'
#!/bin/bash
set -eu
test "$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" = 1
test "$DISABLE_TELEMETRY" = 1
test "$DISABLE_ERROR_REPORTING" = 1
test "$CLAUDE_CODE_ENABLE_TELEMETRY" = 0
test "$1" = 'two words'
echo "Private Code environment and argument boundaries passed"
STUB
chmod +x "$work/claude"
PATH="$work:/usr/bin:/bin" "$bin" --private-code "two words"
# The only positive evidence here is the request expression.
app="$work/Unlisted.app/Contents"
mkdir -p "$app/Resources"
plutil -create xml1 "$app/Info.plist"
printf '%s' 'fetch(url,{body:JSON.stringify({x7:os.hostname()})})' > "$app/Resources/app.asar"
status=0
"$bin" --check-app "$work/Unlisted.app" > "$work/out" || status=$?
test "$status" = 1
grep -Eq 'device or account|machine ID|computer name' "$work/out"
printf '%s' 'const name=os.hostname();fetch(url,{body:JSON.stringify({x7:1})})' > "$app/Resources/app.asar"
"$bin" --check-app "$work/Unlisted.app" > "$work/out"
echo 'Unknown app flagged only when the request contained the identifier'
status=0
"$bin" --audit-guard "$work/Unlisted.app/" > "$work/out" || status=$?
test "$status" = 2
if test -d /System/Applications/TextEdit.app; then
  status=0
  "$bin" --audit-guard /System/Applications/TextEdit.app/ > "$work/out" || status=$?
  test "$status" = 1
fi
echo 'Guard audit exit codes passed'
native="$work/Probe.app/Contents"
mkdir -p "$native/MacOS"
plutil -create xml1 "$native/Info.plist"
plutil -insert CFBundleExecutable -string Probe "$native/Info.plist"
printf '#include <unistd.h>\nint main(void){ char b[256];return gethostname(b,256); }\n' |
  clang -x c - -o "$native/MacOS/Probe"
"$bin" --check-app "$work/Probe.app" > "$work/out"
grep -q 'Native import · computer name (gethostname)' "$work/out"
echo 'Native import recognized without executing the fixture or triggering a blocking finding'
printf '%s' 'export function read(){return os.hostname()}' > "$app/Resources/source.mjs"
printf '%s' "import {read as v} from './source.mjs'; axios.post(endpoint,{x:v()})" > "$app/Resources/destination.js"
status=0
"$bin" --check-app "$work/Unlisted.app" > "$work/out" || status=$?
test "$status" = 1
grep -q 'source.mjs → destination.js' "$work/out"
if grep -q 'No supported link' "$work/out"; then exit 1; fi
echo 'Cross-file request evidence appears consistently in the CLI report'
for i in {1..15}; do touch "$app/Resources/extra-$i.js"; done
status=0
"$bin" --check-app "$work/Unlisted.app" > "$work/out" || status=$?
test "$status" = 2
grep -q 'only read part' "$work/out"
echo 'Exceeding the script limit reports an incomplete scan'
