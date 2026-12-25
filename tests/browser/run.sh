#!/bin/sh
# Browser check of the page against the service on this machine.
#
#   tests/browser/run.sh <screenshot-dir>
#
# Starts the service on 127.0.0.1 (plain HTTP, CBOM_HOST_COOKIE_SECURE=0, the
# sandbox required as in production) with a throwaway user, data directory
# and temporary root, starts headless Chrome, runs check.mjs, then stops both
# and removes what it made. Needs Python 3.12, Node.js 22 or later, and Chrome
# or Chromium (set CHROME to choose). PORT, ADMIN_PORT and DEVTOOLS_PORT set
# the ports (18765, the next one for the operator's page, and 19222).
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
shots=${1:?usage: tests/browser/run.sh <screenshot-dir>}
mkdir -p "$shots"
shots=$(cd "$shots" && pwd)
chrome=${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser)}
port=${PORT:-18765}
admin=${ADMIN_PORT:-$((port + 1))}
devtools=${DEVTOOLS_PORT:-19222}
work=$(mktemp -d)
server=""
operator=""
browser=""
stop() {
  [ -n "$browser" ] && kill "$browser" 2>/dev/null && wait "$browser" 2>/dev/null
  [ -n "$operator" ] && exec 8>&-
  [ -n "$server" ] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null
  rm -rf "$work"
}
trap stop EXIT
umask 077
mkdir "$work/data" "$work/tmp" "$work/chrome"
python3 -I -c 'import secrets; print(secrets.token_urlsafe(18))' > "$work/password"
cd "$repo" || exit 1
python3 -I -c 'import sys; sys.path.insert(0, "."); from host import users
users.save(sys.argv[1], {"tester": users.hash_password(open(sys.argv[2]).read().strip(), n=2 ** 12)})' \
  "$work/data/users.json" "$work/password" || exit 1
invite="#invite=guest.$(python3 -I -c 'import sys; sys.path.insert(0, "."); from host import users
print(users.invite(sys.argv[1], "guest"))' "$work/data/users.json")" || exit 1
CBOM_HOST_DATA_DIR="$work/data" python3 -B -m host.accounts token add tester build-server > /dev/null || exit 1

CBOM_HOST_DATA_DIR="$work/data" CBOM_HOST_TMP_DIR="$work/tmp" CBOM_HOST_COOKIE_SECURE=0 \
  CBOM_HOST_BIND=127.0.0.1 CBOM_HOST_PORT="$port" python3 -B -m host > "$shots/server.log" 2>&1 &
server=$!
# The operator's page runs for as long as its input is open.
mkfifo "$work/input" && exec 8<>"$work/input"
CBOM_HOST_DATA_DIR="$work/data" CBOM_HOST_ADMIN_PORT="$admin" python3 -B -m host.admin \
  < "$work/input" > "$work/admin-link" 2> "$shots/admin.log" 8>&- &
operator=$!
"$chrome" --headless=new --remote-debugging-address=127.0.0.1 --remote-debugging-port="$devtools" \
  --user-data-dir="$work/chrome" --no-first-run --no-default-browser-check --disable-extensions \
  --disable-background-networking --disable-sync --disable-component-update about:blank \
  > "$shots/chrome.log" 2>&1 &
browser=$!

ready=""
for _ in $(seq 150); do
  if curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 \
     && curl -fs "http://127.0.0.1:$devtools/json/version" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ -z "$ready" ]; then
  echo "the service or Chrome did not start; see $shots/server.log and $shots/chrome.log" >&2
  exit 1
fi
node "$here/check.mjs" "$devtools" "http://127.0.0.1:$port" "$work/password" \
  "$repo/tests/fixtures" "$shots" "$repo/submodules/pkic-cbom/tests/fixtures/scanner" "$invite" "$(cat "$work/admin-link")"
