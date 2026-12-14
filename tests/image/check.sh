#!/bin/sh
# The image run as docs/deploy.md runs it, with a throwaway user and volume.
#
#   tests/image/check.sh <image> <seccomp-profile>
#
# Starts the container read-only, with no capability, no-new-privileges, the
# seccomp profile deploy/seccomp.py writes and a tmpfs /tmp, on a loopback
# port (plain HTTP, so CBOM_HOST_COOKIE_SECURE=0). tests/image/client.py
# then runs a CBOM alone and a scan with three answers files through it (one
# that scanner_to_profile.py takes, two that it refuses). Afterwards it
# checks that the container's /tmp is empty, prints the container's log and
# removes the container and the volume. Needs Docker and Python 3.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${1:?usage: tests/image/check.sh <image> <seccomp-profile>}
seccomp=${2:?usage: tests/image/check.sh <image> <seccomp-profile>}
work=$(mktemp -d)
volume="cbom-profile-host-check-$$"
id=""
stop() {
  if [ -n "$id" ]; then
    docker logs "$id" > "$work/container.log" 2>&1
    echo "--- container log"
    cat "$work/container.log"
    docker rm -f "$id" > /dev/null
  fi
  docker volume rm "$volume" > /dev/null 2>&1
  rm -rf "$work"
}
trap stop EXIT
umask 077
python3 -I -c 'import secrets; print(secrets.token_urlsafe(18))' > "$work/password"
docker volume create "$volume" > /dev/null || exit 1
docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$volume:/data" "$image" python -I -c 'import sys
from host import users
users.save("/data/users.json", {"tester": users.hash_password(sys.stdin.read().strip())})' \
  < "$work/password" || exit 1
id=$(docker run -d --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
  --cap-drop ALL --security-opt no-new-privileges --security-opt "seccomp=$seccomp" \
  -e CBOM_HOST_COOKIE_SECURE=0 -v "$volume:/data" -p 127.0.0.1::8080 "$image") || exit 1
port=$(docker port "$id" 8080/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -n 1)
status=starting
for _ in $(seq 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$id")
  [ "$status" = healthy ] && break
  sleep 1
done
echo "health: $status"
[ "$status" = healthy ] || exit 1
python3 -I "$here/client.py" "http://127.0.0.1:$port" "$work/password" "$repo"
result=$?
left=$(docker exec "$id" python -I -c 'import os; print(len(os.listdir("/tmp")))')
if [ "$left" = 0 ]; then
  echo "PASS nothing is left in the container's /tmp"
else
  echo "FAIL the container's /tmp holds $left entries"
  result=1
fi
exit $result
