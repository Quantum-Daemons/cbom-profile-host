#!/bin/sh
# The image without the seccomp profile, so the tools' sandbox cannot start.
#
#   tests/image/unconfined.sh <image>
#
# Docker's default seccomp profile refuses unshare(2), so the start-up check
# finds no sandbox and runs are refused. The process is alive (/healthz 200)
# but not ready (/readyz 503), and Docker reports the container unhealthy:
# a monitor that reads Docker's health, or /readyz, sees it. The health check
# runs every 2 s here instead of 30 s. Needs Docker and Python 3.
set -u
image=${1:?usage: tests/image/unconfined.sh <image>}
id=$(docker run -d --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --health-interval 2s --health-retries 2 --health-start-period 0s \
  -p 127.0.0.1::8080 "$image") || exit 1
trap 'docker logs "$id"; docker rm -f "$id" > /dev/null' EXIT
port=$(docker port "$id" 8080/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -n 1)
status=starting
for _ in $(seq 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$id")
  [ "$status" = unhealthy ] && break
  sleep 1
done
result=0
if [ "$status" = unhealthy ]; then
  echo "PASS Docker reports it unhealthy"
else
  echo "FAIL health: $status"
  result=1
fi
python3 -I - "http://127.0.0.1:$port" <<'EOF' || result=1
import json, sys, urllib.error, urllib.request
base = sys.argv[1]
def get(path):
    try:
        with urllib.request.urlopen(base + path, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
ok = True
status, body = get("/healthz")
print("%s /healthz %d" % ("PASS" if status == 200 else "FAIL", status))
ok &= status == 200
status, body = get("/readyz")
ready = json.loads(body)
good = status == 503 and ready["checks"]["sandbox"] is False
print("%s /readyz %d %s" % ("PASS" if good else "FAIL", status, ready))
ok &= good
sys.exit(0 if ok else 1)
EOF
exit $result
