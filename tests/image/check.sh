#!/bin/sh
# The image run as docs/deploy.md runs it, with a throwaway user and volume.
#
#   tests/image/check.sh <image> <seccomp-profile>
#
# Starts the container read-only, with no capability, no-new-privileges, the
# seccomp profile deploy/seccomp.py writes and a tmpfs /tmp, on a loopback
# port (plain HTTP, so CBOM_HOST_COOKIE_SECURE=0), and waits until Docker
# reports it healthy (the health check asks /readyz). tests/image/client.py
# then runs a CBOM alone, a scan with three answers files through it (one
# that scanner_to_profile.py takes, two that it refuses) and a CBOM a tool
# crashes on. Afterwards it checks that the container's /tmp is empty, that
# `docker stop` ends it promptly with exit 0 (it handles SIGTERM), and that
# the image holds no TEA reader. Before the stop it makes and restores a copy
# with deploy/backup.sh. Then it starts the payment-notification
# receiver from the same image, on the same data volume with a secret of its
# own, and tests/image/webhook_client.py posts synthetic signed events to it.
# It prints the containers' logs and removes the containers and volumes.
# Needs Docker and Python 3.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=${1:?usage: tests/image/check.sh <image> <seccomp-profile>}
seccomp=${2:?usage: tests/image/check.sh <image> <seccomp-profile>}
work=$(mktemp -d)
volume="cbom-profile-host-check-$$"
secret_volume="cbom-profile-host-check-secret-$$"
id=""
hook=""
stop() {
  for c in "$id" "$hook"; do
    if [ -n "$c" ]; then
      docker logs "$c" > "$work/container.log" 2>&1
      echo "--- log of $c"
      cat "$work/container.log"
      docker rm -f "$c" > /dev/null
    fi
  done
  docker volume rm "$volume" "$secret_volume" > /dev/null 2>&1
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

# The contact form: a message is taken, and the count for the operator's daily check says so.
python3 -I - "http://127.0.0.1:$port/contact" << 'EOF' || result=1
import re, sys, time, urllib.parse, urllib.request
page = urllib.request.urlopen(sys.argv[1], timeout=20).read().decode()
time.sleep(3)
fields = {"topic": "other", "email": "reader@example.com", "message": "Hello", "made": re.search('name="made" value="(.+?)"', page)[1]}
sent = urllib.request.urlopen(sys.argv[1], urllib.parse.urlencode(fields).encode(), timeout=20)
sys.exit("/contact/sent?receipt=" not in sent.url)
EOF
count=$(docker exec "$id" python -I -B -m host contact-count)
if [ "$count" = 1 ]; then
  echo "PASS the contact form takes a message, and contact-count prints 1"
else
  echo "FAIL contact-count printed: $count"
  result=1
fi

# The host's daily copy (deploy/backup.sh): it restores to what the service holds, and an old copy goes only after a new one is made.
mkdir -p "$work/copies" && touch -d "15 days ago" "$work/copies/cbom-profile-host-old.tar.gz"
copy=$(sh "$repo/deploy/backup.sh" "$id" "$work/copies" 14) || result=1
(cd "$repo" && python3 -B -m host.backup restore "$copy" "$work/restored") || result=1
if docker exec "$id" cat /data/accounts.json | cmp -s - "$work/restored/accounts.json" && [ -s "$work/restored/users.json" ] &&
   [ "$(stat -c %a "$copy")" = 600 ] && [ "$(ls -A "$work/copies" | wc -l)" = 1 ]; then
  echo "PASS deploy/backup.sh makes a private copy that restores, and removes one older than 14 days"
else
  echo "FAIL deploy/backup.sh: $(ls -lA "$work/copies" "$work/restored" 2>&1)"
  result=1
fi
touch -d "15 days ago" "$work/copies/cbom-profile-host-old.tar.gz"
if sh "$repo/deploy/backup.sh" no-such-container "$work/copies" 14 2> /dev/null || [ ! -e "$work/copies/cbom-profile-host-old.tar.gz" ]; then
  echo "FAIL a copy that could not be made removed an old one, or passed"
  result=1
else
  echo "PASS a copy that cannot be made fails and removes nothing"
fi

# The operator's page, started as deploy/admin.sh starts it, with an ssh that runs the command here.
mkdir "$work/bin"
printf '#!/bin/sh\nfor last; do :; done\nexec sh -c "$last"\n' > "$work/bin/ssh"
printf '#!/bin/sh\n' > "$work/bin/xdg-open"
chmod 700 "$work/bin/ssh" "$work/bin/xdg-open"
mkfifo "$work/operator-input" && exec 7<>"$work/operator-input"
PATH="$work/bin:$PATH" sh "$repo/deploy/admin.sh" here 18798 "$id" < "$work/operator-input" > "$work/operator" 2> /dev/null 7>&- &
if python3 -I - "$work/operator" << 'EOF'
import json, re, sys, time, urllib.request
for _ in range(150):
    link = re.search(r"(http://127\.0\.0\.1:18798)/#key=(\S+)\n", open(sys.argv[1]).read())
    if link:
        break
    time.sleep(0.2)
def call(path, body=None, session=None):
    headers = {"Authorization": "Bearer %s" % session, "Content-Type": "application/json"}
    request = urllib.request.Request(link.group(1) + path, body and json.dumps(body).encode(), headers)
    return json.load(urllib.request.urlopen(request, timeout=20))
session = call("/login", {"key": link.group(2)})["session"]
names = [a["name"] for a in call("/api/accounts", session=session)["accounts"]]
made = call("/api/accounts", {"name": "from-page", "company": "Example", "location": "Tokyo", "country": "JP", "purpose": "a test", "days": 1}, session)
sys.exit(not (names and "#invite=from-page." in made["link"]))
EOF
then
  echo "PASS the operator's page starts from the image, reads the service's accounts and makes one"
else
  echo "FAIL the operator's page: $(cut -c1-80 "$work/operator")"
  result=1
fi
exec 7>&-
for _ in $(seq 50); do docker inspect "$id-admin" > /dev/null 2>&1 || break; sleep 0.2; done
if docker inspect "$id-admin" > /dev/null 2>&1; then
  echo "FAIL the operator's page still runs after its command ended"
  docker rm -f "$id-admin" > /dev/null
  result=1
else
  echo "PASS the operator's page is gone when its command ends"
fi

start=$(date +%s)
docker stop -t 30 "$id" > /dev/null
took=$(( $(date +%s) - start ))
code=$(docker inspect -f '{{.State.ExitCode}}' "$id")
if [ "$code" = 0 ] && [ "$took" -lt 5 ]; then
  echo "PASS docker stop ends it in ${took} s with exit 0 (SIGTERM is handled)"
else
  echo "FAIL docker stop took ${took} s, exit $code"
  result=1
fi

tea=$(docker run --rm --read-only "$image" python -I -c \
  'import importlib.util, os; print(os.path.exists("/app/tea") or importlib.util.find_spec("tea") is not None)')
if [ "$tea" = False ]; then
  echo "PASS the image holds no TEA reader"
else
  echo "FAIL the image holds the TEA reader"
  result=1
fi

# The payment-notification receiver: same image, same data volume, its own
# secret volume, which the evaluation container does not mount.
python3 -I -c 'import secrets; print(secrets.token_urlsafe(32))' > "$work/fs-secret"
docker volume create "$secret_volume" > /dev/null || exit 1
docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$secret_volume:/webhook-secret" "$image" python -I -c 'import os, sys
fd = os.open("/webhook-secret/fastspring", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, sys.stdin.buffer.read())
os.close(fd)' < "$work/fs-secret" || exit 1
docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$volume:/data" "$image" python -I -c 'import json, sys
json.dump({"format": "cbom-profile-host.fastspring-products",
           "products": {"cbom-credits-100": {"credits": 100, "months": 6}}},
          open("/data/fastspring-products.json", "w"))' || exit 1
hook=$(docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e CBOM_HOST_WEBHOOK_BIND=0.0.0.0 \
  -e CBOM_HOST_FASTSPRING_SECRET_FILE=/webhook-secret/fastspring \
  -e CBOM_HOST_HEALTH_URL=http://127.0.0.1:8081/readyz \
  -v "$volume:/data" -v "$secret_volume:/webhook-secret:ro" -p 127.0.0.1::8081 \
  "$image" python -I -B -m host.webhook) || exit 1
hook_port=$(docker port "$hook" 8081/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -n 1)
status=starting
for _ in $(seq 60); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$hook")
  [ "$status" = healthy ] && break
  sleep 1
done
echo "webhook receiver health: $status"
[ "$status" = healthy ] || result=1
python3 -I "$here/webhook_client.py" "http://127.0.0.1:$hook_port" "$work/fs-secret" || result=1
shown=$(docker exec "$hook" python -I -m host.accounts show tester)
case "$shown" in
  *"grant fs-IMAGECHECK1-0: 100 of 100 left"*)
    case "$shown" in
      *"1099 credits left"*) echo "PASS the order's credits are on the account once" ;;
      *) echo "FAIL the account shows: $shown"; result=1 ;;
    esac ;;
  *) echo "FAIL the account shows: $shown"; result=1 ;;
esac
exit $result
