#!/bin/sh
# Open the operator's page (host/admin.py) of a cbom-profile-host that runs on a
# server you reach over SSH:
#
#   sh deploy/admin.sh <ssh-destination> [port [container]]
#
# It starts a container of its own from the running service's image, with the
# service's settings and data volume, published on the server's loopback
# address, and forwards that port to this computer. (Another container on
# Docker's default network can reach the page, but not past its key.) The page
# exists for as long as this command runs: end it with Ctrl+C or with the
# page's button. It prints the page's link, which works once, and opens it when
# xdg-open or open is there.
# SSH sets another ssh command, such as SSH='ssh -F my_config'.
set -eu
to=${1:?usage: sh deploy/admin.sh <ssh-destination> [port [container]]}
port=${2:-8099}
service=${3:-cbom-profile-host}
case $port in *[!0-9]*|'') echo "a port is a number" >&2; exit 2;; esac
${SSH:-ssh} -o ExitOnForwardFailure=yes -L "127.0.0.1:$port:127.0.0.1:$port" "$to" \
  "settings=\$(mktemp) && docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' $service > \$settings &&
   exec 9< \$settings && rm \$settings &&
   exec docker run -i --rm --no-healthcheck --log-driver none --name $service-admin --env-file /proc/self/fd/9 \
     --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=8m --cap-drop ALL --security-opt no-new-privileges \
     --memory 256m --pids-limit 64 -p 127.0.0.1:$port:$port --volumes-from $service \
     -e CBOM_HOST_ADMIN_BIND=0.0.0.0 -e CBOM_HOST_ADMIN_PORT=$port \
     \"\$(docker inspect --format '{{.Image}}' $service)\" python -I -B -m host.admin" |
while IFS= read -r line; do
  printf '%s\n' "$line"
  case $line in
    "http://127.0.0.1:$port/#key="*) for open in xdg-open open; do
        if command -v "$open" > /dev/null; then "$open" "$line" > /dev/null 2>&1 & break; fi
      done ;;
  esac
done
