#!/bin/sh
# A copy of a running container's data directory, for a daily cron on the host:
#
#   deploy/backup.sh [<container>] [<directory>] [<days to keep>]
#
# Defaults: cbom-profile-host, ~/cbom-profile-host-backups, 14. The archive is
# made by host.backup from the container's own image, with the data volume
# read-only and no network, and is checked before it takes its name; only then
# are archives older than the days to keep deleted, so a failing copy never
# removes the last good one. To restore, see docs/deploy.md.
set -eu
umask 077
container=${1:-cbom-profile-host}
dir=${2:-$HOME/cbom-profile-host-backups}
days=${3:-14}
image=$(docker inspect -f '{{.Config.Image}}' "$container")
volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$container")
[ -n "$volume" ] || { echo "no named volume at /data in $container" >&2; exit 1; }
mkdir -p "$dir"
new=$(mktemp "$dir/.new-XXXXXX")
trap 'rm -f "$new"' EXIT
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m -v "$volume:/data:ro" "$image" \
  sh -c 'python -I -m host.backup backup /data /tmp/copy/a.tar.gz > /dev/null && cat /tmp/copy/a.tar.gz' > "$new"
tar -tzf "$new" | grep -qx users.json || { echo "the copy has no users.json" >&2; exit 1; }
name="$dir/cbom-profile-host-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
mv "$new" "$name"
# An hour short of the days, so that a daily copy that ends a little earlier than the one it replaces still removes it.
find "$dir" -name 'cbom-profile-host-*.tar.gz' -mmin "+$((days * 1440 - 60))" -delete
echo "$name"
