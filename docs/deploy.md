# Running cbom-profile-host

One container, one HTTP port (8080), no outbound network use. Put it behind a
reverse proxy that terminates TLS; the service itself speaks plain HTTP and
sets its session cookie `Secure` by default, so it does not work over plain
HTTP unless `CBOM_HOST_COOKIE_SECURE=0` (local testing only).

## Build

From a checkout with the submodule (`git clone --recurse-submodules`, or
`git submodule update --init`):

```sh
docker build \
  --build-arg PKIC_CBOM_COMMIT="$(git rev-parse HEAD:submodules/pkic-cbom)" \
  -t cbom-profile-host .
```

The build fetches nothing beyond the base image. It copies the service and,
from the pinned pkic/cbom commit, `docs/methodology/*.py`, `*.json` and
`policies/`, with pkic/cbom's licence.

## The seccomp profile

Each pkic/cbom tool runs in a child process under
`unshare --user --map-root-user --net`, so that it has no network at all.
Docker's default seccomp profile allows `unshare(2)` only to a container with
`CAP_SYS_ADMIN`. Rather than give the container that capability, run it with
a profile that is Docker's default plus one rule: `unshare(2)` with exactly
`CLONE_NEWUSER | CLONE_NEWNET`. `deploy/seccomp.py` writes it from Docker's
default profile at a pinned commit, and checks that file's SHA-256:

```sh
curl -fsSL -o default.json \
  https://raw.githubusercontent.com/moby/profiles/a0fa70805f742f7da15b367770d802ea2a86c68b/seccomp/default.json
python3 deploy/seccomp.py default.json seccomp-cbom-profile-host.json
```

Without it the service starts, the page reports the sandbox as unavailable,
and every run is refused (HTTP 503). Other things can also refuse user
namespaces (the kernel setting `user.max_user_namespaces`, an AppArmor or
SELinux policy); the page says what the start-up check found.

## Users

Users are invited: there is no sign-up. Their names and scrypt password
hashes are kept in `users.json` in the data volume. To add one (the password
is prompted for, twice):

```sh
docker volume create cbom-profile-host-data
docker run --rm -it --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v cbom-profile-host-data:/data cbom-profile-host python -I -m host.users add alice
```

`remove <name>` and `list` work the same way. The file is read at each login,
so no restart is needed.

## Run

```sh
docker run -d --name cbom-profile-host --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --security-opt seccomp=/path/to/seccomp-cbom-profile-host.json \
  -v cbom-profile-host-data:/data \
  -p 127.0.0.1:8080:8080 \
  cbom-profile-host
```

- `--read-only`: the root file system cannot be written. The data volume
  (`/data`: users and history) is the only writable place that persists.
- `--tmpfs /tmp`: each run's uploaded CBOM, answers file and tool outputs are
  written to a directory here, in memory, and deleted when the run ends.
- `-p 127.0.0.1:8080:8080`: reachable only by the reverse proxy on the same
  host. If the proxy runs in a container, attach both to one network instead
  and publish no port.
- The container runs as uid 10001 and has a health check (`GET /healthz`).

The reverse proxy should pass the `Host` header through, and should not log
request bodies. For example, with Caddy:

```
cbom.example.org {
	reverse_proxy 127.0.0.1:8080
}
```

## Settings

All are environment variables; the image sets the first five.

| Variable | Default | |
|---|---|---|
| `CBOM_HOST_TOOLS_DIR` | `submodules/pkic-cbom/docs/methodology` | where the pkic/cbom tools are |
| `CBOM_HOST_TOOL_COMMIT` | read from the submodule's git files | the pkic/cbom commit shown on the page |
| `CBOM_HOST_DATA_DIR` | `./data` | users and history |
| `CBOM_HOST_BIND`, `CBOM_HOST_PORT` | `127.0.0.1`, `8080` | |
| `CBOM_HOST_USERS_FILE` | `$CBOM_HOST_DATA_DIR/users.json` | |
| `CBOM_HOST_COOKIE_SECURE` | `1` | `0` only for local testing over plain HTTP |
| `CBOM_HOST_SESSION_IDLE_SECONDS` | `1800` | a session ends after this long unused |
| `CBOM_HOST_SESSION_MAX_SECONDS` | `28800` | and after this long in any case |
| `CBOM_HOST_RETENTION_DAYS` | `365` | history entries older than this are removed at start-up and daily |
| `CBOM_HOST_MAX_CBOM_BYTES` | `5242880` | |
| `CBOM_HOST_MAX_ANSWERS_BYTES` | `262144` | |
| `CBOM_HOST_STEP_TIMEOUT_SECONDS` | `60` | per tool |
| `CBOM_HOST_MAX_PARALLEL_RUNS` | `2` | |
| `CBOM_HOST_TMP_DIR` | the system's | where each run's directory is made |
| `CBOM_HOST_ALLOW_NO_SANDBOX` | `0` | `1` runs the tools without the network sandbox; local development only, and the page says so |

## Without Docker

Python 3.12 and its standard library only; `unshare` and `prlimit` from
util-linux.

```sh
git submodule update --init
python3 -m host.users add alice
CBOM_HOST_COOKIE_SECURE=0 python3 -m host      # http://127.0.0.1:8080/
python3 -m unittest discover -s tests -v
```

## What the sandbox does and does not do

The child gets a new user namespace (its only user is the service's own user,
seen as root inside) and a new network namespace whose only interface is a
loopback that is down: it cannot connect anywhere, this server included, and
cannot resolve names. `prlimit` caps its CPU time, address space, file size
and open files, and each tool is stopped after the step timeout. It still
runs as the service's user, with the same view of the file system; the tools
are the pinned pkic/cbom code, and an upload reaches them only as a file.

The server's `wsgiref` HTTP server is the one in Python's standard library.
Python's documentation says it has not been reviewed for security issues:
that is one more reason to keep it behind the reverse proxy and not expose
its port.
