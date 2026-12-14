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
`policies/`, with pkic/cbom's licence, and `tests/schemas/cyclonedx-2.0/`,
the CycloneDX 2.0 schema that `scanner_to_profile.py` reads (Apache-2.0, with
its licence).

The pinned commit is `c552843f94318c4e5d74be8eb164265c5668e19a` (pkic/cbom
`main`, 13 December 2026: pkic/cbom#126, the first with
`scanner_to_profile.py`). The service refuses to start if any of the tools it
runs, or the schema files, are missing.

## What a run does

`POST /api/evaluate` takes `{"cbom": <base64>, "answers": <base64> or null}`
(after a login; the page sends it). The CBOM is CycloneDX 1.6, 1.7 or 2.0 as
JSON, at most `CBOM_HOST_MAX_CBOM_BYTES`; the answers file is described in
pkic/cbom's `docs/methodology/scanner-to-profile.md`, at most
`CBOM_HOST_MAX_ANSWERS_BYTES` (256 KiB). Each is written to the run's
temporary directory as `cbom.json` and `answers.json`.

| Upload | Steps, in order |
|---|---|
| a 2.0 CBOM | `validate_cbom.py` (text, then `--json`), `evaluate_policy.py` |
| a 1.x CBOM | `cdx17_to_20.py`, then the same on `cbom-2.0.json` |
| a CBOM and an answers file | `scanner_to_profile.py cbom.json answers.json cbom-profile.json --profile profile-interface-disclosure.rules.json`, then the same on `cbom-profile.json` |

With answers, the CBOM goes to `scanner_to_profile.py` as it was uploaded,
1.x included. The converter converts 1.x itself (with `cdx17_to_20.py`'s
`convert()`) and notes each element whose name evidence that conversion
drops; it can take a 1.x document without a subject, which
`cdx17_to_20.py`'s command line refuses, when the answers name one; and its
output points to the uploaded document by BOM-Link and SHA-256 (when the
upload has a serial number and version).

The run stops after `cdx17_to_20.py` if it does not exit 0, and after
`scanner_to_profile.py` if it exits neither 0 nor 1 (its status is otherwise
the validator's: conforms, does not conform).

Responses:

- **200**: `sha256` (of the CBOM), `answersSha256` (with answers), `date`,
  `toolCommit`, `steps` (for each: `tool`, `args`, `exit`, `stdout`, `stderr`,
  `timedOut`, `truncated`, and `outputFile` with the document a converter
  wrote) and `history`, the entry kept. The tools' output is as they printed
  it; nothing is added or reworded.
- **422 from the converter**: when `scanner_to_profile.py` exits 2 and its
  stderr starts `INPUT: `, the body is `error` (that stderr, unchanged),
  `tool`, `exit`, the two SHA-256, `date`, `toolCommit` and `history`. No
  other tool runs.
- **400, 413, 422 before any tool runs**: a file over its limit (413); a file that
  is not base64 (400) or not one JSON object in UTF-8, a CBOM that is not
  CycloneDX 1.6, 1.7 or 2.0 (422). The answers file is parsed strictly: a key
  that appears twice in one object, and `NaN`, `Infinity` and `-Infinity`,
  are refused too (422). A CBOM is left to the tools on those points.
- **503**: the sandbox is not available, or `CBOM_HOST_MAX_PARALLEL_RUNS`
  runs have been going for the 30 s the request waits.

The history entry has the same fields for a 200 and a converter's 422: the
SHA-256 of the CBOM and of the answers file, the date, the tool commit, and
each tool's exit status, with the counts read from the validator's `--json`
report and the policy evaluator's summary.

The image has no `jsonschema` (the service uses Python's standard library
only), so `scanner_to_profile.py` does not validate the documents against
the CycloneDX 2.0 schema, and says so in its own output ("schema not
checked"); it still reads the schema's component and reference types and
refuses answers outside them.

## The kernel: Landlock

Each pkic/cbom tool is confined with Landlock (see "What the sandbox does and
does not do" below). The host's kernel must have it enabled, at ABI 3 or later
(Linux 6.2; distribution kernels may have it backported): `landlock` must be
listed in `/sys/kernel/security/lsm`, and the page shows the ABI the
start-up check found. Docker's default seccomp profile allows the three
Landlock system calls (`landlock_create_ruleset`, `landlock_add_rule`,
`landlock_restrict_self`) to any container, so they need no change to it and
no capability.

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
SELinux policy); the page says what the start-up check found. The same goes
for Landlock: if it is missing, disabled, below ABI 3, or does not hold in
the start-up check, runs are refused.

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

## Checking an image

```sh
tests/image/check.sh cbom-profile-host seccomp-cbom-profile-host.json
```

runs the image as above with a throwaway user and volume, on a loopback
port (plain HTTP, so with `CBOM_HOST_COOKIE_SECURE=0`): a CBOM alone, a
scan with answers `scanner_to_profile.py` takes, and two it refuses, all from
the repository's and pkic/cbom's test fixtures. It then checks that nothing
is left in the container's `/tmp`, and removes the container and the volume.
The CI runs it on every change.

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
| `CBOM_HOST_ALLOW_NO_SANDBOX` | `0` | `1` runs the tools without the sandbox (no network namespace, no Landlock) when either layer is missing; local development only, and the page says so |

## Without Docker

Python 3.13 in the image (the tests also run on 3.12) and its standard library only; `unshare` and `prlimit` from
util-linux; a kernel with Landlock (ABI 3 or later).

```sh
git submodule update --init
python3 -m host.users add alice
CBOM_HOST_COOKIE_SECURE=0 python3 -m host      # http://127.0.0.1:8080/
python3 -m unittest discover -s tests -v
tests/browser/run.sh /tmp/shots                # the page in headless Chrome
```

`tests/browser/run.sh` starts the service on 127.0.0.1 with a throwaway user
and data, and headless Chrome (Node.js 22 or later, Chrome or Chromium), logs
in, runs each fixture, deletes the history, and checks at 320, 375 and
1280 px that nothing scrolls sideways, that keyboard focus is visible and
that no Content Security Policy violation is reported. It writes screenshots
and `results.json` to the directory given.

## What the sandbox does and does not do

Each tool runs as

```
prlimit ... unshare --user --map-root-user --net \
  python -I -B host/confine.py --ro <path>... --rw <run dir> -- python ... <tool> ...
```

- **Network.** The child gets a new user namespace (its only user is the
  service's own user, seen as root inside) and a new network namespace whose
  only interface is a loopback that is down: it cannot connect anywhere, this
  server included, and cannot resolve names.
- **Files.** `host/confine.py` then restricts it with Landlock before it runs
  the tool, using the standard library only (`ctypes` for the system calls).
  The ruleset handles every file system right of the kernel's Landlock ABI.
  The child may read, and run, only what the interpreter needs: its
  executable, its standard library, and the directories of the shared
  libraries and locale data it maps (found at start-up from
  `/proc/self/maps` of an interpreter that has imported what the tools
  import), and read the pinned tools and the CycloneDX 2.0 schema directory
  `scanner_to_profile.py` reads (`../../tests/schemas/cyclonedx-2.0` from the
  tools; nothing else of pkic/cbom). It may read, write, truncate and remove
  files only in its own run directory, where nothing can be run. It cannot
  open the users file, the history, the service's code, another run's
  directory or anything in `/proc`, nor link or rename a file into its run
  directory from elsewhere. The page lists these paths.
- **More from Landlock**, where the kernel has it: TCP bind and connect are
  denied (ABI 4), a second network layer; connecting to an abstract UNIX
  socket, and sending a signal, outside the sandbox are denied (ABI 6) —
  without this, the child could signal the server, which runs as the same
  user. Landlock also refuses `ptrace` of a process outside it, as does the
  user namespace.
- **Limits.** `prlimit` caps the child's CPU time, address space, file size
  and open files, and each tool is stopped after the step timeout.

At start-up the service runs a probe through both layers: it must be able to
read a tool and write in a run directory, and must get `EACCES` for the data
directory, the users file, the temporary root, another run's directory, the
service's code and the server's `/proc` entry, `EACCES` for a TCP connect
(ABI 4) and `EPERM` for a signal to the server (ABI 6). If anything differs,
runs are refused. It also refuses when the data directory, the users file or
the temporary root lie inside a path the tools may read.

What it does not cover:

- Landlock does not restrict `stat(2)`: a tool that knows a path can read its
  metadata (size, times), not its content.
- Below ABI 9, connecting to an existing pathname UNIX socket is not
  restricted by Landlock (the network namespace does not cover them either).
  The container has none; outside a container, mind what the service's user
  can reach.
- It still runs as the service's user, and Landlock adds to the usual
  permission checks; it does not replace them.

The server's `wsgiref` HTTP server is the one in Python's standard library.
Python's documentation says it has not been reviewed for security issues:
that is one more reason to keep it behind the reverse proxy and not expose
its port.
