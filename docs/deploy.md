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

The pinned commit is `6b4f9f08d0c82ee0a38a54bed9c9453f8e720c5b` (pkic/cbom
`main`, 27 December 2026). The service refuses to start if any of the tools it
runs, or the schema files, are missing.

## What a run does

`POST /api/evaluate` takes `{"cbom": <base64>, "answers": <base64> or null,
"policy": <base64> or null}`
(after a login; the page sends it). The CBOM is CycloneDX 1.6, 1.7 or 2.0 as
JSON, at most `CBOM_HOST_MAX_CBOM_BYTES`; the answers file is described in
pkic/cbom's `docs/methodology/scanner-to-profile.md`, at most
`CBOM_HOST_MAX_ANSWERS_BYTES` (256 KiB). The policy, at most as large, takes
the place of the working group's example for `evaluate_policy.py`; it is
pkic/cbom's format with the method `algorithm-transition`, has at most 100
rules, 50 attributes and 500 characters in a text, and may name no file but the pinned classification
set (`host/policies.py` refuses the rest with 422 before a tool runs). Each is written to the run's temporary
directory as `cbom.json`, `answers.json` and `policy.json`.

| Upload | Steps, in order |
|---|---|
| a CBOM | `validate_cbom.py` (text, then `--json`), `evaluate_policy.py`, on the file as uploaded, 1.x included |
| a CBOM and an answers file | `scanner_to_profile.py cbom.json answers.json cbom-profile.json --profile profile-interface-disclosure.rules.json`, then the same on `cbom-profile.json` |

A 1.x CBOM is not converted to 2.0 first: the validator reads 1.6 and 1.7 itself (pkic/cbom's
`versioning-and-legacy-cboms.md`), as on the working group's own checker page, and a conversion could give another
verdict than theirs (a certificate's own key read as authentication, a protocol of type `other` without its name).

With answers, the CBOM goes to `scanner_to_profile.py` as it was uploaded,
1.x included. The converter converts 1.x itself (with `cdx17_to_20.py`'s
`convert()`) and notes each element whose name evidence that conversion
drops; it can take a 1.x document without a subject, which
`cdx17_to_20.py`'s command line refuses, when the answers name one; and its
output points to the uploaded document by BOM-Link and SHA-256 (when the
upload has a serial number and version).

The run stops after
`scanner_to_profile.py` if it exits neither 0 nor 1 (its status is otherwise
the validator's: conforms, does not conform), and after any step that does
not end with one of its tool's documented statuses: such a run is not an
evaluation, and the later steps would only use the time (so a run can use at
most one step timeout past its last good step).

Each tool is started through a few lines of Python (`RUN_TOOL` in
`host/tools.py`) that run it as `python <tool>` would and tell the server, on
a pipe of their own, that the tool started and, when it ends with an uncaught
Python exception, that exception's type; the traceback is printed as Python
prints it. The tool's code, and so its input, does not write on that pipe:
text a tool prints (which can quote the CBOM) never turns a verdict into a
failure.

Every answer to `POST /api/evaluate` has a `result` and, once a run has been
admitted, a `requestId` (also in `X-Request-Id`):

| Status | `result` | When |
|---|---|---|
| 200 | `evaluated` | every step ended with one of its tool's documented statuses: the validator's 0 conforms, 1 does not conform, 4 refused; the evaluator's 0; the converters' 0 (and the scanner's 1 and 4, the validator's); also carries `charge` and `balance` when `CBOM_HOST_BILLING=1` |
| 422 | `input_rejected` | `scanner_to_profile.py` exited 2 with stderr starting `INPUT: `: `error` is that stderr, unchanged, and no other tool ran |
| 200 | `input_rejected` | the validator's `--json` report lists no interfaces: the answer is marked `unassessable`, its `assessment` says that the CBOM declares no interface, which the profile requires, and it is not charged |
| 200 | `tool_error` | a tool ended with an uncaught exception (other than `MemoryError`), an exit status it does not document (such as the validator's 3, a profile error), or a signal other than the limits' |
| 200 | `limit` | the step timeout (`limit`: `step-timeout`), the CPU time (`cpu`), memory (`memory`: `MemoryError` under the 2 GiB address space limit), file size (`file-size`) limit, or a SIGKILL from outside, most likely for memory (`killed`) |
| 200 | `infra_failure` | the sandbox could not start the tool, or a tool ran out of space in its run directory; `503` with `Retry-After` when the service was stopping, storage is full, or the run's record could not be written |

- **200** also has `sha256` (of the CBOM), `answersSha256` (with answers),
  `date`, `toolCommit`, `previous` (with `"product"`, the id or the name of one of the
  account's products: the history entry of its last check whose CBOM the validator read, if any), `steps` (for each: `tool`, `args`, `exit`, `stdout`,
  `stderr`, `timedOut`, `truncated`, and `outputFile` with the document a
  converter wrote) and `history`, the entry kept. The tools' output is as
  they printed it; nothing is added or reworded.
- **Answers that did not end as `evaluated`** have the same head, `history`,
  `error` (what happened), `tool` and `exit` (of the step that decided),
  `limit` for `limit`, and `steps`. A run that reached the tools keeps its
  history entry and ledger line with `charge: null`; the client-disconnect
  case answers 503 `limit` with `abandoned: true` and keeps nothing.
- **Before any tool runs**, `result` is `input_rejected`, `limit` or
  `infra_failure`: a JSON body over its limit (413, `limit`), a missing
  Content-Length (411), a non-JSON content type (415, `input_rejected`); a
  file that is not base64 (400) or not one JSON object in UTF-8, a CBOM
  nested deeper than `CBOM_HOST_MAX_JSON_DEPTH`, wrong shape types, a CBOM
  that is not CycloneDX 1.6, 1.7 or 2.0 (422). The answers file is parsed
  strictly: a key that appears twice in one object, and `NaN`, `Infinity`
  and `-Infinity`, are refused too (422). A CBOM is left to the tools on
  those points. 402 when the account has no evaluation left. 409 while a
  request with the same `Idempotency-Key` runs, 422 for that key with another
  upload, 400 for a key that is not one. 429 when the account already has
  `CBOM_HOST_MAX_RUNS_PER_ACCOUNT` runs going or waiting or exceeds
  `CBOM_HOST_ACCOUNT_RATE_PER_MINUTE` attempts in a rolling minute; 503 when
  every run slot is taken and the queue cap is full, or no slot was free for
  `CBOM_HOST_QUEUE_WAIT_SECONDS`, or the sandbox is not available, or a
  readiness check fails (with `Retry-After`). Nothing is kept of these.

The history entry has the same fields for every run that reached the tools:
the SHA-256 of the CBOM, the answers file and the policy, the date, the tool commit,
the result type, the request id, and each tool's exit status (and
`timedOut` when the step timeout stopped it), with the counts (of items not met by level and by rule of the profile, and by status of the policy) read from the
validator's `--json` report and the policy evaluator's summary.
An entry its account shares also holds `share`, the 128-bit random id of its public page.
`POST /api/history/<request id>/share` makes it, for an evaluated run only, and `DELETE` ends it.

`Idempotency-Key`, the billing ledger, plans, credits and API tokens are in
[`billing.md`](billing.md).

The image has no `jsonschema` (the service uses Python's standard library
only), so `scanner_to_profile.py` does not validate the documents against
the CycloneDX 2.0 schema, and says so in its own output ("schema not
checked"); it still reads the schema's component and reference types and
refuses answers outside them.

## The kernel: Landlock

Each pkic/cbom tool is confined with Landlock (see "What the sandbox does and
does not do" below). The host's kernel must have it enabled, at ABI 3 or later
(Linux 6.2; distribution kernels may have it backported): `landlock` must be
listed in `/sys/kernel/security/lsm`, and `/api/status` shows the
ABI the start-up check found. Docker's default seccomp profile allows the three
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

Without it the service starts, the page reports the isolation as unavailable,
and every run is refused (HTTP 503). Other things can also refuse user
namespaces (the kernel setting `user.max_user_namespaces`, an AppArmor or
SELinux policy); `/api/status` says what the start-up check found. The same goes
for Landlock: if it is missing, disabled, below ABI 3, or does not hold in
the start-up check, runs are refused.

## Who may do what

The server decides this for every request; the page only hides what does not
apply.

| Who | May | May not |
|---|---|---|
| Nobody logged in | read the page, `/legal`, `/healthz` and `/readyz`, log in, use an invite, read a check whose link they have (`/api/shared/<id>`), send a message with `/contact` | anything else under `/api/` (401) |
| A session | everything of its own account | anything of another account: a product's or a token's id of another account is answered like one that does not exist (404) |
| An API token | run checks, and read its account's details, status, history, products and billing record | change, share or delete anything, or make a token (403) |
| The operator, on the host only | make an account and its invite, record the check of the Foreign User List, make and delete tokens, close an account, read and delete the contact form's messages | read a CBOM, which is deleted after its run |

## Users

Users are invited: there is no sign-up. Their names and scrypt password
hashes are kept in `users.json` in the data volume.

### The operator's page

```sh
sh deploy/admin.sh <ssh-destination>
```

opens a page on your own computer that lists the accounts and who is logged in now, makes a new one
with its details, its export-control check and its invite link (with the text
to send), makes a new link for a forgotten password, records a new check,
makes and revokes API tokens, and closes an account. It also lists the messages
of the contact form, opens one, marks it as read and deletes it.

It is not part of the public service, which answers 404 for all of it. The
command starts a second container from the running service's image, on the
same data volume, published on the server's loopback address, and reaches it
through SSH; the container is gone when the command ends, when the page's
button is pressed, after 15 minutes without a request and after two hours. So
what protects it is the server's SSH log-in, which already allows the
commands below, and there is no second password. On your own computer, where
other programs and other pages can reach a loopback port, the page needs a key
that the command prints: it works once, and the session that it gives is kept
in the page's tab and sent as a Bearer token, never as a cookie.

It does not look anything up: the operator compares the organization with the
Foreign User List by hand and enters the result. It refuses a new account in a
country that the beta does not take (`COUNTRIES` in `host/admin.py`).

### On the command line

To invite one:

```sh
docker exec cbom-profile-host python -I -m host.users invite alice
```

It prints what to append to the service's address: a link that works once,
for 3 days (`invite alice 14` for up to 14), and lets alice set a password that nobody else sees. Send it to
alice only. A new invite replaces the earlier one, and also serves for a
forgotten password: the old one works until the link is used, and then every
session of that account ends. The file keeps the SHA-256 of the link's token.
It also turns two-step login off, which a user can turn on in the Account tab
(RFC 6238, any authenticator app; the app's key is kept in the same file).
Someone who is logged in can change their password on the page: that ends
their other sessions and leaves their API tokens, which are revoked one by one.

To have an account ready when its owner opens the link, give the details you
already know and, for an organization outside Japan, record the check of the
Foreign User List. Both stand if the owner leaves the details as they are;
accepting the terms is the owner's alone:

```sh
docker exec cbom-profile-host python -I -m host.accounts details alice "Example GmbH" Berlin DE "to check our own CBOMs"
docker exec cbom-profile-host python -I -m host.accounts screen alice 2027-01-05 "<list version>" clear <checker> allow
```

To set a password yourself instead (it is prompted for, twice):

```sh
docker volume create cbom-profile-host-data
docker run --rm -it --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v cbom-profile-host-data:/data cbom-profile-host python -I -m host.users add alice
```

`remove <name>` and `list` work the same way. The file is read at each login,
so no restart is needed.

## The contact form

`/contact` takes a message from anyone: a topic, an email address, the text
and, if the sender likes, a name, an organization and a country (the last two
are needed to ask for an account). It works without scripts and sets no
cookie. The service sends no email: the operator reads the messages on the
operator's page and answers from their own mailbox. How many are new, for a
daily check, as a number and nothing else:

```sh
docker exec cbom-profile-host python -I -B -m host contact-count
```

- **What is kept**: one JSON file a message in `contact/` of the data
  directory, mode 600: the receipt number that the sender was shown, the time,
  the topic and the fields. No IP address and no user agent, and nothing of it
  in the log. It is deleted 12 months after it was received (at start-up and
  daily, with the old history entries), or when the operator deletes it, and
  is part of the daily copy, which is kept for 14 days.
- **Automatic senders**: a message is dropped when a field that people do not
  see is filled. Its sender sees the same page as for a message that was kept;
  the log says `contact: a message was refused`. A form that comes back in under
  3 seconds, or without the time its page was made, is not kept either, but it
  returns with its text and asks to press Send once more, which then works.
- **Limits**: a body of 64 KB, 4,000 characters of text, and
  `CBOM_HOST_CONTACT_PER_HOUR` (20) and `CBOM_HOST_CONTACT_PER_DAY` (100)
  messages kept from all senders together, since there is no address to count
  by. Past them the page answers 429, with the text still in it, and names
  other ways. The count is in memory and begins again with the process.

## Run

```sh
docker run -d --name cbom-profile-host --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --security-opt seccomp=/path/to/seccomp-cbom-profile-host.json \
  --memory=2g --memory-swap=2g --cpus=3 --pids-limit=256 \
  -e CBOM_HOST_MAX_PARALLEL_RUNS=3 \
  -v cbom-profile-host-data:/data \
  -p 127.0.0.1:8080:8080 \
  cbom-profile-host
```

- `--read-only`: the root file system cannot be written. The data volume
  (`/data`: users, history and the contact form's messages) is the only writable place that persists.
- `--memory`, `--memory-swap`, `--cpus`, `--pids-limit`: without them a run
  can take what the rest of the machine needs. A tool may use up to 2 GiB of
  address space, and a hand-made 5 MiB CBOM used about 700 MiB. With
  three such runs at once the container used 1.2 to 1.5 GiB. When the limit is
  reached the kernel ends the tool, the run is answered `limit` (`killed`) and
  not counted, and the service goes on. With 3 runs at once on 3 CPUs, 19 accounts that each sent a
  2.5 MiB CBOM with answers at the same moment waited 11 s at the 95th
  percentile (16 s with 2 and 2) on a fast desktop machine. One such run took
  1.7 s there and 3.6 s on a small virtual server, so expect about twice
  these times on one.
- `--tmpfs /tmp`: each run's uploaded CBOM, answers file and tool outputs are
  written to a directory here, in memory, and deleted when the run ends.
- `-p 127.0.0.1:8080:8080`: reachable only by the reverse proxy on the same
  host. If the proxy runs in a container, attach both to one network instead
  and publish no port.
- The container runs as uid 10001 and has a health check that asks
  `GET /readyz` (see "Health" below).
- `docker stop` sends SIGTERM, and the service ends within its 10 s (see
  "Stopping"). To let long runs finish, raise `CBOM_HOST_SHUTDOWN_GRACE_SECONDS`
  and `--stop-timeout` together.

The reverse proxy should pass the `Host` header through, and should not log
request bodies. For example, with Caddy:

```
cbom.example.org {
	reverse_proxy 127.0.0.1:8080
}
```

## Health

- `GET /healthz` answers `ok` while the process answers HTTP. It says nothing
  about the sandbox, the disk or anything else: use it only to decide whether
  the process must be restarted.
- `GET /readyz` answers 200 `{"ready": true, "checks": {...}}` only when a run
  started now would run as promised, else 503 with the failing checks and a
  short reason each (the details go to the log when a check changes):
  - `sandbox`: the start-up check found both layers, and repeating it (a child
    started through both, as a run starts one) still holds. It is repeated
    at most once every `CBOM_HOST_READY_RECHECK_SECONDS` (60), whoever asks;
    while the last repeat failed, runs are refused. With
    `CBOM_HOST_ALLOW_NO_SANDBOX=1` runs go on, unconfined, but the service is
    not ready.
  - `data`: at least `CBOM_HOST_MIN_FREE_DATA_BYTES` free on the data volume.
  - `tmp`: the temporary area holds `CBOM_HOST_TMP_BYTES_PER_RUN` (default
    12 MiB) times `CBOM_HOST_MAX_PARALLEL_RUNS`, plus
    `CBOM_HOST_TMPFS_MARGIN_BYTES` (default 8 MiB), and has that much free for
    the slots not in use. At start-up the service refuses to run when the
    temporary area is smaller than that requirement, and removes stale
    `run-`/`probe-` directories left by a killed process. With 4 slots
    or fewer, `--tmpfs /tmp:...,size=64m` is enough; raise it with the slots.
  - `files`: the users file (and, with billing on, the accounts file) can be
    read.
  - `stopping`: the service is not shutting down.

  A run is refused (503, `infra_failure`) for the same reasons, checked
  before it starts.

The image's health check asks `/readyz`, so Docker reports the container
`unhealthy` when the sandbox cannot run or space runs low: that is what an
outside monitor should watch (Docker's health, or `/readyz` through the
proxy, which needs no login). Docker does not restart an unhealthy
container; `--restart unless-stopped` restarts it only when the process
exits. `tests/image/unconfined.sh` runs the image without the seccomp
profile and checks that it is alive (`/healthz` 200) but not ready (`/readyz`
503, Docker `unhealthy`).

## Limits on what runs at once

- A request is admitted, or refused at once: 429 when its account already has
  `CBOM_HOST_MAX_RUNS_PER_ACCOUNT` (1) runs going or waiting, 503 when every
  one of the `CBOM_HOST_MAX_PARALLEL_RUNS` (2) slots is taken and
  `CBOM_HOST_MAX_QUEUED_RUNS` (16) wait. An admitted request waits at
  most `CBOM_HOST_QUEUE_WAIT_SECONDS` (30) for a slot, then gets 503.
- The upload is read only once the request holds a slot: a request that
  waits holds no upload in memory, and its size is checked from its
  `Content-Length` first. Nothing of a request is read before its session or
  API token is checked, except a login's body (at most 4096 bytes) and the
  contact form's (at most 64 KB).
- At most `CBOM_HOST_MAX_PARALLEL_LOGINS` (2) passwords are checked at once
  (each scrypt check takes about 32 MiB); a login that cannot start within
  `CBOM_HOST_LOGIN_WAIT_SECONDS` (5) gets 503. Five failed logins lock a name
  for 15 minutes, as before.
- At most `CBOM_HOST_MAX_CONNECTIONS` (64) connections are handled at once; one
  more is answered 503 and closed before anything of it is read.
- Each 429 and 503 has `Retry-After: CBOM_HOST_RETRY_AFTER_SECONDS` (10);
  the contact form's 429 has the seconds until it can take a message again.

## Stopping

On SIGTERM (`docker stop`) or SIGINT, the service stops taking connections,
refuses the requests that wait for a slot (503, "restarting"), and lets the
runs in progress end for `CBOM_HOST_SHUTDOWN_GRACE_SECONDS` (8). A run that
ends in that time is answered and counted as usual. A run still going then
has its tool stopped: it is answered 503 `infra_failure` with `Retry-After`,
kept in the history as such and not counted; its upload is deleted as
always, and the client may send it again (with the same `Idempotency-Key`).
The service then sends the answers made, and exits 0. Sessions are kept in
memory, so they end with the process; API tokens are in the accounts file
and work again at once.

## Billing and the payment-notification receiver

Off unless `CBOM_HOST_BILLING=1`; [`billing.md`](billing.md) says what it
keeps and how it counts. The FastSpring receiver is a second container from
the same image, on the same data volume, with the webhook's secret on a
volume of its own that the evaluation container does not mount:

```sh
docker volume create cbom-profile-host-webhook-secret
docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v cbom-profile-host-webhook-secret:/webhook-secret cbom-profile-host \
  python -I -c 'import os, sys
fd = os.open("/webhook-secret/fastspring", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, sys.stdin.buffer.read()); os.close(fd)' < fastspring-hmac-secret.txt
docker run -d --name cbom-profile-host-webhook --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e CBOM_HOST_WEBHOOK_BIND=0.0.0.0 \
  -e CBOM_HOST_FASTSPRING_SECRET_FILE=/webhook-secret/fastspring \
  -e CBOM_HOST_HEALTH_URL=http://127.0.0.1:8081/readyz \
  -v cbom-profile-host-data:/data \
  -v cbom-profile-host-webhook-secret:/webhook-secret:ro \
  -p 127.0.0.1:8081:8081 \
  cbom-profile-host python -I -B -m host.webhook
```

It needs no seccomp change and no tmpfs: it runs no tool. Route only
`POST /fastspring` to it from the proxy, for example with Caddy:

```
cbom.example.org {
	handle /fastspring {
		reverse_proxy 127.0.0.1:8081
	}
	reverse_proxy 127.0.0.1:8080
}
```

The evaluation service answers 404 for `/fastspring`.

## Backup and restore

`python -m host.backup backup <data_dir> <archive.tar.gz>` writes the users
file, accounts, history, ledger, products, idempotency, the contact form's
messages and the FastSpring product map to a mode-600 tar.gz archive and prints
its SHA-256. `deploy/backup.sh` runs it for a container, from that container's
image, and keeps 14 days of copies outside the data volume; the privacy notice
says so. A daily cron on the host:

```
40 4 * * * sh <repo>/deploy/backup.sh
```

Copy the archives to another machine too if the host itself must be
replaceable. `restore <archive.tar.gz>
<new_dir>` accepts only regular files and directories whose names stay inside
the target, refuses a non-empty target, and prints what it restored; restore
into a new or empty volume, not over the live data directory. A restore test
is in `tests/test_stage.py` (`BackupTests`).

## Before an update

```
docker exec cbom-profile-host python -m host.sessions
```

names who is logged in and when each last used the service, and says whether it
is quiet: no session used and no check recorded for five minutes. The exit code
is 1 while it is not, so a script can wait for it. A check
sent with an API token shows only once it has ended. An update keeps everyone
logged in; it can only stop a check that is running.

## Going back to an earlier image

An image from before two-step login (made before 25 December 2026) reads the
same users file but does not ask for the code, and a password change there
removes the app's key. Before going back to one, see in the Accounts list of
the operator's page who has two-step login on, and tell them.

## Checking an image

```sh
tests/image/check.sh cbom-profile-host seccomp-cbom-profile-host.json
```

runs the image as above with a throwaway user and volume, on a loopback
port (plain HTTP, so with `CBOM_HOST_COOKIE_SECURE=0`), once Docker reports
it healthy: a CBOM alone, a scan with answers `scanner_to_profile.py` takes,
two it refuses, and a CBOM a tool crashes on (200 `tool_error`), all from the repository's
and pkic/cbom's test fixtures. It then checks that nothing is left in the
container's `/tmp`, that `docker stop` ends it in under 5 s with exit 0, and
that the image holds no TEA reader; starts the payment-notification receiver
from the same image as above and posts synthetic signed events to it; and
removes the containers and the volumes. `tests/image/unconfined.sh
cbom-profile-host` checks the image without the seccomp profile (alive, not
ready). The CI runs both on every change.

## Settings

All are environment variables; the image sets the first five. A value out of
its range stops the service at start-up with the variable's name.

| Variable | Default | |
|---|---|---|
| `CBOM_HOST_TOOLS_DIR` | `submodules/pkic-cbom/docs/methodology` | where the pkic/cbom tools are |
| `CBOM_HOST_TOOL_COMMIT` | read from the submodule's git files | the pkic/cbom commit shown on the page |
| `CBOM_HOST_DATA_DIR` | `./data` | users, history and the contact form's messages |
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
| `CBOM_HOST_ALLOW_NO_SANDBOX` | `0` | `1` runs the tools without the sandbox (no network namespace, no Landlock) when either layer is missing; local development only, and the page says so; the service is then not ready (`/readyz`) |
| `CBOM_HOST_MIN_FREE_DATA_BYTES` | `33554432` | `/readyz` and runs need this much free on the data volume |
| `CBOM_HOST_MAX_JSON_DEPTH` | `512` | CBOM and answers nesting deeper than this are refused with 422 |
| `CBOM_HOST_TMP_BYTES_PER_RUN` | `12582912` (12 MiB) | what one run may need in the temporary area (see "Health") |
| `CBOM_HOST_READY_RECHECK_SECONDS` | `60` | the sandbox check is repeated at most this often |
| `CBOM_HOST_MAX_RUNS_PER_ACCOUNT` | `1` | runs going or waiting for one account |
| `CBOM_HOST_MAX_QUEUED_RUNS` | `16` | requests that may wait for a slot |
| `CBOM_HOST_QUEUE_WAIT_SECONDS` | `30` | at most; a request waits no longer for a slot |
| `CBOM_HOST_RETRY_AFTER_SECONDS` | `10` | the `Retry-After` of a 429 or 503 |
| `CBOM_HOST_MAX_PARALLEL_LOGINS` | `2` | passwords checked at once |
| `CBOM_HOST_LOGIN_WAIT_SECONDS` | `5` | how long a login waits for its turn |
| `CBOM_HOST_BODY_SECONDS` | `30` | how long a request's body may take to arrive; after that, 408 |
| `CBOM_HOST_MAX_CONNECTIONS` | `64` | connections handled at once |
| `CBOM_HOST_SHUTDOWN_GRACE_SECONDS` | `8` | how long running runs may go on after SIGTERM |
| `CBOM_HOST_ACCOUNT_RATE_PER_MINUTE` | `30` | evaluation attempts per account in a rolling minute |
| `CBOM_HOST_CONTACT_PER_HOUR` | `20` | messages that the contact form keeps in an hour, from all senders together |
| `CBOM_HOST_CONTACT_PER_DAY` | `100` | and in 24 hours |
| `CBOM_HOST_BETA_CREDITS` | `1000` | free beta credits for a new account while billing is off |
| `CBOM_HOST_TMPFS_MARGIN_BYTES` | `8388608` (8 MiB) | added to the tmpfs requirement |
| `CBOM_HOST_BILLING` | `0` | `1`: plans, credits and the billing ledger ([`billing.md`](billing.md)) |
| `CBOM_HOST_LEDGER_RETENTION_DAYS` | `2557` | at least 366; a month's ledger file is removed once the whole month is older |
| `CBOM_HOST_BILLING_UTC_OFFSET` | `+00:00` | the month of the monthly allowance is counted at this offset (`+09:00` for Japan) |
| `CBOM_HOST_IDEMPOTENCY_HOURS` | `24` | 1 to 168: how long an `Idempotency-Key` is remembered |
| `CBOM_HOST_HEALTH_URL` | `http://127.0.0.1:8080/readyz` | what the image's health check asks; the receiver's container sets its own |
| `CBOM_HOST_WEBHOOK_BIND`, `CBOM_HOST_WEBHOOK_PORT` | `127.0.0.1`, `8081` | the payment-notification receiver |
| `CBOM_HOST_ADMIN_BIND`, `CBOM_HOST_ADMIN_PORT` | `127.0.0.1`, `8099` | the operator's page (`deploy/admin.sh` sets them) |
| `CBOM_HOST_FASTSPRING_SECRET_FILE` | none (required by the receiver) | the webhook's HMAC secret, in a file of mode 600 or stricter |
| `CBOM_HOST_FASTSPRING_PRODUCTS_FILE` | `$CBOM_HOST_DATA_DIR/fastspring-products.json` | what each product gives ([`billing.md`](billing.md)) |
| `CBOM_HOST_FASTSPRING_MODE` | `live` | the receiver applies only `live` or only `test` events |
| `CBOM_HOST_FASTSPRING_ACCOUNT_TAG` | `cbomAccount` | the checkout tag that names the buyer's account |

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
in, runs each fixture, deletes the history, and checks every tab at 320 to
1920 px in both themes: nothing scrolls sideways, no text leaves its box or
covers another text or an arrow, every text has enough contrast, keyboard
focus is visible and clear of the fixed tabs, and no Content Security Policy
violation is reported. It writes screenshots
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
  directory from elsewhere. `/api/status` lists these paths; the page does not.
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
