# Billing

Paid billing is off unless `CBOM_HOST_BILLING=1`. The accounts, credits and
billing ledger work with it off too: a new account gets free beta credits
(`CBOM_HOST_BETA_CREDITS`, default 1000), only an `evaluated` run uses one,
and a ledger line is written for each run. With `CBOM_HOST_BILLING=1` a run
starts only when an evaluation is left and the answer also carries the
charge and balance. No payment provider is connected: the FastSpring
receiver below follows FastSpring's public documentation and is tested with
synthetic payloads, signed with a test secret, only.

## What a run is, and what is counted

Every run that reaches the tools gets one result type (`host/tools.py`,
`RESULTS`); the answer's status follows from it.

| `result` | Status | Counted |
|---|---|---|
| `evaluated`: every step ended with one of its tool's documented statuses, whether the CBOM conforms or not (the validator's `REFUSED` verdict, exit 4, is a verdict too) | 200 | yes |
| `input_rejected`: `scanner_to_profile.py` refused the input (422, stderr starting `INPUT: `); or `cdx17_to_20.py` refused a documented input (200 with the tag); or the CBOM declares no interfaces (200 with the tag, `unassessable: true`, assessment "not assessed") | 422 or 200 | no |
| `tool_error`: an uncaught exception, an undocumented exit status, or a signal other than the limits' | 200 | no |
| `limit`: the step timeout, the CPU time, memory or file size limit, or the client disconnecting and the tools being stopped | 200 (503 abandoned when the client disconnected) | no |
| `infra_failure`: the sandbox could not start a tool, space ran out, the service was stopping, or the run's record could not be written | 200 with the tag; 503 with `Retry-After` when stopping or storage is full | no |

The first step that does not end with one of its tool's documented statuses
decides, and the run stops there. A request refused before any tool runs (`input_rejected`, `limit`, or
`infra_failure` when the service is not ready) is not a run: nothing is kept
of it, and it is not counted. A run that reached the tools and did not end
as `evaluated` keeps its history entry and ledger line with `charge: null`.
With billing on, the answer to a run that is not counted holds the output of
the step that decided (so that what failed can be seen and reported) and
only the exit status of the others (`outputWithheld`): a run that is not
counted does not return a report.

## The ledger

`<data dir>/ledger/YYYY-MM.jsonl`, one JSON object per line, one file per UTC
month, mode 600 (`host/ledger.py`). Lines are only appended, under a lock
that every process writing them shares, and each is flushed to disk before
the append returns. `DELETE /api/history` does not touch it. A month's file
is removed once the whole month is older than
`CBOM_HOST_LEDGER_RETENTION_DAYS` (default 2557 days, about 7 years; at
least 366, since credits last up to 6 months). Nothing else removes or
rewrites a line. How long it must be kept for tax is a question for a tax
adviser; the setting is there to follow the answer.

A line for a run (`"kind": "evaluation"`, always written) holds exactly:

| Field | |
|---|---|
| `at` | the time, UTC, to the microsecond (`2026-12-20T01:02:03.456789Z`) |
| `account` | the account (the invited user's name) |
| `request` | the request id, also in the answer, its `X-Request-Id` and the history entry |
| `key` | the `Idempotency-Key`, or null |
| `result` | the result type |
| `via` | `session`, or `token` and the API token's id |
| `charge` | null, `{"from": "allowance", "month": "YYYY-MM"}` or `{"from": "credits", "grant": "<id>"}` |

Never the CBOM, the answers file, their SHA-256, the tools' output or any
finding or count of findings. A key that holds the SHA-256 of the upload is
refused (400), so that the ledger cannot hold it that way either.

The other kinds record a change to an account: `plan`, `grant`, `revoke`,
`subscription`, `token` (its id, label and whether it was added or revoked;
never the token or its hash) and `link` (a FastSpring account id).
`host/ledger.py`'s `LINE_FIELDS` lists what each may hold; a line with any
other field is refused before it is written.

`python -m host.accounts usage YYYY-MM` counts a month's runs by account:
each result type, and how many were charged to the allowance and to credits.

A run whose record cannot be written (the data volume is full) is answered
503 `infra_failure` and is not counted: when its ledger line cannot be
written, the evaluation it used is given back in the accounts file. The
history entry is written before the charge, so a run counted always has one
(unless the user deleted it since).

## Idempotency-Key

`POST /api/evaluate` takes an optional `Idempotency-Key` header: 1 to 128
printable ASCII characters without spaces, quotes or backslashes (a quoted
string is taken without its quotes). A random value, such as a UUID, per
upload; not anything derived from the upload, since the key is kept in the
ledger. Within `CBOM_HOST_IDEMPOTENCY_HOURS` (24) of the first request with a
key, from the same account:

- while the first runs, another gets 409 and `Retry-After`;
- once it has finished as `evaluated`, `input_rejected`, `tool_error` or
  `limit`, another with the same upload gets that status and the first one's
  summary (`replayed: true`, its `requestId`, `result`, the SHA-256 and the
  history entry), runs nothing, and is counted once;
- another with a different upload gets 422.

An `infra_failure` result is not final: the same key may be sent again, and
then runs. Keys are per account. `<data dir>/idempotency/<name>.json` holds
an account's keys of the window: the key, the request id, the time, the
status, the result type and, until the user deletes the history, the two
SHA-256 and the history entry. Deleting the history removes those three; the
rest stays until the window ends, so that a retry is still counted once.

## Accounts, plans and credits

An account has the name of an invited user (`host/users.py`). It is created
on first login or use; with billing off it starts with plan `beta` and
`CBOM_HOST_BETA_CREDITS` free credits (expiring at most 6 months after they
are granted). A run starts only when its account has an evaluation left;
else 402 with the account's balance. What is left:

- this month's allowance: the plan's monthly allowance, plus that of each of
  the account's FastSpring subscriptions that is active (or canceled but not
  yet deactivated), less what this month used. The month is the calendar
  month at `CBOM_HOST_BILLING_UTC_OFFSET` (`+09:00` for Japan);
- then prepaid credits that have not expired, soonest to expire first.

Credits expire at most 6 months after they are granted. Only an `evaluated`
run uses one evaluation. While a run goes on, the evaluation it may use is
held, so that parallel runs cannot use more than is left.

The state is `<data dir>/accounts.json` (mode 600), changed under a lock that
the evaluation service, the receiver and the command line share, and written
whole and atomically. The owner's command line (in the container:
`docker run --rm -it --read-only -v cbom-profile-host-data:/data cbom-profile-host python -I -m host.accounts ...`):

```
python -m host.accounts show [<name>]
python -m host.accounts plan <name> <plan> <monthly-allowance>
python -m host.accounts plan <name> --none
python -m host.accounts grant <name> <credits> [--months 1-6] [--note TEXT]
python -m host.accounts revoke <name> <grant-id>
python -m host.accounts link <name> <fastspring-account-id>
python -m host.accounts unlink <name> <fastspring-account-id>
python -m host.accounts token add <name> <label>
python -m host.accounts token list <name>
python -m host.accounts token revoke <name> <token-id>
python -m host.accounts screen <name> <date> <listVersion> <clear|listed> <checker> <allow|deny>
python -m host.accounts usage <YYYY-MM>
```

`/api/account` reads and changes company/location/country/purpose and
`retentionDays` (only shorter), records consent (`POST /api/account/consent`
with the terms version), and `DELETE /api/account` closes it: history,
products, tokens and login are removed while ledger lines remain. A new
account has no country and no consent: until its owner has given the
organization, place, country and purpose and accepted the current terms (the
page's Account tab, or `PATCH /api/account` and `POST /api/account/consent`),
an evaluation is refused with 403, and `/api/status` says why (`usable`,
`reason`), as does `python -m host.accounts show <name>`. A foreign
account (country other than `JP`) cannot evaluate until the operator records
a check against the latest METI Foreign User List with `screen`; a listed
match, weapons-of-mass-destruction purpose, or a profile change clears the
record and refuses again; the same details sent again keep it. `/api/ledger` lists the account's rows and daily
counts; `/api/products` keeps customer-named products, and a run may name
one with `product`/`productId`; `/api/history` is paged (`page`, `per_page`),
with `/api/history/daily`, `/api/history/export`, `DELETE /api/history/<n>`
(its number or its request id) for one row and `DELETE /api/history` for all. Backup/restore is
`python -m host.backup backup <data_dir> <archive.tar.gz>` and
`restore <archive.tar.gz> <new_dir>` (users, history, accounts, ledger,
products, idempotency and the product map; restore to a new or empty
directory). `/legal` and `/order` hold the terms, privacy notice draft and
Japan legal notice; they state FastSpring as merchant of record for paid
plans and show no tax registration number.

Each change is recorded in the ledger.

### API tokens

For uploads from CI (`docs/ci.md` has an example): `Authorization: Bearer cph_...`.
The account holder makes one in the Account tab, or the operator with `token add`; it is shown
once; the accounts file keeps its SHA-256, its id, its label and when
it was made. A token may `POST /api/evaluate` and read `GET /api/status`, `/api/history`,
`/api/history/daily`, `/api/history/export`, `/api/account`, `/api/ledger`
and `/api/products`; it cannot delete, patch, create or close (403; log in
for that). It works
only while its user exists in the users file, and, unlike a session, after a
restart. A request that sends `Authorization` is judged by it alone: a wrong
token is 401 even with a valid session cookie.

## The FastSpring receiver

`python -I -B -m host.webhook` (`host/webhook.py`): a process of its own,
usually a second container from the same image (`docs/deploy.md`, "Billing
and the payment-notification receiver"). It runs no tool, reads no upload,
and opens no outbound connection: it takes what FastSpring posts to
`POST /fastspring`, and does not fetch events from FastSpring.

For each POST:

1. The body is read raw (at most 1 MiB). Its `X-FS-Signature` header, in any
   case, must be the base64 of HMAC-SHA256 over exactly those bytes with the
   webhook's secret (FastSpring's "Message Security", the "HMAC SHA256
   Secret" of the webhook). Otherwise 401, and nothing is read further or
   changed. The secret is the first line of `CBOM_HOST_FASTSPRING_SECRET_FILE`
   (mode 600 or stricter, at least 16 bytes), on a volume the evaluation
   container does not mount.
2. The body is `{"events": [...]}`; each event has `id`, `type`, `live`,
   `created` and `data`. An event whose `id` is already recorded is not
   applied again (FastSpring's automatic retries keep the id). An order is
   also granted only once, whatever the event id (a manual resend gets a new
   id): the grant's id is `fs-<order>-<item>`.
3. Each new event is applied to a copy of the state and, if that works, kept
   with its id, its type, the time and what it did; all of them are written
   in one atomic write of the accounts file, and their changes appended to the
   ledger.
4. Only then the answer: 200 when every event was recorded, 202 with the ids
   recorded (one per line) when some could not be applied (FastSpring sends
   the others again), 503 when nothing could be written.

What each event type does:

| Event | Effect |
|---|---|
| `order.completed` | for each item whose product the map gives credits: that many credits times the quantity, expiring the given months (1 to 6) after the order |
| `subscription.activated`, `.uncanceled`, `.resumed` | the subscription counts its plan's allowance times the quantity |
| `subscription.canceled` | still counts, until it is deactivated |
| `subscription.paused`, `.deactivated` | no longer counts |
| `subscription.charge.completed` | recorded only |
| `return.created` | when every item is a "Full Refund": what is left of the order's credits is revoked; a partial refund is recorded and left to the owner |
| `chargeback.created` | what is left of the order's credits is revoked |
| any other | recorded as not handled |

- **Mode**: only events whose `live` matches `CBOM_HOST_FASTSPRING_MODE`
  (`live` or `test`) are applied; the others are recorded as ignored.
- **The buyer's account**: the FastSpring account id the owner linked
  (`host.accounts link`), or else the order's tag
  `CBOM_HOST_FASTSPRING_ACCOUNT_TAG` (`cbomAccount`) naming an invited user,
  which links that FastSpring account to it. A buyer that matches neither is
  recorded as unmatched, for the owner to handle.
- **Order of events**: a subscription keeps the `created` time of the last
  event applied to it; an older event that arrives later is recorded as
  stale and changes nothing.
- **The product map**, `CBOM_HOST_FASTSPRING_PRODUCTS_FILE` (read again for
  each POST):

  ```json
  {"format": "cbom-profile-host.fastspring-products",
   "products": {"cbom-credits-100": {"credits": 100, "months": 6},
                "cbom-monthly-50": {"plan": "monthly-50", "monthlyAllowance": 50}}}
  ```

  A product not in it is recorded as such.
- **What it keeps**: in the accounts file, each event's id, type, time and
  outcome for 30 days (FastSpring retries for 7), and the changes it made;
  in the ledger, a line per change with the event's id. Not the payload.
  Its log names events by id and type, never their payload.

Not done here: fetching events FastSpring could not deliver (FastSpring's
`/events/unprocessed`, which needs an outbound connection and the API's
credentials), partial refunds, invoices and receipts, taxes, terms of
service, and checking a buyer against export control lists. Creating the
FastSpring account and store, and the secret, is the owner's.
