# Verification: the G-fail table and the other gates

`tests/test_g_fail.py` runs the 27 numbered cases from the paid-readiness
small-test table as one sequential gate (`GFailCase::test_1_to_27_sequentially`),
in order, and at the end checks that a marker string never appears in `/data`
or in the log. Each case below names what the gate asserts: HTTP status,
`result` tag, phrase, and that credits/history/ledger are not charged where
the run must not count. The unit suite also runs the rest of the gates:
`tests/test_stage.py`, `tests/test_billing.py`, `tests/test_readiness.py`,
`tests/test_shutdown.py`, `tests/test_webhook.py`, `tests/test_admission.py`.

| # | Case | Gate expectation |
|---|---|---|
| 1 | CBOM 5 MiB + 1 byte | 413, `result` `limit`, error "larger than 5242880 bytes"; no credit, history or ledger row |
| 2 | CBOM exactly 5 MiB | 200 `evaluated`; one credit used, one history entry and one ledger row |
| 3 | Answers 256 KiB + 1 byte | 413, `limit`, error "larger than 262144 bytes"; unchanged |
| 4 | Content-Length 999,999,999 | 413 before reading the body, `limit`, "the request is larger than" |
| 5 | Chunked, no Content-Length | 411, `limit`, "a Content-Length is required" |
| 6 | `text/plain` | 415, `input_rejected`, "send application/json"; unchanged |
| 7 | Request not JSON | 400, `input_rejected`, "the request is not JSON" |
| 8 | CBOM not base64 | 400, `input_rejected`, "not base64" |
| 9 | Not UTF-8 JSON / array | 422, `input_rejected`, "not a JSON file" or "not a JSON object" |
| 10 | Not CycloneDX / specVersion 1.5 | 422, `input_rejected`, the CycloneDX or specVersion message |
| 11 | Answers key twice / NaN | 422, `input_rejected`, "appears twice" / "NaN"; unchanged |
| 12 | Nesting 100,000 | 422, `input_rejected`, "nested too deeply"; unchanged |
| 13 | Nesting 5,000 | 422, `input_rejected`, "nested too deeply"; unchanged |
| 14 | Wrong shape (metadata array, inventories number) | 422, `input_rejected`, "metadata must be a JSON object" / "inventories must be a JSON array" |
| 15 | A CBOM without an interface | 200, `input_rejected`, `unassessable`, "declares no interface", the validator's report; no charge |
| 16 | Scanner refuses answers | 422, `input_rejected`, `INPUT:` message unchanged, tool `scanner_to_profile.py`, exit 2; no charge |
| 17 | Step timeout | 200, `limit`, "step timeout of 60 s"; history step has `timedOut` and no `exit`; no charge |
| 18 | Same account second request; another account waits | Second gets 429 `limit`; other gets 503 `limit` "no run slot was free"; `/healthz` stays 200; later request is 200 |
| 19 | Client disconnects mid-run | 503, `limit`, `abandoned: true`; tools stopped; no credit, history or ledger row; `/tmp` empty |
| 20 | `/tmp` full inside a tool | 503, `infra_failure`, "storage is full"; unchanged |
| 21 | `/data` full after a run | 503, `infra_failure`, "could not keep its record"; credit returned; ledger row `infra_failure` with `charge: null` |
| 22 | Landlock layer missing | `/readyz` 503 `status` "not ready" reason sandbox; `/healthz` 200; evaluate 503 `infra_failure` |
| 23 | unshare layer missing | same as 22 (the image check `tests/image/unconfined.sh` covers both seccomp variants) |
| 24 | SIGTERM mid-run | running tool stopped; 503 `infra_failure` "service was stopping" with `Retry-After`; not charged; `/tmp` empty |
| 25 | SIGKILL leftovers at start-up | stale `run-`/`probe-` directories removed; nothing counted; API token survives in a fresh app |
| 26 | Tool killed with SIGKILL | 200, `limit`, `limit` "killed", error mentions SIGKILL; no charge |
| 27 | 8 parallel runs on 64 MiB tmpfs | `_check_tmpfs_startup` raises `SystemExit`, "parallel runs need"; no ledger change |
| 28 | Marker scan | the marker is absent from every file in `/data` and from the captured log |

## Other gates the spec names

| Gate | Where the proof is |
|---|---|
| G-cap | 2 vCPU / 2 GiB image run with the concurrent 1, 4 and 16 corpus (manual gate, recorded separately); unit fairness in `tests/test_admission.py` |
| G-ready | `tests/image/unconfined.sh` (no seccomp, alive but not ready) and the image check with seccomp variants; low space and sandbox tests in `tests/test_readiness.py` |
| G-meter | `tests/test_stage.py` (`AccountAndLedgerTests`, `AbandonAndFullTests`) and `tests/test_billing.py` (idempotency, duplicate, ledger without SHA/body) |
| G-webhook | `tests/test_webhook.py` with a test secret: wrong signature changes nothing, duplicate ids, out-of-order states, 200/202 |
| G-screen | `tests/test_stage.py` (`LegalAndScreeningTests`): foreign account refused without a screening record; listed/WMD denied |
| G-restart | `tests/test_shutdown.py` (`SigtermTests` real process) and `tests/test_stage.py` token-survives-restart |
| G-backup | `tests/test_stage.py` (`BackupTests`): restore into a new directory matches users, history and ledger; `tests/image/check.sh`: `deploy/backup.sh` copies a running container, the copy restores, old copies go only after a new one is made |
| G-fail | `tests/test_g_fail.py` above |
| G-login | `tests/test_auth.py`: every API route needs a session or a token; one answer, one limit and one scrypt for an unknown name, an invited name and a wrong password, so that neither the words nor the time say whether a name exists; a closed name is refused, on the command line too; five failures lock a name for 15 minutes, at the login and at the password change; cross-site requests refused; session cookie `HttpOnly`, `SameSite=Strict`; an invite works once, ends after 72 hours and is kept as its SHA-256; a new password needs 15 characters and is not a common one (NIST SP 800-63B-4, 3.1.1.2); a changed password ends the other sessions; an API token cannot change it |
| G-markup | `tests/browser/run.sh`: markup in a CBOM and its answers is shown as text and does not run, with no Content-Security-Policy report |
| G-signup | `tests/test_stage.py` and `tests/browser/run.sh`: a new account has no country and no consent until its owner gives them; no run before the organization, place, country, purpose and the current terms are all there; an organization outside Japan waits for the operator's record of the Foreign User List check, which a changed detail clears; the image check makes a new account and is refused first |
| G-promises | `tests/browser/run.sh`: what the legal notice says a user can do is on the page and works: delete one history entry, download the history, shorten how long it is kept, revoke a token, close the account |
| G-sessions | `tests/test_auth.py` (`RestartTests`): a session goes on in a new process, ends at the same times and when the password or the account changes; the file holds no token and times to the minute; a file that cannot be read or written only costs the login, and a session that ended does not come back |
| G-quiet | before each update, `docker exec <container> python -m host.sessions` ends with `quiet: yes` (exit 0); `tests/test_auth.py` (`RestartTests`) covers a used session, a check by token and an idle service |
| G-two-step | `tests/test_auth.py` (`TwoStepTests`) and `tests/browser/run.sh`: the codes are RFC 6238's; a login needs password and code, a code works once, wrong codes are limited like wrong passwords, and the password alone does not clear their count; turning it off or changing the password needs both, and a new invite turns it off too |
| G-operator | `tests/test_admin.py` and `tests/browser/run.sh`: the operator's page needs a key that works once, ends when it is not used, after two hours, with its button and with the command's input; the public service has none of it; an account outside Japan needs a check, and is made whole or not at all; a check is recorded only for the details that the operator saw, and one typed for a new account never for the open one; moving to Japan does not end a refusal; a run that ends after its account was closed leaves nothing; a link works once; a closed account's session ends in the service; changes from several processes are all kept; `tests/image/check.sh` starts it from the image as `deploy/admin.sh` does |
| G-contact | `tests/test_contact.py` and `tests/browser/run.sh`: the contact form names each error at the top and at its field and keeps what was typed; markup, control characters, a right-to-left override and a very long word stay text on it and on the operator's page; a filled hidden field is refused without saying so, and nothing else is: an answer in under 3 seconds or without a readable time, a full disk and a reached limit give the text back, and the second press of Send works; no cookie, and neither an address nor a word of a message in the log or a header; the file has mode 600 and goes after 12 months; only the operator's session lists, opens, marks and deletes; the count prints a number. `tests/image/check.sh` sends one to the image and counts it |
| G-own-policy | `tests/test_policies.py` and `tests/browser/run.sh`: a policy the user sends takes the place of the example, and the pinned evaluator judges by it; a policy that names another file than the pinned classification set, or that the evaluator could not use, is refused before a tool runs, with the place named; only its SHA-256 is kept; an Idempotency-Key and a repeated run belong to the policy too |
| G-ci | `tests/test_ci_example.py` runs the job of `docs/ci.md`, which the page shows too, as written, against the service: it passes for a CBOM that conforms, and fails for a refused input and a wrong token; `tests/browser/run.sh`: a token made on the page is shown once, reads the status, cannot make another, and the list does not hold it |
| G-other-account | `tests/test_other_account.py`: every route of the API, called by one account with the ids of another, shows, changes and deletes nothing of the other; a route that is missing from the list fails the test. Six planted flaws were each noticed |
| G-random-order | `tests/test_random_order.py`: logins, invites, passwords, two-step login, tokens and closing in a random order for two accounts, with fixed seeds; after every step a model says which sessions and tokens still work. Eight flaws were planted: seven were noticed, and the eighth, one of two checks that end old sessions, changes no answer |
| G-refusals | `tests/test_refusals.py` and `tests/test_webhook.py`: refusals that no test noticed when they were taken out one at a time, on 25 December 2026: 53 of 149 in twelve modules, 15 of 28 in the other five. None of them was a hole. Six are left, and for each of them the next check gives the same answer |
| G-codeql | GitHub's default set-up of CodeQL on each pull request, with the model in `.github/codeql/extensions` that says where a request's text enters. Without it CodeQL found none of three planted flaws on the server; with it all three. It does not look for missing checks of who may do what: G-other-account does |
| G-lab | manual, on a Docker network without a way out: Schemathesis 4.36.5 with two accounts, first on the practice target VAmPI, where it found the planted reading of another user's object and did not report it for the repaired version; then 1,122 requests to a copy of this service: no server error and no object of another account. ZAP 2.17.1's passive check: 56 rules passed; it led to `method="post"` on every form |
| G-changed-files | `tests/test_changed_cboms.py`: 300 real CBOMs and answers files, each with one to three random changes and a fixed seed, through the real pipeline and sandbox: every run ends with a result, none reaches a limit, and nothing is left behind. It runs again with each new pkic/cbom commit |
| G-limits | manual, with a local copy that has the limits of `docs/deploy.md`: three accounts send a 5 MiB CBOM that takes about 700 MiB at the same time, and the service stays healthy; with a 700 MiB limit the kernel ends the tool, the run is `limit` and not counted, and the next run works |
| G-changes | `tests/test_stage.py` and `tests/browser/run.sh`: with a product's name, a check says what differs from the last one of that product that the validator read, with or without an interface, in how the steps ended, in the counts, and in which rules of the profile are not met and in how many places; another account's product and an unknown name are refused; the name can be deleted on the page |
| G-compare | `tests/browser/run.sh`: two CBOMs chosen on the Check tab are compared in the browser and nothing is sent; what is gone, new or listed a different number of times is shown as text, in CycloneDX 1.7 and 2.0, with the options of a protocol's `composition`; a file that is no CBOM is refused, and two files without a name to compare are not called the same |
| G-record | `tests/browser/run.sh`: an evaluated run can be printed as a record with the file's own data, what the CBOM states in the tool's words, the check, the algorithms and what it does not show; a run that is not evaluated has none; on paper there is only the record |
| G-share | `tests/test_shared.py`: only an evaluated check, by its own account and logged in, gets a page; the page holds the date, the hashes, the rules' commit, the verdict and three counts, and no other field; it ends when sharing stops and when the entry, the history or the account's file goes; an unknown id reads no file. `examples/record.jq` makes a record from the reply alone, also of a CBOM that does not conform, and none of a refused run. `tests/browser/run.sh`: the page opens without an account, recognizes a copy of the CBOM and not a changed one, sends nothing, and fits every width in both themes. G-other-account covers its routes |
| G-rules-changed | `tests/browser/run.sh`: History counts, once each, the CBOMs whose last check used another pkic/cbom commit than the one running, marks their entries, and says nothing when there are none |
| G-page | `tests/browser/run.sh`: the four tabs open by click, by keyboard and by the Back button, and stay in view on a scrolled page; keyboard focus is visible and clear of them; a chosen theme holds after a reload and on the legal pages, and System follows the system; the report's tables have a row for each item the profile check counted as not met and for each algorithm |
| G-layout | `tests/browser/run.sh` with `tests/browser/layout.js`: every tab at 320, 375, 768, 1024, 1280 and 1920 px in both themes, the report and the history folded and opened, the legal pages, and text at twice its size. No sideways scroll; no text outside its box (border, background or table cell); no short word split over two lines; no two texts over each other; every arrow of the diagram between its two boxes and over no text; every text at 4.5:1 or more. Seven controls break the page on purpose, one for each kind of fault, and each must be found |
| G-names | `tests/test_auth.py` and `tests/browser/run.sh`: the page and its diagram name no program file, path or kernel feature of the service. The report names pkic/cbom's own tools, folded, so that a step can be repeated |
| G-login in the browser | `tests/browser/run.sh`: the invite, its second use refused, the password change, at 320 to 1280 px |

Commands:

```sh
CBOM_HOST_TEST_REQUIRE_SANDBOX=1 python3 -m unittest discover -s tests -v
tests/image/check.sh cbom-profile-host <seccomp profile>
tests/browser/run.sh /tmp/shots
python3 -m host.backup backup <data_dir> <archive.tar.gz>
```

Billing stays off (`CBOM_HOST_BILLING=0`). The FastSpring receiver is tested
with a synthetic secret; no real secret or URL is kept in the repository or
the image.

Not there, on purpose, while the beta is free: a password reset by e-mail (the
service opens no outbound connection; a new invite link does the same). A QR
code for two-step login is not there either: the page shows the key and a link
for an app on the same device.
