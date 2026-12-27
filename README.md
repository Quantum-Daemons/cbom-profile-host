# cbom-profile-host

A small, self-hosted web service that reads **your own** CBOM against the Interface Disclosure Baseline, an example profile of the PKI Consortium's CBOM working group, using the group's own open-source tools, and shows their report as it is. For one CBOM that must not leave your computer, the group's [checker page](https://pkic.github.io/cbom/checker/) runs the same validator in your browser, with more profiles.

- You upload a CycloneDX CBOM (1.6 or 1.7; or 2.0 as its draft stood on 23 October 2026, while a file of a later 2.0 draft is refused) and, if you like, a short answers file (JSON, at most 256 KiB): what only the producer knows about the document's subject, its lifecycle stage, how complete its interface list is, and each interface's type and roles, in the format of pkic/cbom's [`scanner-to-profile.md`](https://github.com/pkic/cbom/blob/6b4f9f08d0c82ee0a38a54bed9c9453f8e720c5b/docs/methodology/scanner-to-profile.md).
- You can send a policy of your own (JSON, at most 256 KiB, in pkic/cbom's policy format) to have the algorithms judged by your dates and list instead of the working group's example. The service checks that the pinned evaluator can use it, not that it is right.
- With an API token, which you make on the page, your own CI can send the CBOM at each release or once a week: [`docs/ci.md`](docs/ci.md).
- The page can start that answers file from the CBOM you chose, in your browser and without sending anything: an interface for each protocol the CBOM lists, with what only you know left blank. The tool refuses a file with blanks left. The algorithms a protocol's cipher suites name are shown as what it can offer; which of them it uses is yours to say.
- It runs the tools of [pkic/cbom](https://github.com/pkic/cbom) (MIT), pinned to commit `6b4f9f08d0c82ee0a38a54bed9c9453f8e720c5b` (27 December 2026): without answers, `validate_cbom.py` and `evaluate_policy.py` read the CBOM as uploaded, 1.6 and 1.7 included; with answers, `scanner_to_profile.py` reads the CBOM as uploaded and the answers and writes the profile form of the document, and `validate_cbom.py` and `evaluate_policy.py` read that. It adds no rules of its own and no advice.
- The page can print a record of a check, for example to go with a supplier's form: the file and its SHA-256, what the CBOM states about itself, the date, the rules' commit, the result and the algorithms. Your browser makes it; it is not signed and not a certificate.
- You can share one check: its page, read by anyone who has the link, shows the date, the SHA-256 of the files, the rules' commit, whether the CBOM conforms and how many of the profile's items were not met. Whoever gets the CBOM from you can compare their copy with it, in their browser. It names no account, product, file or algorithm, it is not a certificate, and it is gone when you stop sharing it or delete the check.
- The page can compare the CBOM with that of an earlier version: which algorithms, protocol versions, TLS or IKE settings, options of a protocol's composition (CycloneDX 2.0), and algorithms that the profile's properties state for a service or a protocol, are gone, new or listed a different number of times. Your browser reads both files; this sends neither of them.
- The page shows the result first, then the items the profile asks for that are not met and the status of each algorithm as tables read from the tools' JSON, and below them everything the tools printed, folded and unchanged.
- It returns each tool's output as the tool printed it, and says what the run was: `evaluated` (HTTP 200: every tool ended with one of its documented statuses, whether the CBOM conforms or not), `input_rejected` (422 when `scanner_to_profile.py` refused the input, its message starting `INPUT:`; or 200 when the CBOM declares no interface, which the profile requires, marked `unassessable`), `tool_error` (HTTP 200 with the tag: a tool ended with an uncaught exception, an undocumented exit status or a signal), `limit` (HTTP 200 with the tag: the step timeout or a resource limit; HTTP 503 when the client disconnected and the tools were stopped, which leaves no line in the history or the ledger) or `infra_failure` (HTTP 200 with the tag; HTTP 503 when the service was stopping or storage was full: the sandbox could not start a tool, space ran out, or the run's record could not be written). The run stops at the first step that does not end with one of its tool's documented statuses. Only `evaluated` uses a credit; a run that is not counted returns the failing step's output.
- Each tool runs in a child process with no network that, through Landlock, cannot open files beyond the Python install, the pinned tools, the CycloneDX 2.0 schema that pkic/cbom pins, and its own temporary directory (see `docs/deploy.md`).
- Your CBOM, answers file and policy are deleted once they have been read. What is kept in your history: their SHA-256, the date, the tool commit, the run's result type and request id, the tools' exit statuses and the counts of findings, also for each rule of the profile. You can delete that history row by row, download it, or shorten its retention, all on the page; a separate billing ledger line for each run remains and holds no file or SHA-256.
- A run sent with an `Idempotency-Key` header also keeps, for 24 hours, that key, the request id, the time, the status and the result type, so that a retry is answered from it and not run or counted twice; until you delete your history, also the files' SHA-256 and the history entry.
- A separate billing ledger keeps a line for each run: the account, the result type, the time (UTC), the request id, the `Idempotency-Key`, whether a session or an API token (and which) sent it, and what it was charged to. Never the files, their SHA-256 or any finding. Deleting your history does not delete it; it is kept for `CBOM_HOST_LEDGER_RETENTION_DAYS` (default 2557 days, about 7 years). The accounts file holds each account's plan, company/location/country/purpose, consent version and time, retention choice, screening record for foreign accounts, monthly usage, credits, products and the SHA-256 of its API tokens. With billing off (the default), every new account gets free beta credits (`CBOM_HOST_BETA_CREDITS`) and only an evaluated run uses one; paid billing stays off until the owner enables `CBOM_HOST_BILLING=1`. See [`docs/billing.md`](docs/billing.md).

## How a check runs

![You choose the files. An isolated run, without network and without access to other accounts, prepares them, checks the CBOM against the profile and evaluates the algorithm policy. You get the report, and the run's folder is deleted](docs/images/flow.png)

The comparison with an earlier CBOM is not in this picture: it stays in your browser.

This is the report for the working group's own example, [`source-scan-1.6.cdx.json`](https://github.com/pkic/cbom/blob/6b4f9f08d0c82ee0a38a54bed9c9453f8e720c5b/tests/fixtures/scanner/source-scan-1.6.cdx.json) with [`answers-complete.json`](https://github.com/pkic/cbom/blob/6b4f9f08d0c82ee0a38a54bed9c9453f8e720c5b/tests/fixtures/scanner/answers-complete.json). It conforms: only a MUST decides that.

![The report: a table with how each step ended, a table of the SHOULD and MAY items that are not met with the rule for each, and a table with the status of each algorithm by the policy's schedule](docs/images/report.png)

`tests/browser/run.sh` makes both pictures again, as `readme-flow.png` and `readme-report.png`.

## What it does not do

- It does not scan, fetch URLs or look at anyone else's systems. (The TEA reader below is a separate command that runs on your machine, not in the service. The payment-notification receiver only takes what FastSpring posts to it.)
- It does not sign, encrypt or verify anything you upload, and gives no migration advice, ranking or priority. It hashes only to log you in (passwords with scrypt; session cookies, API tokens and invitation links with SHA-256; the six digits of the optional second step with HMAC-SHA-1, as RFC 6238 defines them) and to identify uploads (their SHA-256); the payment-notification receiver, a process of its own, checks the HMAC-SHA256 FastSpring puts on each notification. Nothing is encrypted or decrypted, and there is no key exchange.
- It is not endorsed by, or affiliated with, the PKI Consortium.

## Getting your CBOM from your TEA endpoint (prototype)

If you publish your CBOM through the Transparency Exchange API (TEA, a beta specification of Ecma TC54-TG1), `tea/reader.py` can fetch it from your own TEA endpoint and write it to a local file. It is a command you run on your own machine, not part of the service: the service still fetches nothing, does not import it, and its image does not contain it.

```sh
python3 -I tea/reader.py tei://products.example.com/uuid/<release-uuid> --output cbom.json
python3 -I tea/reader.py https://tea.example.com/v1.0.0/productRelease/<uuid> --list
```

- It is a prototype, written to [CycloneDX/transparency-exchange-api](https://github.com/CycloneDX/transparency-exchange-api) at commit `a338cc06a630fae7ce68538ddb1f52f30f0d722c` (`main`, 10 November 2026, OpenAPI version 1.0.0), not to the older 0.1.0-beta.1 tag. A TEA server built to another version may not work with it.
- From a TEI it reads `/.well-known/tea` and `/discovery`; from a release or collection URL it starts there. It reads the release's latest collection, and those of the component releases it pins.
- TEA has no CBOM type, so it takes the artifact of type `BOM` with a CycloneDX JSON format (`--artifact` chooses when there are several), downloads it, and refuses it unless every checksum the collection gives that it can compute matches and at least one of them is not SHA-1 (`--allow-no-checksum` takes a format without one, unverified). It keeps the file only if it is CycloneDX 1.6, 1.7 or 2.0 with at least one `cryptographic-asset` component.
- It prints every URL it fetched, the sizes and the checksums, and writes the file to `--output` (not over an existing file unless `--force`).
- HTTPS to public addresses only, at most 3 redirects, 16 MiB at most, Python's standard library only. It does not authenticate yet: a 401 stops it. The network rules are in `SECURITY.md`; what of the specification it implements, where the specification is ambiguous, and the exit codes are at the top of `tea/reader.py`.

## Status

Beta, by invitation, free of charge. An invited person gets a link that works once, sets their own password, gives their organization, place, country and purpose, and accepts the terms; no check runs before that. Paid billing stays off (`CBOM_HOST_BILLING=0`); no payment provider is connected and the FastSpring receiver is tested with a synthetic secret only. The paid-readiness pieces are in the code: accounts with beta credits and consent, products, history paging/export/individual deletion and shorter retention, legal pages (`/legal`, `/order`), foreign-account screening (Japan's Foreign User List check recorded by the operator), API tokens for CI, backup/restore (`python -m host.backup`), the separate FastSpring receiver (`python -m host.webhook`), and `/readyz` alongside the liveness-only `/healthz`. See [`docs/billing.md`](docs/billing.md), [`docs/deploy.md`](docs/deploy.md) and [`docs/verification.md`](docs/verification.md).

## Licence

Apache-2.0. The pkic/cbom tools are MIT, and the CycloneDX 2.0 schema files in the image are Apache-2.0; the TEA reader's test fixtures are adapted from the TEA specification's examples (Apache-2.0); the list of common passwords is made from SecLists (MIT); see `NOTICE`.
