# cbom-profile-host

A small, self-hosted web service that reads **your own** CBOM against the PKI Consortium's CBOM profiles, using the working group's own open-source tools, and shows their report as it is.

- You upload a CycloneDX CBOM (1.6, 1.7 or 2.0) and, if you like, a short answers file (JSON, at most 256 KiB): what only the producer knows about the document's subject, its lifecycle stage, how complete its interface list is, and each interface's type and roles, in the format of pkic/cbom's [`scanner-to-profile.md`](https://github.com/pkic/cbom/blob/096571c540ae1472cfda90c60c6633d017862f11/docs/methodology/scanner-to-profile.md).
- The page can start that answers file from the CBOM you chose, in your browser and without sending anything: an interface for each protocol the CBOM lists, with what only you know left blank. The tool refuses a file with blanks left.
- It runs the tools of [pkic/cbom](https://github.com/pkic/cbom) (MIT), pinned to commit `096571c540ae1472cfda90c60c6633d017862f11` (24 December 2026): without answers, `cdx17_to_20.py` (for 1.x), then `validate_cbom.py` and `evaluate_policy.py`; with answers, `scanner_to_profile.py` reads the CBOM as uploaded and the answers and writes the profile form of the document, and `validate_cbom.py` and `evaluate_policy.py` read that. It adds no rules of its own and no advice.
- The page shows the result first, then the items the profile asks for that are not met and the status of each algorithm as tables read from the tools' JSON, and below them everything the tools printed, folded and unchanged.
- It returns each tool's output as the tool printed it, and says what the run was: `evaluated` (HTTP 200: every tool ended with one of its documented statuses, whether the CBOM conforms or not), `input_rejected` (422 when `scanner_to_profile.py` refused the input, its message starting `INPUT:`; 200 with the tag when `cdx17_to_20.py` refused a 1.x document without a subject, its message unchanged; or 200 when the CBOM declares no interfaces, marked `unassessable` so an empty summary is not shown as a clean result), `tool_error` (HTTP 200 with the tag: a tool ended with an uncaught exception, an undocumented exit status or a signal), `limit` (HTTP 200 with the tag: the step timeout, a resource limit, or the client disconnecting and the tools being stopped) or `infra_failure` (HTTP 200 with the tag; HTTP 503 when the service was stopping or storage was full: the sandbox could not start a tool, space ran out, or the run's record could not be written). The run stops at the first step that does not end with one of its tool's documented statuses. Only `evaluated` uses a credit; a run that is not counted returns the failing step's output.
- Each tool runs in a child process with no network that, through Landlock, cannot open files beyond the Python install, the pinned tools, the CycloneDX 2.0 schema that pkic/cbom pins, and its own temporary directory (see `docs/deploy.md`).
- Your CBOM and answers file are deleted once they have been read. What is kept in your history: their SHA-256, the date, the tool commit, the run's result type and request id, the tools' exit statuses and the counts of findings. You can delete that history row by row, export it, or shorten its retention; a separate billing ledger line for each run remains and holds no CBOM, answers file or SHA-256.
- A run sent with an `Idempotency-Key` header also keeps, for 24 hours, that key, the request id, the time, the status and the result type, so that a retry is answered from it and not run or counted twice; until you delete your history, also the two SHA-256 and the history entry.
- A separate billing ledger keeps a line for each run: the account, the result type, the time (UTC), the request id, the `Idempotency-Key`, whether a session or an API token (and which) sent it, and what it was charged to. Never the files, their SHA-256 or any finding. Deleting your history does not delete it; it is kept for `CBOM_HOST_LEDGER_RETENTION_DAYS` (default 2557 days, about 7 years). The accounts file holds each account's plan, company/location/country/purpose, consent version and time, retention choice, screening record for foreign accounts, monthly usage, credits, products and the SHA-256 of its API tokens. With billing off (the default), every new account gets free beta credits (`CBOM_HOST_BETA_CREDITS`) and only an evaluated run uses one; paid billing stays off until the owner enables `CBOM_HOST_BILLING=1`. See [`docs/billing.md`](docs/billing.md).

## What it does not do

- It does not scan, fetch URLs or look at anyone else's systems. (The TEA reader below is a separate command that runs on your machine, not in the service. The payment-notification receiver only takes what FastSpring posts to it.)
- It does not sign, encrypt or verify anything you upload, and gives no migration advice, ranking or priority. It hashes only to log you in (passwords with scrypt, session cookies and API tokens with SHA-256) and to identify uploads (their SHA-256); the payment-notification receiver, a process of its own, checks the HMAC-SHA256 FastSpring puts on each notification. Nothing is encrypted or decrypted, and there is no key exchange.
- It is not endorsed by, or affiliated with, the PKI Consortium.

## Getting your CBOM from your TEA endpoint (prototype)

If you publish your CBOM through the Transparency Exchange API (TEA, a beta specification of Ecma TC54-TG1), `tea/reader.py` can fetch it from your own TEA endpoint and save it for upload. It is a command you run on your own machine, not part of the service: the service still fetches nothing, does not import it, and its image does not contain it.

```sh
python3 -I tea/reader.py tei://products.example.com/uuid/<release-uuid> --output cbom.json
python3 -I tea/reader.py https://tea.example.com/v1.0.0/productRelease/<uuid> --list
```

- It is a prototype, written to [CycloneDX/transparency-exchange-api](https://github.com/CycloneDX/transparency-exchange-api) at commit `a338cc06a630fae7ce68538ddb1f52f30f0d722c` (`main`, 10 November 2026, OpenAPI version 1.0.0), not to the older 0.1.0-beta.1 tag. A TEA server built to another version may not work with it.
- From a TEI it reads `/.well-known/tea` and `/discovery`; from a release or collection URL it starts there. It reads the release's latest collection, and those of the component releases it pins.
- TEA has no CBOM type, so it takes the artifact of type `BOM` with a CycloneDX JSON format (`--artifact` chooses when there are several), downloads it, and refuses it unless every checksum the collection gives that it can compute matches (`--allow-no-checksum` takes a format without one, unverified). It keeps the file only if it is CycloneDX 1.6, 1.7 or 2.0 with at least one `cryptographic-asset` component.
- It prints every URL it fetched, the sizes and the checksums, and writes the file to `--output` (not over an existing file unless `--force`). You then upload that file on the page.
- HTTPS to public addresses only, at most 3 redirects, 16 MiB at most, Python's standard library only. It does not authenticate yet: a 401 stops it. The network rules are in `SECURITY.md`; what of the specification it implements, where the specification is ambiguous, and the exit codes are at the top of `tea/reader.py`.

## Status

Beta, by invitation, free of charge. An invited person gets a link that works once and sets their own password. Paid billing stays off (`CBOM_HOST_BILLING=0`); no payment provider is connected and the FastSpring receiver is tested with a synthetic secret only. The paid-readiness pieces are in the code: accounts with beta credits and consent, products, history paging/export/individual deletion and shorter retention, legal pages (`/legal`, `/order`), foreign-account screening (Japan's Foreign User List check recorded by the operator), API tokens for CI, backup/restore (`python -m host.backup`), the separate FastSpring receiver (`python -m host.webhook`), and `/readyz` alongside the liveness-only `/healthz`. See [`docs/billing.md`](docs/billing.md), [`docs/deploy.md`](docs/deploy.md) and [`docs/verification.md`](docs/verification.md).

## Licence

Apache-2.0. The pkic/cbom tools are MIT, and the CycloneDX 2.0 schema files in the image are Apache-2.0; the TEA reader's test fixtures are adapted from the TEA specification's examples (Apache-2.0); see `NOTICE`.
