# cbom-profile-host

A small, self-hosted web service that reads **your own** CBOM against the PKI Consortium's CBOM profiles, using the working group's own open-source tools, and shows their report as it is.

- You upload a CycloneDX CBOM (1.6, 1.7 or 2.0) and, if you like, a short answers file (JSON, at most 256 KiB): what only the producer knows about the document's subject, its lifecycle stage, how complete its interface list is, and each interface's type and roles, in the format of pkic/cbom's [`scanner-to-profile.md`](https://github.com/pkic/cbom/blob/c552843f94318c4e5d74be8eb164265c5668e19a/docs/methodology/scanner-to-profile.md).
- It runs the tools of [pkic/cbom](https://github.com/pkic/cbom) (MIT), pinned to commit `c552843f94318c4e5d74be8eb164265c5668e19a` (13 December 2026): without answers, `cdx17_to_20.py` (for 1.x), then `validate_cbom.py` and `evaluate_policy.py`; with answers, `scanner_to_profile.py` reads the CBOM as uploaded and the answers and writes the profile form of the document, and `validate_cbom.py` and `evaluate_policy.py` read that. It adds no rules of its own and no advice.
- It returns each tool's output as the tool printed it. When `scanner_to_profile.py` refuses the input (its message starts `INPUT:`), the run stops there and the service answers HTTP 422 with that message, unchanged.
- Each tool runs in a child process with no network that, through Landlock, cannot open files beyond the Python install, the pinned tools, the CycloneDX 2.0 schema that pkic/cbom pins, and its own temporary directory (see `docs/deploy.md`).
- Your CBOM and answers file are deleted once they have been read. What is kept: their SHA-256, the date, the tool commit, the tools' exit statuses and the counts of findings. You can delete that history.

## What it does not do

- It does not scan, fetch URLs or look at anyone else's systems. (The TEA reader below is a separate command that runs on your machine, not in the service.)
- It does not sign, encrypt or verify anything, and gives no migration advice, ranking or priority.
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

Beta, by invitation, free of charge.

## Licence

Apache-2.0. The pkic/cbom tools are MIT, and the CycloneDX 2.0 schema files in the image are Apache-2.0; the TEA reader's test fixtures are adapted from the TEA specification's examples (Apache-2.0); see `NOTICE`.
