# cbom-profile-host

A small, self-hosted web service that reads **your own** CBOM against the PKI Consortium's CBOM profiles, using the working group's own open-source tools, and shows their report as it is.

- You upload a CycloneDX CBOM (1.6, 1.7 or 2.0) and, if you like, a short answers file (JSON, at most 256 KiB): what only the producer knows about the document's subject, its lifecycle stage, how complete its interface list is, and each interface's type and roles, in the format of pkic/cbom's [`scanner-to-profile.md`](https://github.com/pkic/cbom/blob/c552843f94318c4e5d74be8eb164265c5668e19a/docs/methodology/scanner-to-profile.md).
- It runs the tools of [pkic/cbom](https://github.com/pkic/cbom) (MIT), pinned to commit `c552843f94318c4e5d74be8eb164265c5668e19a` (13 December 2026): without answers, `cdx17_to_20.py` (for 1.x), then `validate_cbom.py` and `evaluate_policy.py`; with answers, `scanner_to_profile.py` reads the CBOM as uploaded and the answers and writes the profile form of the document, and `validate_cbom.py` and `evaluate_policy.py` read that. It adds no rules of its own and no advice.
- It returns each tool's output as the tool printed it. When `scanner_to_profile.py` refuses the input (its message starts `INPUT:`), the run stops there and the service answers HTTP 422 with that message, unchanged.
- Each tool runs in a child process with no network that, through Landlock, cannot open files beyond the Python install, the pinned tools, the CycloneDX 2.0 schema that pkic/cbom pins, and its own temporary directory (see `docs/deploy.md`).
- Your CBOM and answers file are deleted once they have been read. What is kept: their SHA-256, the date, the tool commit, the tools' exit statuses and the counts of findings. You can delete that history.

## What it does not do

- It does not scan, fetch URLs or look at anyone else's systems.
- It does not sign, encrypt or verify anything, and gives no migration advice, ranking or priority.
- It is not endorsed by, or affiliated with, the PKI Consortium.

## Status

Beta, by invitation, free of charge.

## Licence

Apache-2.0. The pkic/cbom tools are MIT, and the CycloneDX 2.0 schema files in the image are Apache-2.0; see `NOTICE`.
