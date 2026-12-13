# cbom-profile-host

A small, self-hosted web service that reads **your own** CBOM against the PKI Consortium's CBOM profiles, using the working group's own open-source tools, and shows their report as it is.

- You upload a CycloneDX CBOM (1.6, 1.7 or 2.0) and, when the pinned pkic/cbom commit has the converter that reads it, a short answers file: what the document describes, its lifecycle stage, how complete its interface list is, and each interface's type and roles.
- It runs the tools of [pkic/cbom](https://github.com/pkic/cbom) (MIT), pinned to a commit: `cdx17_to_20.py` (for 1.x), `scanner_to_profile.py` (when the pinned pkic/cbom commit has it), `validate_cbom.py` and `evaluate_policy.py`. It adds no rules of its own and no advice. Until the pinned commit has `scanner_to_profile.py`, an answers file is refused; send the CBOM alone.
- Each tool runs in a child process with no network that, through Landlock, cannot open files beyond the Python install, the pinned tools and its own temporary directory (see `docs/deploy.md`).
- Your CBOM is deleted once it has been read. What is kept: its SHA-256, the date, the tool commit, the tools' exit statuses and the counts of findings. You can delete that history.

## What it does not do

- It does not scan, fetch URLs or look at anyone else's systems.
- It does not sign, encrypt or verify anything, and gives no migration advice, ranking or priority.
- It is not endorsed by, or affiliated with, the PKI Consortium.

## Status

Beta, by invitation, free of charge.

## Licence

Apache-2.0. The pkic/cbom tools are MIT; see `NOTICE`.
