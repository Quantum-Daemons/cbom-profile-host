# Test fixtures

Two CBOMs exported by the lab pages of the pqc-qkd-hybrid testbed,
<https://github.com/thedaemon-wizard/pqc-qkd-HybridNetwork> (Apache-2.0). Each
describes a page that runs in a browser tab, not a running system.

| File | Source | SHA-256 |
|---|---|---|
| `tls-lab-x25519.cdx-1.7.json` | the TLS Lab page (`/tls`), x25519 run, CycloneDX 1.7, as exported | `aa837334394d3573678a19efe89201c20c1c0f7105e79c0a9f5eaa911e322485` |
| `pki-lab-mldsa44.cdx-2.0.json` | the PKI Lab page (`/pki`), ML-DSA-44 over ML-DSA-44, exported as CycloneDX 1.7 (SHA-256 `51a59901d3666487febaab4c28411eb0c3b88b53034d6cd6849fa72269742144`) and converted to 2.0 with pkic/cbom's `cdx17_to_20.py` at commit `66fdf96e2b1dddd47d82233b29747f01adf61d2c` | `917284abc3ebf74713f5749de359b45d665fb5dd83e0b1a2449acf121db6301c` |

The tests of the answers path (`test_answers.py`, `tests/browser/` and
`tests/image/`) use `scanner_to_profile.py`'s own fixtures in the pinned
pkic/cbom commit, read in place from `submodules/pkic-cbom/tests/fixtures/`
(`scanner/` and `cdx17/`); pkic/cbom's `tests/check-scanner-converter.py`
says where each comes from.

## `tea/`

The TEA reader's tests (`test_tea_reader.py`) serve these from a plain-HTTP
server on 127.0.0.1, with `__BASE__` replaced by its origin. They are adapted
from the examples of the TEA specification,
<https://github.com/CycloneDX/transparency-exchange-api> at commit
`a338cc06a630fae7ce68538ddb1f52f30f0d722c` (Apache-2.0, Copyright OWASP Foundation; see
`NOTICE`):

| File | Adapted from |
|---|---|
| `well-known.json` | `discovery/readme.md`, the `.well-known/tea` example (same endpoints and priorities, local base URLs) |
| `discovery.json` | `discovery/readme.md`, the `/discovery` example; `productReleaseUuid` from the `product-release` example |
| `product-release.json` | `spec/openapi.yaml`, the `product-release-with-collection` example; its `latestCollection` holds the two artifacts of the `collection` example |
| `component-release.json` | `spec/openapi.yaml`, the `component-release` example (Log4j Core 2.24.3) with a `latestCollection` of the `collection` example's Build SBOM and a CycloneDX JSON CBOM artifact, hosted by the server, whose checksums are those of `../tls-lab-x25519.cdx-1.7.json` |
| `product-releases.json` | `spec/openapi.yaml`, `paginated-product-release-response` with the `product-release` example |
| `sbom-no-crypto.cdx-1.6.json` | written for the tests: a CycloneDX 1.6 SBOM without a `cryptographic-asset` component |
