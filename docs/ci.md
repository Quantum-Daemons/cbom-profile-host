# Checking a CBOM from your own CI

Make a token in the Account tab and store it as a secret of your repository,
here `CBOM_PROFILE_TOKEN`. The job below, which the page shows too, sends the CBOM and the answers file
your build produces, prints what each tool ended with, and fails when the CBOM
does not conform to the profile or was not evaluated. The weekly run is there
for the other side: the CBOM may be the same while the rules have changed. The
service deletes both files once it has read them and never fetches anything
from you, so your CI decides when a check happens.

```yaml
name: CBOM profile check
on:
  release:
    types: [published]
  schedule:
    - cron: "17 5 * * 1"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Check cbom.json with answers.json
        env:
          CBOM_PROFILE_TOKEN: ${{ secrets.CBOM_PROFILE_TOKEN }}
        run: |
          jq -n --rawfile cbom cbom.json --rawfile answers answers.json \
            '{cbom: ($cbom | @base64), answers: ($answers | @base64)}' > request.json
          curl -sS --retry 3 --data-binary @request.json \
            -H "Authorization: Bearer $CBOM_PROFILE_TOKEN" -H "Content-Type: application/json" \
            -H "Idempotency-Key: $GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" \
            https://cbom-profile.daemons.jp/api/evaluate > report.json
          jq -r '.result, .error // empty, (.steps[]? | "\(.tool): exit \(.exit)")' report.json
          jq -e '.result == "evaluated" and
            ([.steps[] | select(.tool | startswith("validate")).exit] | all(. == 0))' report.json > /dev/null
```

To keep a one-page record of the check with each release, copy
[`examples/record.jq`](../examples/record.jq) into your repository and add a step.
It makes the record from the reply and your CBOM; nothing more is sent:

```yaml
      - name: Attach a record of the check to the release
        if: github.event_name == 'release'
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          jq -r --slurpfile cbom cbom.json --arg title "$GITHUB_REPOSITORY $GITHUB_REF_NAME" \
            -f record.jq report.json > cbom-record.md
          gh release upload "$GITHUB_REF_NAME" cbom-record.md
```

Uploading needs `contents: write` in place of `contents: read`.

- Without an answers file, leave out `--rawfile answers` and `answers`. A CBOM
  that declares no interfaces is then not assessed, and the job fails.
- To judge the algorithms by a policy of your own, add
  `--rawfile policy policy.json` and `policy: ($policy | @base64)`. The policy
  does not change whether the CBOM conforms; its verdicts are in the output of
  `evaluate_policy.py` in `report.json`.
- To see what changed since the last check of a product, name the product once
  on the Check tab and add `product: "its name"`. `previous` in `report.json` is
  then the history entry of its last check: how each tool ended and the counts,
  nothing of the CBOM. A check that a tool refused does not count as the last one.
- `report.json` holds the tools' whole output, unchanged. It is not kept by the
  service: keep it in your CI if you want to compare runs.
- To let the reader of such a record confirm the check with the service, share it: the History tab gives it a page of its own.
- A token can run checks and read your history, account details, products and
  billing record. It cannot change or delete anything. Revoke it in the
  Account tab.
- The other answers of `POST /api/evaluate` are in [`deploy.md`](deploy.md).
