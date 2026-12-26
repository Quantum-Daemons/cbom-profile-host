# A one-page record of a check, in Markdown, from the reply of POST /api/evaluate and the CBOM it was about:
#   jq -r --slurpfile cbom cbom.json --arg title "my product 1.2" -f record.jq report.json > cbom-record.md
# It stops with an error when the run was not an evaluation.
def report_of($tool): [.steps[]? | select(.tool == $tool) | .stdout | fromjson?] | last;
def cell: tostring | gsub("\\|"; "\\|") | gsub("[\r\n]+"; " ");
. as $r | $cbom[0] as $c | report_of("validate_cbom.py") as $v | report_of("evaluate_policy.py") as $p
| if $r.result != "evaluated" or $v == null then error("not evaluated: \($r.result)") else . end
| [$v.report | .product[], .references[], .interfaces[].rows[] | select(.ok == false)] as $unmet
| "# CBOM record: \($title | cell)", "",
  "Prepared by the producer from its own CBOM, with CBOM Profile Check. It is not a certificate, and not issued or endorsed by the PKI Consortium.", "",
  "| | |", "|---|---|",
  "| Format | \($c.bomFormat // $c.specFormat) \($c.specVersion), JSON |",
  "| Date in the CBOM | \($c.metadata.timestamp // "none given" | cell) |",
  "| Serial number, version | \($c.serialNumber // "none given" | cell), \($c.version // "none given" | cell) |",
  "| SHA-256 | \($r.sha256) |",
  ($r.answersSha256 // empty | "| SHA-256 of the answers file | \(.) |"),
  "| Checked on (UTC) | \($r.date) |",
  "| Profile | \($v.profile), an example profile of the PKI Consortium's CBOM working group |",
  "| Rules and tools | github.com/pkic/cbom at \($r.toolCommit) |",
  "| Result | \(if $v.conforms then "conforms" else "does not conform" end) |",
  "| Not met | \(["MUST", "SHOULD", "MAY"] | map(. as $l | "\($l) \([$unmet[] | select(.level == $l)] | length)") | join(", ")) |",
  ($unmet[] | select(.level == "MUST") | "| \(.id | split("#") | last) | \(.description // .attribute | cell): \(.detail | cell) |"),
  "",
  (if ($p.findings // []) == [] then empty else
    "| Interface | Used for | Algorithm | Status by the policy |", "|---|---|---|---|",
    ($p.findings[] | "| \(.interface | cell) | \(.attribute | cell) | \(.value | cell) | \(.status | cell) |"), "" end),
  "This does not show whether the CBOM is complete or true. Interfaces and algorithms that it does not declare were not assessed."
