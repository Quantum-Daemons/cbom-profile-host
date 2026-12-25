"""The client side of tests/image/check.sh: runs against the container.

    python3 -I tests/image/client.py <base-url> <password-file> <repo>

Checks that /readyz answers 200, logs in as "tester", checks that the
sandbox is confined and can read the schema, runs a CBOM alone, a scan with
answers the converter takes, and the same scan with two answers files it
refuses (one only the schema's vocabulary refuses), checks the history and
the result types, deletes it, and prints one line per check. Exit 0 when
every check passes. Standard library only.
"""

import base64
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, "  [%s]" % detail if detail else ""))


def main(base, password_file, repo):
    with open(password_file, encoding="utf-8") as fh:
        password = fh.read().strip()
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def call(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=180) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def b64(*parts):
        with open(os.path.join(repo, *parts), "rb") as fh:
            return base64.b64encode(fh.read()).decode("ascii")

    details = {"company": "Example", "location": "Tokyo", "country": "JP", "purpose": "testing"}
    scanner = ("submodules", "pkic-cbom", "tests", "fixtures", "scanner")
    status, r = call("GET", "/readyz")
    check("ready", status == 200 and r.get("ready") is True, r)
    status, _ = call("POST", "/auth/login", {"name": "tester", "password": password})
    check("login", status == 200, status)

    status, s = call("GET", "/api/status")
    landlock = (s.get("sandbox") or {}).get("landlock") or {}
    status, r = call("POST", "/api/evaluate", {"cbom": b64("tests", "fixtures", "tls-lab-x25519.cdx-1.7.json"), "answers": None})
    check("no run before the account's details and consent", status == 403 and not s["account"]["usable"], "%s %s" % (status, r.get("error")))
    call("PATCH", "/api/account", details)
    status, r = call("POST", "/api/account/consent", {"version": call("GET", "/api/account")[1]["termsVersion"]})
    check("details and consent are taken", status == 200 and r["account"]["consentedAt"], status)
    check("the sandbox is confined", s.get("sandbox", {}).get("mode") == "confined",
          (s.get("sandbox") or {}).get("detail", "")[:300])
    check("the tools can read the schema",
          "the CycloneDX 2.0 schema pinned by pkic/cbom" in landlock.get("readOnly", []),
          landlock.get("readOnly"))

    status, r = call("POST", "/api/evaluate",
                     {"cbom": b64("tests", "fixtures", "tls-lab-x25519.cdx-1.7.json"),
                      "answers": None})
    check("a CBOM alone is unassessable", status == 200
          and r.get("result") == "input_rejected" and r.get("unassessable") is True
          and [x["tool"] for x in r["steps"]] ==
          ["cdx17_to_20.py", "validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"],
          status)

    status, r = call("POST", "/api/evaluate",
                     {"cbom": b64(*scanner, "source-scan-1.6.cdx.json"),
                      "answers": b64(*scanner, "answers-complete.json")})
    steps = r.get("steps", [])
    check("a scan with answers the converter takes",
          status == 200 and [x["tool"] for x in steps] ==
          ["scanner_to_profile.py", "validate_cbom.py", "validate_cbom.py", "evaluate_policy.py"]
          and steps[0]["exit"] == 0 and "VERDICT : CONFORMS" in steps[0]["stdout"],
          "%s %s" % (status, steps[0]["stderr"][-300:] if steps else r))

    answers = json.loads(base64.b64decode(b64(*scanner, "answers-complete.json")))
    answers["subject"]["componentType"] = "app"
    status, r = call("POST", "/api/evaluate",
                     {"cbom": b64(*scanner, "source-scan-1.6.cdx.json"),
                      "answers": base64.b64encode(json.dumps(answers).encode()).decode()})
    check("the converter checks the answers against the schema's vocabulary",
          status == 422 and r.get("error", "").startswith(
              "INPUT: subject.componentType 'app' is not in the vocabulary"), r.get("error"))

    status, r = call("POST", "/api/evaluate",
                     {"cbom": b64(*scanner, "source-scan-1.6.cdx.json"),
                      "answers": b64(*scanner, "answers-network-scan.json")})
    check("answers the converter refuses: 422 with its message",
          status == 422 and r.get("error", "").startswith("INPUT: ")
          and r.get("result") == "input_rejected"
          and r.get("tool") == "scanner_to_profile.py" and "steps" not in r, r.get("error"))

    status, r = call("POST", "/api/evaluate",
                     {"cbom": base64.b64encode(json.dumps(
                         {"specFormat": "CycloneDX", "specVersion": "2.0",
                          "inventories": 5}).encode()).decode(), "answers": None})
    check("a wrong shape is refused 422, not a tool crash",
          status == 422 and r.get("result") == "input_rejected"
          and "inventories" in r.get("error", ""), "%s %s" % (status, r.get("error")))

    status, h = call("GET", "/api/history")
    entries = h.get("entries", [])
    check("the history has four entries, three with the answers' SHA-256",
          len(entries) == 4 and sum("answersSha256" in e for e in entries) == 3, len(entries))
    check("each entry has its result type",
          [e.get("result") for e in entries] == ["input_rejected", "evaluated",
                                                 "input_rejected", "input_rejected"],
          [e.get("result") for e in entries])
    status, d = call("DELETE", "/api/history")
    check("the history is deleted", status == 200 and d.get("deleted") == 4, d)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
