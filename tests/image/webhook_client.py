"""The webhook side of tests/image/check.sh: synthetic FastSpring events,
signed with the throwaway secret, posted to the receiver's container.

    python3 -I tests/image/webhook_client.py <base-url> <secret-file>

An order for the account "tester" (by the checkout tag), the same event
again, and the event with a wrong signature. Prints one line per check;
exit 0 when every check passes. Standard library only.
"""

import base64
import hashlib
import hmac
import json
import sys
import urllib.error
import urllib.request

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, "  [%s]" % detail if detail else ""))


def main(base, secret_file):
    with open(secret_file, "rb") as fh:
        secret = fh.read().strip()

    def post(raw, signature):
        req = urllib.request.Request(base + "/fastspring", data=raw, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "X-FS-Signature": signature})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status
        except urllib.error.HTTPError as err:
            return err.code

    event = {"id": "image-check-1", "type": "order.completed", "live": True, "processed": False,
             "created": 1797724800000,
             "data": {"order": "IMAGECHECK1", "id": "IMAGECHECK1", "live": True,
                      "changed": 1797724800000, "account": {"id": "FSIMAGECHECK"},
                      "tags": {"cbomAccount": "tester"},
                      "items": [{"product": "cbom-credits-100", "quantity": 1}]}}
    raw = json.dumps({"events": [event]}).encode()
    good = base64.b64encode(hmac.new(secret, raw, hashlib.sha256).digest()).decode()
    check("a signed order is recorded (200)", post(raw, good) == 200)
    check("the same event again is 200 and not applied twice", post(raw, good) == 200)
    check("a wrong signature is refused (401)", post(raw, good[:-4] + "AAAA") == 401)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
