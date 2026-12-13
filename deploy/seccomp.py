#!/usr/bin/env python3
"""Write the seccomp profile the container runs with.

Docker's default seccomp profile lets unshare(2) through only for a container
with CAP_SYS_ADMIN, so the tools' network sandbox (unshare --user
--map-root-user --net) fails in a container started with it. This script
takes that default profile and appends one rule: unshare(2) is allowed when
its flags are exactly CLONE_NEWUSER | CLONE_NEWNET. Every other rule is left
as it is, and the container keeps no capability (run it with --cap-drop ALL).

    python3 deploy/seccomp.py <default.json> <out.json>

<default.json> is seccomp/default.json of https://github.com/moby/profiles at
the commit below; the script checks its SHA-256 and refuses any other file, so
the output is reproducible:

    curl -fsSL -o default.json \\
      https://raw.githubusercontent.com/moby/profiles/a0fa70805f742f7da15b367770d802ea2a86c68b/seccomp/default.json
"""

import hashlib
import json
import sys

UPSTREAM_COMMIT = "a0fa70805f742f7da15b367770d802ea2a86c68b"
UPSTREAM_SHA256 = "3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406"
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
RULE = {
    "names": ["unshare"],
    "action": "SCMP_ACT_ALLOW",
    "args": [{"index": 0, "value": CLONE_NEWUSER | CLONE_NEWNET, "op": "SCMP_CMP_EQ"}],
    "comment": "cbom-profile-host: unshare(CLONE_NEWUSER|CLONE_NEWNET) only, for the tools' "
               "network sandbox",
}


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "rb") as fh:
        raw = fh.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != UPSTREAM_SHA256:
        print("%s has SHA-256 %s, not that of moby/profiles %s seccomp/default.json (%s)"
              % (argv[1], digest, UPSTREAM_COMMIT[:12], UPSTREAM_SHA256), file=sys.stderr)
        return 1
    profile = json.loads(raw)
    profile["syscalls"].append(RULE)
    with open(argv[2], "w", encoding="utf-8") as fh:
        json.dump(profile, fh, indent=2)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
