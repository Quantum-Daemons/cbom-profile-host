"""The pinned pkic/cbom tools, the network sandbox they run in, and the run itself.

Each tool runs in a child process:

    prlimit ... unshare --user --map-root-user --net  python -I -B -X utf8 <tool> ...

in a temporary directory that is deleted when the run ends. `unshare` gives the
child a new network namespace whose only interface is a loopback that is down,
so it cannot open a connection to anything, this server included. Whether that
works here is checked once at start-up. If it does not, runs are refused,
unless CBOM_HOST_ALLOW_NO_SANDBOX=1 says to run without it (local development).

Outputs are returned as the tools printed them. The only things read out of
them are the exit status and the counts kept in the history.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

CONVERT = "cdx17_to_20.py"
SCANNER = "scanner_to_profile.py"
VALIDATE = "validate_cbom.py"
EVALUATE = "evaluate_policy.py"
PROFILE = "profile-interface-disclosure.rules.json"
POLICY = os.path.join("policies", "policy-algorithm-transition.policy.json")
CLASSIFICATION = os.path.join("policies", "pkic-example-algorithms.classification.json")
REQUIRED = (CONVERT, VALIDATE, EVALUATE, PROFILE, POLICY, CLASSIFICATION)

MAX_STREAM = 8 * 1024 * 1024
LIMITS = ["--cpu=120", "--as=2147483648", "--fsize=268435456", "--nofile=64"]
UNSHARE = ["--user", "--map-root-user", "--net"]

# Run in the child at start-up: list the network interfaces it sees and try to
# connect to the loopback address.
PROBE = r"""
import errno, json, socket
names = [n for _i, n in socket.if_nameindex()]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(("127.0.0.1", 9))
    result = "connected"
except OSError as e:
    result = errno.errorcode.get(e.errno, str(e.errno))
print(json.dumps({"interfaces": names, "connect": result}))
"""


def read_commit(tools_dir):
    """The commit checked out in the git work tree that holds tools_dir, read
    from git's own files (no git binary). None when it cannot be read."""
    d = os.path.abspath(tools_dir)
    while True:
        dot_git = os.path.join(d, ".git")
        if os.path.isfile(dot_git):
            with open(dot_git, encoding="utf-8") as fh:
                line = fh.read().strip()
            if not line.startswith("gitdir:"):
                return None
            git_dir = os.path.normpath(os.path.join(d, line.split(":", 1)[1].strip()))
            break
        if os.path.isdir(dot_git):
            git_dir = dot_git
            break
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
    dirs = [git_dir]
    try:
        with open(os.path.join(git_dir, "commondir"), encoding="utf-8") as fh:
            dirs.append(os.path.normpath(os.path.join(git_dir, fh.read().strip())))
    except OSError:
        pass
    head = _read_first(dirs, "HEAD")
    if head and head.startswith("ref: "):
        ref = head[5:]
        head = _read_first(dirs, ref)
        if head is None:
            for d in dirs:
                head = _packed_ref(d, ref) or head
    if head and len(head) == 40 and all(c in "0123456789abcdef" for c in head):
        return head
    return None


def _read_first(dirs, name):
    for d in dirs:
        try:
            with open(os.path.join(d, name), encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            continue
    return None


def _packed_ref(git_dir, ref):
    try:
        with open(os.path.join(git_dir, "packed-refs"), encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
    except OSError:
        pass
    return None


class Toolset:
    def __init__(self, tools_dir, commit):
        self.dir = os.path.abspath(tools_dir)
        missing = [f for f in REQUIRED if not os.path.isfile(os.path.join(self.dir, f))]
        if missing:
            raise SystemExit("pkic/cbom tools not found in %s: %s" % (self.dir, ", ".join(missing)))
        self.commit = commit or read_commit(self.dir) or "unknown"
        # The converter from a scanner's CBOM (pkic/cbom#126) is used only when
        # the pinned commit has it.
        self.has_scanner = os.path.isfile(os.path.join(self.dir, SCANNER))
        files = list(REQUIRED) + ([SCANNER] if self.has_scanner else [])
        digest = hashlib.sha256()
        for f in sorted(files):
            with open(os.path.join(self.dir, f), "rb") as fh:
                digest.update(f.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
        self.files_sha256 = digest.hexdigest()
        self.files = sorted(files)

    def path(self, name):
        return os.path.join(self.dir, name)


class Sandbox:
    def __init__(self, mode, prefix, detail):
        self.mode = mode          # "unshare", "none" or "unavailable"
        self.prefix = prefix
        self.detail = detail

    @property
    def usable(self):
        return self.mode in ("unshare", "none")

    @classmethod
    def detect(cls, allow_none=False):
        prlimit = shutil.which("prlimit")
        limits = [prlimit] + LIMITS if prlimit else []
        unshare = shutil.which("unshare")
        if unshare:
            prefix = limits + [unshare] + UNSHARE
            try:
                proc = subprocess.run(prefix + [sys.executable, "-I", "-B", "-c", PROBE],
                                      capture_output=True, timeout=20, stdin=subprocess.DEVNULL,
                                      env=_child_env(tempfile.gettempdir()))
                seen = json.loads(proc.stdout) if proc.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired, ValueError):
                seen = None
            if seen == {"interfaces": ["lo"], "connect": "ENETUNREACH"}:
                return cls("unshare", prefix, "unshare --user --map-root-user --net: the child "
                           "sees one loopback interface, down; a connection to 127.0.0.1 fails "
                           "(ENETUNREACH)")
            why = "unshare is present but did not give an isolated network namespace"
        else:
            why = "unshare is not installed"
        if allow_none:
            return cls("none", limits, why + "; CBOM_HOST_ALLOW_NO_SANDBOX=1, so the tools "
                       "run with the server's network (local development only)")
        return cls("unavailable", None, why + "; runs are refused")


def _child_env(home):
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": home, "TZ": "UTC"}


def _text(raw):
    truncated = len(raw) > MAX_STREAM
    return raw[:MAX_STREAM].decode("utf-8", "replace"), truncated


def run_child(sandbox, argv, cwd, timeout):
    """Run one command in the sandbox. Returns exit status and both streams."""
    if not sandbox.usable:
        raise RuntimeError("no usable sandbox")
    try:
        proc = subprocess.run(sandbox.prefix + argv, cwd=cwd, env=_child_env(cwd),
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        code, out, err, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        code, out, err, timed_out = None, exc.stdout or b"", exc.stderr or b"", True
    stdout, cut_out = _text(out)
    stderr, cut_err = _text(err)
    return {"exit": code, "stdout": stdout, "stderr": stderr, "timedOut": timed_out,
            "truncated": cut_out or cut_err}


def _python(toolset, tool, *args):
    return [sys.executable, "-I", "-B", "-X", "utf8", toolset.path(tool)] + list(args)


def _failed_rows(stdout):
    """Count the rows a validator --json report marks not ok, by level."""
    try:
        report = json.loads(stdout)["report"]
        rows = list(report.get("product", [])) + list(report.get("references", []))
        for iface in report.get("interfaces", []):
            rows += iface.get("rows", [])
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    counts = {"MUST": 0, "SHOULD": 0, "MAY": 0}
    for r in rows:
        if isinstance(r, dict) and r.get("ok") is False and r.get("level") in counts:
            counts[r["level"]] += 1
    return counts


def _summary(stdout):
    try:
        summary = json.loads(stdout)["summary"]
    except (ValueError, KeyError, TypeError):
        return None
    return summary if isinstance(summary, dict) else None


def run_pipeline(toolset, sandbox, cbom_bytes, spec_version, answers_bytes, date,
                 timeout, tmp_root=None):
    """Run the tools on one upload and return their steps, in order.

    The uploaded CBOM and answers are written only to a temporary directory,
    which is removed before this function returns."""
    steps = []
    work = tempfile.mkdtemp(prefix="run-", dir=tmp_root or None)
    try:  # mkdtemp makes the directory readable by this user only
        with open(os.path.join(work, "cbom.json"), "wb") as fh:
            fh.write(cbom_bytes)
        doc = "cbom.json"

        def step(tool, args, output_file=None, output_on=(0,)):
            result = run_child(sandbox, _python(toolset, tool, *args), work, timeout)
            entry = {"tool": tool, "args": list(args), **result}
            if output_file and result["exit"] in output_on:
                path = os.path.join(work, output_file)
                if os.path.isfile(path) and os.path.getsize(path) <= MAX_STREAM:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        entry["outputFile"] = {"name": output_file, "text": fh.read()}
            steps.append(entry)
            return result

        if spec_version.startswith("1."):
            r = step(CONVERT, ["cbom.json", "cbom-2.0.json"], "cbom-2.0.json")
            if r["exit"] != 0:
                return steps
            doc = "cbom-2.0.json"

        if answers_bytes is not None:
            if toolset.has_scanner:
                with open(os.path.join(work, "answers.json"), "wb") as fh:
                    fh.write(answers_bytes)
                # Its exit status is the validator's: 0 conforms, 1 does not.
                r = step(SCANNER, [doc, "answers.json", "cbom-profile.json"], "cbom-profile.json",
                         output_on=(0, 1))
                if r["exit"] not in (0, 1):
                    return steps
                doc = "cbom-profile.json"
            else:
                steps.append({"tool": SCANNER, "notRun": "not in the pinned commit"})

        profile, policy = toolset.path(PROFILE), toolset.path(POLICY)
        step(VALIDATE, [doc, profile, "--as-of", date])
        step(VALIDATE, [doc, profile, "--as-of", date, "--json"])
        step(EVALUATE, [policy, doc, "--date", date])
        return steps
    finally:
        shutil.rmtree(work, ignore_errors=True)


def history_steps(steps):
    """What the history keeps of each step: the tool, its exit status, and the
    counts read from its JSON output (failed rows by level for the validator,
    the result's own summary for the policy evaluator)."""
    out = []
    for s in steps:
        if "notRun" in s:
            continue
        json_report = "--json" in s.get("args", [])
        if s["tool"] == VALIDATE and not json_report:
            continue  # the same run as the --json one, printed as text
        entry = {"tool": s["tool"], "exit": s["exit"]}
        if s["tool"] == VALIDATE:
            counts = _failed_rows(s["stdout"])
            if counts is not None:
                entry["failedRows"] = counts
        if s["tool"] == EVALUATE:
            summary = _summary(s["stdout"])
            if summary is not None:
                entry["summary"] = summary
        out.append(entry)
    return out


def display_args(toolset, args):
    """Arguments as shown to the user: paths into the tool directory are given
    relative to it."""
    prefix = toolset.dir + os.sep
    return [a[len(prefix):] if a.startswith(prefix) else a for a in args]
