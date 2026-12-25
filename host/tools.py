"""The pinned pkic/cbom tools, the sandbox they run in, and the run itself.

Each tool runs in a child process:

    prlimit ... unshare --user --map-root-user --net \
        python -I -B confine.py --ro ... --rw <run dir> -- python -I -B -X utf8 <tool> ...

in a temporary directory that is deleted when the run ends. `unshare` gives the
child a new network namespace whose only interface is a loopback that is down,
so it cannot open a connection to anything, this server included. `confine.py`
then restricts it with Landlock: it may read the Python install and the pinned
tools, and read, write and remove files only in its own run directory; TCP is
denied as a second network layer (Landlock ABI 4), and so are abstract UNIX
sockets and signals outside the sandbox (ABI 6). Both layers are checked once
at start-up, by running a probe through them. If either does not work, runs
are refused, unless CBOM_HOST_ALLOW_NO_SANDBOX=1 says to run without the
sandbox (local development).

Each tool is started through a few lines of Python (RUN_TOOL) that run it
as `python <tool>` would, and that tell the server, on a pipe of their own,
that the tool started and, if it ends with an uncaught Python exception,
that exception's type. The tool's own code, and so its input, does not
write on that pipe, so text in a CBOM cannot make a run look failed.

Outputs are returned as the tools printed them. The only things read out of
them are the exit status, the counts kept in the history, whether
scanner_to_profile.py refused its input (its stderr starts with "INPUT: ")
or could not write its output for lack of space, and whether cdx17_to_20.py
refused a 1.x document without a subject (its documented exit 1). From
these, classify() gives each run a result type (RESULTS).
"""

import errno
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

from . import confine

CONVERT = "cdx17_to_20.py"
SCANNER = "scanner_to_profile.py"
VALIDATE = "validate_cbom.py"
EVALUATE = "evaluate_policy.py"
PROFILE = "profile-interface-disclosure.rules.json"
POLICY = os.path.join("policies", "policy-algorithm-transition.policy.json")
CLASSIFICATION = os.path.join("policies", "pkic-example-algorithms.classification.json")
REQUIRED = (CONVERT, SCANNER, VALIDATE, EVALUATE, PROFILE, POLICY, CLASSIFICATION)
# scanner_to_profile.py reads the CycloneDX 2.0 schema that pkic/cbom pins, at
# this path from its own directory: the component and external reference types
# it checks the answers against, and, when jsonschema is installed, the schema
# itself. Without the files it skips those checks, so they are required here.
SCHEMA_DIR = os.path.join(os.pardir, os.pardir, "tests", "schemas", "cyclonedx-2.0")
SCHEMA_FILES = ("cyclonedx-2.0-bundled.schema.json", "cryptography-defs.schema.json",
                "behavior-taxonomy.schema.json", "spdx.schema.json")
# Its exit status for a refused input; its stderr then starts with this.
SCANNER_REFUSED = 2
INPUT_PREFIX = "INPUT: "
# cdx17_to_20.py's exit status for a 1.x document without metadata.component.
CONVERT_NO_SUBJECT = 1

# The exit statuses each tool documents as its answer about the document: a
# verdict, or, for the converters, a refusal. Anything else, an uncaught
# exception, a signal or the step timeout is not an evaluation.
VERDICTS = {
    CONVERT: {0},                     # converted
    SCANNER: {0, 1, 4},               # the validator's: conforms, does not, refused
    VALIDATE: {0, 1, 4},              # conforms, does not conform, refused
    EVALUATE: {0},                    # evaluated
}
REFUSALS = {CONVERT: {CONVERT_NO_SUBJECT}, SCANNER: {SCANNER_REFUSED}}

# The result type of a run that reached the tools.
EVALUATED = "evaluated"            # every step ended with one of its tool's verdicts
INPUT_REJECTED = "input_rejected"    # a converter refused the input, as it documents
TOOL_ERROR = "tool_error"          # a tool ended with an uncaught exception, an
                                   # undocumented exit status or a signal
LIMIT = "limit"                    # the step timeout, or the CPU, memory or file
                                   # size limit, stopped a tool
INFRA_FAILURE = "infra_failure"  # the service could not run a step: the sandbox
                                   # did not start it, space ran out, or the
                                   # service was stopping
RESULTS = (EVALUATED, INPUT_REJECTED, TOOL_ERROR, LIMIT, INFRA_FAILURE)

MAX_STREAM = 8 * 1024 * 1024
CPU_SECONDS = 120
LIMITS = ["--cpu=%d" % CPU_SECONDS, "--as=2147483648", "--fsize=268435456", "--nofile=64"]
UNSHARE = ["--user", "--map-root-user", "--net"]
CONFINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "confine.py")
# Below ABI 3, Landlock cannot deny truncate(2), so a tool could empty a file
# it may not open, such as the users file.
MIN_LANDLOCK_ABI = 3

# In a tool's argv, the place of the status pipe's file descriptor;
# run_child() makes the pipe and puts its number there.
STATUS_FD = "{status-fd}"
STATUS_MAX = 256

# How each tool is run, inside the sandbox: as `python <tool> <args>` would
# run it (runpy.run_path with __name__ "__main__" and argv[0] the tool's
# path), after writing "S" on the status pipe. An uncaught exception is
# printed as Python prints it, from the tool's own frames, and the exit
# status is 1, as Python's; before that, "X" and the exception's type name
# (or "N" for an OSError that ran out of space) are written on the pipe.
# argv: the pipe's file descriptor, the tool, its arguments.
RUN_TOOL = r"""
import errno, os, runpy, sys, traceback
fd, tool = int(sys.argv[1]), sys.argv[2]
sys.argv = sys.argv[2:]
def tell(b):
    try:
        os.write(fd, b)
    except OSError:
        pass
tell(b"S")
try:
    runpy.run_path(tool, run_name="__main__")
except SystemExit:
    raise
except BaseException as e:
    full = isinstance(e, OSError) and e.errno in (errno.ENOSPC, errno.EDQUOT)
    tell(b"N" if full else b"X" + type(e).__name__.encode("ascii", "replace")[:64])
    tb = e.__traceback__
    while tb is not None and tb.tb_frame.f_code.co_filename != tool:
        tb = tb.tb_next
    traceback.print_exception(type(e), e, tb)
    sys.exit(1)
"""

# Run in the child at start-up, in the network namespace alone: list the
# network interfaces it sees and try to connect to the loopback address.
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

# Run at start-up, unconfined, by the interpreter that runs the tools, once it
# has imported the modules they import: its executable, its standard library,
# and the files it maps (shared libraries, locale data).
MAPS_PROBE = r"""
import json, os, sys
import contextlib, copy, datetime, glob, hashlib, io, re, runpy, traceback, uuid
files = set()
with open("/proc/self/maps", encoding="utf-8") as fh:
    for line in fh:
        parts = line.rstrip("\n").split(None, 5)
        if len(parts) == 6 and parts[5].startswith("/") and not parts[5].endswith(" (deleted)"):
            files.add(parts[5])
print(json.dumps({"executable": os.path.realpath(sys.executable),
                  "stdlib": os.path.dirname(os.path.realpath(os.__file__)),
                  "mapped": sorted(files)}))
"""

# Run at start-up through the whole sandbox, from a run directory of its own:
# what it can read and write, and what it cannot reach. argv[1] names the
# paths and the server's process id.
CONFINE_PROBE = r"""
import errno, json, os, socket, sys
spec = json.loads(sys.argv[1])
def name(e):
    return errno.errorcode.get(e.errno, str(e.errno))
out = {"read": {}, "denied": {}}
for path in spec["read"]:
    try:
        with open(path, "rb") as fh:
            fh.read(1)
        out["read"][path] = "ok"
    except OSError as e:
        out["read"][path] = name(e)
for path in spec["deny"]:
    try:
        if os.path.isdir(path):
            os.listdir(path)
        else:
            with open(path, "rb") as fh:
                fh.read(1)
        out["denied"][path] = "reached"
    except OSError as e:
        out["denied"][path] = name(e)
try:
    with open("probe.txt", "w") as fh:
        fh.write("x")
    os.rename("probe.txt", "probe2.txt")
    with open("probe2.txt") as fh:
        fh.read()
    os.unlink("probe2.txt")
    out["write"] = "ok"
except OSError as e:
    out["write"] = name(e)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(("127.0.0.1", 9))
    out["connect"] = "connected"
except OSError as e:
    out["connect"] = name(e)
finally:
    s.close()
try:
    os.kill(spec["pid"], 0)
    out["signal"] = "sent"
except OSError as e:
    out["signal"] = name(e)
print(json.dumps(out))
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
        # The kernel resolves the converter's "../.." from where its directory
        # really is, and so does realpath.
        self.schema_dir = os.path.realpath(os.path.join(self.dir, SCHEMA_DIR))
        missing = [f for f in SCHEMA_FILES if not os.path.isfile(os.path.join(self.schema_dir, f))]
        if missing:
            raise SystemExit("the CycloneDX 2.0 schema that %s reads is not in %s: %s"
                             % (SCANNER, self.schema_dir, ", ".join(missing)))
        self.commit = commit or read_commit(self.dir) or "unknown"
        files = list(REQUIRED) + [os.path.join(SCHEMA_DIR, f) for f in SCHEMA_FILES]
        digest = hashlib.sha256()
        for f in sorted(files):
            with open(os.path.join(self.dir, f), "rb") as fh:
                digest.update(f.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
        self.files_sha256 = digest.hexdigest()
        self.files = sorted(files)

    @property
    def read_only(self):
        """What the tools may read besides the Python install: the tools'
        directory and the schema the converter reads."""
        return [self.dir, self.schema_dir]

    def path(self, name):
        return os.path.join(self.dir, name)


def _within(path, tree):
    return path == tree or path.startswith(tree.rstrip(os.sep) + os.sep)


def interpreter_trees():
    """What the tools' interpreter reads and runs: its executable (a file
    rule), the directory of its standard library (where os.py is), and the
    directories of the shared objects and locale data it maps once it has
    imported what the tools import. Paths are resolved; a directory inside
    another one in the list is dropped."""
    proc = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", "-c", MAPS_PROBE],
                          capture_output=True, timeout=20, stdin=subprocess.DEVNULL,
                          env=_child_env(tempfile.gettempdir()), check=True)
    seen = json.loads(proc.stdout)
    executable = seen["executable"]
    dirs = {seen["stdlib"]}
    for f in seen["mapped"]:
        real = os.path.realpath(f)
        if real != executable and os.path.exists(real):
            dirs.add(os.path.dirname(real))
    kept = sorted(d for d in dirs if not any(o != d and _within(d, o) for o in dirs))
    return [executable] + kept


def _probe_network(limits):
    """The unshare prefix and what it gives, or (None, why not)."""
    unshare = shutil.which("unshare")
    if not unshare:
        return None, "unshare is not installed"
    prefix = limits + [unshare] + UNSHARE
    try:
        proc = subprocess.run(prefix + [sys.executable, "-I", "-B", "-c", PROBE],
                              capture_output=True, timeout=20, stdin=subprocess.DEVNULL,
                              env=_child_env(tempfile.gettempdir()))
        seen = json.loads(proc.stdout) if proc.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        seen = None
    if seen == {"interfaces": ["lo"], "connect": "ENETUNREACH"}:
        return prefix, ("unshare --user --map-root-user --net: the child sees one loopback "
                        "interface, down; a connection to 127.0.0.1 fails (ENETUNREACH)")
    return None, "unshare is present but did not give an isolated network namespace"


def _denies(abi):
    out = ["opening, running, writing, linking or renaming anything outside these paths, "
           "the users file, the history, the service's code and other runs' directories "
           "among them",
           "ptrace, and the /proc files, of processes outside the sandbox"]
    if abi >= 4:
        out.append("TCP bind and connect (ABI 4)")
    if abi >= 6:
        out.append("connecting to an abstract UNIX socket, and sending a signal, outside the "
                   "sandbox (ABI 6)")
    if abi >= 9:
        out.append("connecting to a pathname UNIX socket made outside the sandbox (ABI 9)")
    if abi >= 10:
        out.append("UDP bind, connect and send (ABI 10)")
    return out


def _not_covered(abi):
    out = ["reading the metadata (stat) of a path outside these, if the tool knows the path"]
    if abi < 9:
        out.append("connecting to an existing pathname UNIX socket (Landlock ABI 9)")
    if abi < 6:
        out.append("signals (Landlock ABI 6); the network namespace still separates abstract "
                   "UNIX sockets")
    if abi < 4:
        out.append("TCP (Landlock ABI 4); the network namespace still applies")
    return out


def _probe_landlock(prefix, net_ok, read_only, protect, tmp_root):
    """The confine.py arguments and what was found, or (None, why not)."""
    try:
        abi = confine.abi()
    except confine.Error as exc:
        return None, {"ok": False, "detail": "Landlock: %s" % exc}
    if abi < MIN_LANDLOCK_ABI:
        return None, {"ok": False, "abi": abi,
                      "detail": "Landlock ABI %d: below %d it cannot deny truncate(2), so a "
                                "tool could empty the users file" % (abi, MIN_LANDLOCK_ABI)}
    try:
        trees = interpreter_trees() + [os.path.realpath(p) for p in read_only]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return None, {"ok": False, "abi": abi,
                      "detail": "Landlock: what the interpreter reads could not be found"}
    root = os.path.realpath(tmp_root or tempfile.gettempdir())
    for path in list(protect) + [root]:
        for tree in trees:
            if _within(os.path.realpath(path), tree):
                return None, {"ok": False, "abi": abi,
                              "detail": "Landlock: %s is inside %s, which the tools may read"
                                        % (path, tree)}
    argv = [sys.executable, "-I", "-B", CONFINE]
    for tree in trees:
        argv += ["--ro", tree]
    problem = _check_landlock(prefix if net_ok else [], argv, abi, net_ok, read_only, protect,
                              root)
    if problem:
        return None, {"ok": False, "abi": abi, "detail": problem}
    denied = ", ".join(_denies(abi)[2:]) or "nothing more"
    return argv, {"ok": True, "abi": abi, "readOnly": trees,
                  "readWrite": "the run's own temporary directory",
                  "denies": _denies(abi), "notCovered": _not_covered(abi),
                  "detail": "Landlock ABI %d: the tools can read only the Python install, "
                            "the pinned tools and the schema they read, and write only in their "
                            "own run directory; also denied: %s" % (abi, denied)}


def _check_landlock(prefix, argv, abi, net_ok, read_only, protect, root):
    """Run the probe through prefix and confine.py, and say what is wrong
    with what it saw, or None when it saw what it must."""
    try:
        seen, why = _run_landlock_probe(prefix, argv, read_only, protect, root)
    except OSError as exc:
        seen, why = None, ": %s" % exc.strerror
    if not isinstance(seen, dict):
        return "Landlock ABI %d: the probe through confine.py did not run%s" % (abi, why)
    wrong = []
    wrong += ["could not read %s (%s)" % (p, r) for p, r in seen.get("read", {}).items()
              if r != "ok"]
    if seen.get("write") != "ok":
        wrong.append("could not write in its run directory (%s)" % seen.get("write"))
    wrong += ["%s: %s, not EACCES" % (p, r) for p, r in seen.get("denied", {}).items()
              if r != "EACCES"]
    if abi >= 4 and seen.get("connect") != "EACCES":
        wrong.append("a TCP connect gave %s, not EACCES" % seen.get("connect"))
    elif net_ok and seen.get("connect") == "connected":
        wrong.append("a TCP connect succeeded")
    if abi >= 6 and seen.get("signal") != "EPERM":
        wrong.append("a signal to the server gave %s, not EPERM" % seen.get("signal"))
    if wrong:
        return "Landlock ABI %d is not enforced as expected: %s" % (abi, "; ".join(wrong))
    return None


def _run_landlock_probe(prefix, argv, read_only, protect, root):
    """Run CONFINE_PROBE through prefix and confine.py, from a run directory
    made for it, beside another one. Returns what it printed (or None) and the
    last line of its stderr."""
    work = tempfile.mkdtemp(prefix="probe-", dir=root)
    other = tempfile.mkdtemp(prefix="probe-", dir=root)
    try:
        sibling = os.path.join(other, "cbom.json")
        with open(sibling, "w", encoding="utf-8") as fh:
            fh.write("{}\n")
        reads = [os.path.realpath(os.__file__)]
        for d in read_only:
            files = sorted(f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f)))
            if files:
                reads.append(os.path.join(os.path.realpath(d), files[0]))
        deny = sorted({p for p in protect if os.path.exists(p)}
                      | {root, other, sibling, os.path.dirname(CONFINE),
                         "/proc/%d/cmdline" % os.getpid()})
        spec = {"read": reads, "deny": deny, "pid": os.getpid()}
        command = prefix + argv + ["--rw", work, "--", sys.executable, "-I", "-B", "-c",
                                   CONFINE_PROBE, json.dumps(spec)]
        try:
            proc = subprocess.run(command, cwd=work, capture_output=True, timeout=20,
                                  stdin=subprocess.DEVNULL, env=_child_env(work))
        except subprocess.TimeoutExpired:
            return None, ": it timed out"
        lines = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        why = (": " + lines[-1][:300]) if lines else ""
        try:
            return (json.loads(proc.stdout) if proc.returncode == 0 else None), why
        except ValueError:
            return None, why
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(other, ignore_errors=True)


class Sandbox:
    def __init__(self, mode, prefix, detail, confine=None, info=None, checked=None):
        self.mode = mode          # "confined", "none" or "unavailable"
        self.prefix = prefix      # prlimit and unshare
        self.confine = confine    # confine.py and its --ro paths
        self.detail = detail
        self.info = info or {}
        self.checked = checked    # what the start-up check was given, to repeat it

    @property
    def usable(self):
        return self.mode in ("confined", "none")

    def recheck(self):
        """Repeat the start-up check: start a child through both layers, as a
        run does, and see that it is still confined. Returns None when it is,
        or what went wrong."""
        if self.mode != "confined":
            return ("the tools run without the sandbox (CBOM_HOST_ALLOW_NO_SANDBOX=1)"
                    if self.mode == "none" else "the sandbox is not available: " + self.detail)
        if self.checked is None:
            return "this sandbox was not made by the start-up check, so it cannot be repeated"
        c = self.checked
        prefix, net_detail = _probe_network(c["limits"])
        if prefix is None:
            return net_detail
        try:
            abi = confine.abi()
        except confine.Error as exc:
            return "Landlock: %s" % exc
        if abi < MIN_LANDLOCK_ABI:
            return "Landlock ABI %d is below %d" % (abi, MIN_LANDLOCK_ABI)
        return _check_landlock(self.prefix, self.confine, abi, True, c["read_only"],
                               c["protect"], c["root"])

    def command(self, argv, work):
        """The full command line that runs argv with work as its run directory."""
        if not self.usable:
            raise RuntimeError("no usable sandbox")
        if self.confine is None:
            return self.prefix + argv
        return self.prefix + self.confine + ["--rw", work, "--"] + argv

    @classmethod
    def detect(cls, allow_none=False, read_only=(), protect=(), tmp_root=None):
        """Check both layers by running probes through them.

        read_only: directories the tools may read besides the Python install
        (Toolset.read_only: the pinned tools and the schema they read).
        protect: paths that must stay out of reach (the data directory, the
        users file); the start-up probe checks that the child cannot open
        them."""
        prlimit = shutil.which("prlimit")
        limits = [prlimit] + LIMITS if prlimit else []
        prefix, net_detail = _probe_network(limits)
        argv, landlock = _probe_landlock(prefix, prefix is not None, read_only, protect,
                                         tmp_root)
        info = {"network": {"ok": prefix is not None, "detail": net_detail},
                "landlock": landlock}
        if prefix is not None and argv is not None:
            checked = {"limits": limits, "read_only": list(read_only), "protect": list(protect),
                       "root": os.path.realpath(tmp_root or tempfile.gettempdir())}
            return cls("confined", prefix, net_detail + "; " + landlock["detail"], argv, info,
                       checked)
        why = "; ".join(d for ok, d in ((prefix is not None, net_detail),
                                        (argv is not None, landlock["detail"])) if not ok)
        if allow_none:
            return cls("none", limits, why + "; CBOM_HOST_ALLOW_NO_SANDBOX=1, so the tools run "
                       "without the sandbox: no network namespace, no Landlock (local "
                       "development only)", None, info)
        return cls("unavailable", None, why + "; runs are refused", None, info)


def _child_env(home):
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": home,
            "TMPDIR": home, "TZ": "UTC"}


def _text(raw):
    truncated = len(raw) > MAX_STREAM
    return raw[:MAX_STREAM].decode("utf-8", "replace"), truncated


class NoSpace(Exception):
    """The run's directory could not be made or written: the temporary area
    is full."""


class _Children:
    """The tools' processes now running, so that a shutdown can stop them."""

    def __init__(self):
        self.lock = threading.Lock()
        self.running = {}         # Popen -> {"stopped": bool}
        self.stopping = False

    def add(self, proc):
        with self.lock:
            mark = {"stopped": self.stopping}
            self.running[proc] = mark
        if mark["stopped"]:
            _kill(proc)
        return mark

    def remove(self, proc):
        with self.lock:
            self.running.pop(proc, None)

    def count(self):
        with self.lock:
            return len(self.running)

    def reset(self):
        """Take tools again after stop_all() (for the tests)."""
        with self.lock:
            self.stopping = False

    def stop_all(self):
        """Stop every running tool, and any started from now on. Returns how
        many were stopped."""
        with self.lock:
            self.stopping = True
            procs = list(self.running.items())
            for _proc, mark in procs:
                mark["stopped"] = True
        for proc, _mark in procs:
            _kill(proc)
        return len(procs)


def _kill(proc):
    try:
        proc.send_signal(signal.SIGKILL)
    except OSError:
        pass


CHILDREN = _Children()

_CTX = threading.local()


class CancelGroup:
    """Child processes a client-disconnect can stop."""

    def __init__(self):
        self.lock = threading.Lock()
        self.procs = set()
        self.cancelled = False

    def add(self, proc):
        with self.lock:
            if self.cancelled:
                proc.kill()
            else:
                self.procs.add(proc)

    def remove(self, proc):
        with self.lock:
            self.procs.discard(proc)

    def cancel(self):
        with self.lock:
            self.cancelled = True
            procs = list(self.procs)
        for proc in procs:
            _kill(proc)


def set_cancel_group(group):
    _CTX.group = group


def _cancel_group():
    return getattr(_CTX, "group", None)


def _read_status(fd):
    """What a tool's RUN_TOOL wrote on its status pipe: (started, exception
    type name or None, out of space)."""
    data = b""
    try:
        os.set_blocking(fd, False)
        while len(data) < STATUS_MAX:
            chunk = os.read(fd, STATUS_MAX)
            if not chunk:
                break
            data += chunk
    except (BlockingIOError, OSError):
        pass
    finally:
        os.close(fd)
    if not data.startswith(b"S"):
        return False, None, False
    rest = data[1:]
    if rest.startswith(b"N"):
        return True, "OSError", True
    if rest.startswith(b"X"):
        return True, rest[1:65].decode("ascii", "replace") or "an exception", False
    return True, None, False


def run_child(sandbox, argv, cwd, timeout):
    """Run one command in the sandbox, with cwd as its run directory. Returns
    exit status and both streams.

    When argv holds STATUS_FD (a tool run through RUN_TOOL), a pipe is made
    for it and the result also says, under keys that start with "_", whether
    the tool started, the type of an uncaught exception, whether that was
    running out of space, and whether a shutdown stopped it."""
    group = _cancel_group()
    if group is not None and group.cancelled:
        return {"exit": None, "stdout": "", "stderr": "", "timedOut": True,
                "truncated": False}
    status = None
    pass_fds = ()
    if STATUS_FD in argv:
        status, write_end = os.pipe()
        argv = [str(write_end) if a == STATUS_FD else a for a in argv]
        pass_fds = (write_end,)
    command = sandbox.command(argv, cwd)
    try:
        proc = subprocess.Popen(command, cwd=cwd, env=_child_env(cwd), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=pass_fds)
    except BaseException:
        if status is not None:
            os.close(status)
        raise
    finally:
        for fd in pass_fds:
            os.close(fd)
    mark = CHILDREN.add(proc)
    if group is not None:
        group.add(proc)
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
            code, timed_out = proc.returncode, False
        except subprocess.TimeoutExpired:
            _kill(proc)
            out, err = proc.communicate()
            code, timed_out = None, True
    finally:
        if group is not None:
            group.remove(proc)
        CHILDREN.remove(proc)
        if proc.poll() is None:
            _kill(proc)
            proc.wait()
    stdout, cut_out = _text(out)
    stderr, cut_err = _text(err)
    result = {"exit": code, "stdout": stdout, "stderr": stderr, "timedOut": timed_out,
              "truncated": cut_out or cut_err}
    if status is not None:
        started, exception, no_space = _read_status(status)
        result.update({"_started": started, "_exception": exception, "_noSpace": no_space})
    if mark["stopped"]:
        result["_stopped"] = True
    return result


def _python(toolset, tool, *args):
    return ([sys.executable, "-I", "-B", "-X", "utf8", "-c", RUN_TOOL, STATUS_FD, toolset.path(tool)]
            + list(args))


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


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def _no_space(exc):
    return isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT)


def run_pipeline(toolset, sandbox, cbom_bytes, spec_version, answers_bytes, date,
                 timeout, tmp_root=None, policy_bytes=None):
    """Run the tools on one upload and return their steps, in order.

    Without answers, a 1.x CBOM is converted with cdx17_to_20.py, and the
    validator and the policy evaluator read the 2.0 document. With answers,
    scanner_to_profile.py reads the CBOM as uploaded (it converts 1.x itself,
    and its output points to the uploaded document by SHA-256) and the
    answers, and the validator and the evaluator read the document it writes.
    The run stops after cdx17_to_20.py if it does not exit 0, after
    scanner_to_profile.py if it exits neither 0 nor 1, and after any step
    that does not end with one of its tool's documented statuses (an
    uncaught exception, a signal, the step timeout): such a run is not an
    evaluation, and the steps after it would only use the time.

    policy_bytes, already checked (policies.py), takes the place of the
    working group's example policy; the pinned classification set is put
    beside it, where the evaluator looks for the set a policy names.

    The uploaded CBOM, answers and policy are written only to a temporary directory,
    which is removed before this function returns. Raises NoSpace when that
    directory cannot be made or written."""
    steps = []
    try:
        work = tempfile.mkdtemp(prefix="run-", dir=tmp_root or None)
    except OSError as exc:
        if _no_space(exc):
            raise NoSpace() from None
        raise
    try:  # mkdtemp makes the directory readable by this user only
        try:
            _write(os.path.join(work, "cbom.json"), cbom_bytes)
            if answers_bytes is not None:
                _write(os.path.join(work, "answers.json"), answers_bytes)
            if policy_bytes is not None:
                _write(os.path.join(work, "policy.json"), policy_bytes)
                shutil.copyfile(toolset.path(CLASSIFICATION), os.path.join(work, os.path.basename(CLASSIFICATION)))
        except OSError as exc:
            if _no_space(exc):
                raise NoSpace() from None
            raise
        doc = "cbom.json"
        profile = toolset.path(PROFILE)
        policy = toolset.path(POLICY) if policy_bytes is None else "policy.json"

        def step(tool, args, output_file=None, output_on=(0,)):
            result = run_child(sandbox, _python(toolset, tool, *args), work, timeout)
            entry = {"tool": tool, "args": list(args), **result}
            if output_file and result["exit"] in output_on:
                path = os.path.join(work, output_file)
                if os.path.isfile(path) and os.path.getsize(path) <= MAX_STREAM:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        entry["outputFile"] = {"name": output_file, "text": fh.read()}
            steps.append(entry)
            return step_outcome(entry)[0] == "verdict"

        if answers_bytes is not None:
            # Its exit status is the validator's (0 conforms, 1 does not), or
            # 2 for a refused input, 3 and 4 as the validator's.
            ok = step(SCANNER, ["cbom.json", "answers.json", "cbom-profile.json",
                                "--profile", profile], "cbom-profile.json", output_on=(0, 1))
            if not ok or steps[-1]["exit"] not in (0, 1):
                return steps
            doc = "cbom-profile.json"
        elif spec_version.startswith("1."):
            ok = step(CONVERT, ["cbom.json", "cbom-2.0.json"], "cbom-2.0.json")
            if not ok or steps[-1]["exit"] != 0:
                return steps
            doc = "cbom-2.0.json"

        for tool, args in ((VALIDATE, [doc, profile, "--as-of", date]),
                           (VALIDATE, [doc, profile, "--as-of", date, "--json"]),
                           (EVALUATE, [policy, doc, "--date", date])):
            if not step(tool, args):
                break
        return steps
    finally:
        shutil.rmtree(work, ignore_errors=True)


SIGNAL_LIMITS = {signal.SIGXCPU: "cpu", signal.SIGXFSZ: "file-size", signal.SIGKILL: "killed"}
LIMIT_TEXT = {
    "step-timeout": "was stopped after the step timeout of {timeout} s",
    "cpu": "ran out of its CPU time limit (%d s)" % CPU_SECONDS,
    "memory": "ran out of memory (MemoryError)",
    "file-size": "reached its file size limit",
    "killed": "was killed with SIGKILL, most likely for using too much memory",
}


def _last_line(text):
    lines = text.rstrip().splitlines()
    return lines[-1].strip() if lines else ""


def step_outcome(step):
    """What one step's end means: (kind, detail), kind one of "verdict",
    "refused" (the converter's documented refusal), TOOL_ERROR, LIMIT and
    INFRA_FAILURE. detail is a short reason, or the limit's name for LIMIT.

    Only the exit status, the status pipe and, where a converter documents
    it, the start of its stderr are read: text a tool prints (which can
    quote the input) never turns a verdict into anything else."""
    tool = step["tool"]
    if step.get("_stopped"):
        return INFRA_FAILURE, "the service was stopping and stopped it"
    if step.get("_started") is False:
        return INFRA_FAILURE, "the sandbox could not start it"
    if step.get("timedOut"):
        return LIMIT, "step-timeout"
    code = step.get("exit")
    if not isinstance(code, int):
        return TOOL_ERROR, "it gave no exit status"
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = "signal %d" % -code
        if -code in SIGNAL_LIMITS:
            return LIMIT, SIGNAL_LIMITS[-code]
        return TOOL_ERROR, "it was ended by %s" % name
    if step.get("_noSpace"):
        return INFRA_FAILURE, "it ran out of space in its run directory"
    exception = step.get("_exception")
    if exception == "MemoryError":
        return LIMIT, "memory"
    if exception:
        return TOOL_ERROR, "it ended with an uncaught %s (exit %d)" % (exception, code)
    stderr = step.get("stderr") or ""
    if code in REFUSALS.get(tool, ()):
        if tool == SCANNER:
            # Its exit 2 is a refused input (stderr starts "INPUT: "), or an
            # output it could not write or check, or an error it caught.
            if stderr.startswith(INPUT_PREFIX):
                return "refused", "it refused the input"
            if stderr.startswith("cannot write output:") and (
                    "[Errno %d]" % errno.ENOSPC in stderr or "[Errno %d]" % errno.EDQUOT in stderr):
                return INFRA_FAILURE, "it ran out of space in its run directory"
            if _last_line(stderr) == "MemoryError":
                return LIMIT, "memory"
            return TOOL_ERROR, "it exited %d without refusing the input" % code
        return "refused", "it refused the input"
    if code in VERDICTS.get(tool, ()):
        return "verdict", ""
    return TOOL_ERROR, "it exited %d, which is not one of its documented statuses" % code


class Outcome:
    """A run's result type, and the step that decided it."""

    def __init__(self, result, step=None, reason="", limit=None):
        self.result = result
        self.step = step          # the deciding step, or None for an evaluation
        self.reason = reason
        self.limit = limit        # the limit's name, for LIMIT

    def message(self, timeout):
        if self.result == EVALUATED:
            return ""
        tool = self.step["tool"]
        if self.result == LIMIT:
            return "%s %s; the run is not counted as an evaluation" % (
                tool, LIMIT_TEXT.get(self.limit, self.limit).format(timeout=timeout))
        if self.result == INPUT_REJECTED:
            return self.step["stderr"]
        return "%s: %s; the run is not counted as an evaluation" % (tool, self.reason)


def classify(steps):
    """The result type of a run, from its steps: the first step that does not
    end with one of its tool's verdicts decides it."""
    if not steps:
        return Outcome(INFRA_FAILURE, {"tool": "the pipeline"}, "no tool ran")
    for s in steps:
        kind, detail = step_outcome(s)
        if kind == "verdict":
            continue
        if kind == "refused":
            return Outcome(INPUT_REJECTED, s, detail)
        if kind == LIMIT:
            return Outcome(LIMIT, s, LIMIT_TEXT.get(detail, detail), limit=detail)
        return Outcome(kind, s, detail)
    return Outcome(EVALUATED)


def public_steps(steps):
    """The steps as returned to the user: without the server's own keys."""
    return [{k: v for k, v in s.items() if not k.startswith("_")} for s in steps]


def refused_input(steps):
    """The converter's message when it refused its input (exit 2, stderr
    starting "INPUT: "), as it printed it; otherwise None."""
    if not steps:
        return None
    last = steps[-1]
    if (last["tool"] == SCANNER and last["exit"] == SCANNER_REFUSED
            and last["stderr"].startswith(INPUT_PREFIX)):
        return last["stderr"]
    return None


def history_steps(steps):
    """What the history keeps of each step: the tool, its exit status (and
    whether the step timeout stopped it), and the counts read from its JSON
    output (failed rows by level for the validator, the result's own summary
    for the policy evaluator)."""
    out = []
    for s in steps:
        json_report = "--json" in s.get("args", [])
        if s["tool"] == VALIDATE and not json_report and steps.index(s) < len(steps) - 1:
            continue  # the same run as the --json one, printed as text
        entry = {"tool": s["tool"], "exit": s["exit"]}
        if s.get("timedOut"):
            entry["timedOut"] = True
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
