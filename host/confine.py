"""Confine this process with Landlock, then replace it with a command.

    python -I -B confine.py [--ro PATH]... [--rw PATH]... -- COMMAND [ARG]...
    python -I -B confine.py --describe

Each pkic/cbom tool is started through this file, inside the network
namespace that `unshare` made. It asks the kernel for its Landlock ABI
version and builds a ruleset that handles every access right that version
knows (include/uapi/linux/landlock.h):

- file system: every right of the ABI; a --ro path may then be read and,
  for a file, executed; a --rw directory may be read, and files and
  directories in it made, written, truncated and removed. Nothing else in the
  file system can be opened, written, run, linked or renamed into.
- TCP (ABI 4) and UDP (ABI 10): bind and connect are handled, with no rule,
  so they are all denied.
- scopes (ABI 6): connecting to an abstract UNIX socket, or sending a signal,
  outside this Landlock domain is denied.

It then sets no_new_privs, calls landlock_restrict_self() and executes the
command, which keeps the restriction, as do its children. If any step fails
it prints the reason, exits 125 and does not run the command: there is no
fallback to running it unconfined.

--describe prints, as JSON, the ABI and the rights a ruleset would handle
here, or the reason there is no Landlock.

It runs as a script in the child, so it uses the standard library only
(ctypes for the three system calls) and imports nothing else from this
package. The system call numbers are those of every Linux architecture
except alpha.
"""

import ctypes
import errno
import json
import os
import stat
import sys

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38

# File system rights (LANDLOCK_ACCESS_FS_*), with the ABI that added them.
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13            # ABI 2
FS_TRUNCATE = 1 << 14         # ABI 3
FS_IOCTL_DEV = 1 << 15        # ABI 5
FS_RESOLVE_UNIX = 1 << 16     # ABI 9
# Network rights (LANDLOCK_ACCESS_NET_*).
NET_BIND_TCP = 1 << 0         # ABI 4
NET_CONNECT_TCP = 1 << 1      # ABI 4
NET_BIND_UDP = 1 << 2         # ABI 10
NET_CONNECT_SEND_UDP = 1 << 3  # ABI 10
# Scopes (LANDLOCK_SCOPE_*).
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0  # ABI 6
SCOPE_SIGNAL = 1 << 1                # ABI 6

FS_BY_ABI = ((1, (1 << 13) - 1), (2, FS_REFER), (3, FS_TRUNCATE), (5, FS_IOCTL_DEV),
             (9, FS_RESOLVE_UNIX))
NET_BY_ABI = ((4, NET_BIND_TCP | NET_CONNECT_TCP), (10, NET_BIND_UDP | NET_CONNECT_SEND_UDP))
SCOPE_BY_ABI = ((6, SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL),)

# The rights that apply to a file (the others apply to a directory's content).
FILE_RIGHTS = (FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV
               | FS_RESOLVE_UNIX)
READ_EXECUTE = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
READ_WRITE = (FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_TRUNCATE | FS_MAKE_REG
              | FS_MAKE_DIR | FS_REMOVE_FILE | FS_REMOVE_DIR)


class Error(Exception):
    pass


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _attr_size(abi):
    """The size of struct landlock_ruleset_attr this ABI knows: 8 bytes up to
    ABI 3, then the network field (ABI 4), then the scopes (ABI 6)."""
    if abi >= 6:
        return 24
    return 16 if abi >= 4 else 8


_libc = None


def _syscall(*args):
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
        _libc.prctl.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = _libc.syscall(*args)
    return result, ctypes.get_errno()


def abi():
    """The kernel's Landlock ABI version. Raises Error saying why there is none."""
    version, err = _syscall(ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), None, ctypes.c_size_t(0),
                            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    if version >= 1:
        return version
    if version >= 0:
        raise Error("the kernel reported Landlock ABI %d" % version)
    if err == errno.ENOSYS:
        raise Error("this kernel has no Landlock (ENOSYS)")
    if err == errno.EOPNOTSUPP:
        raise Error("Landlock is disabled in this kernel (EOPNOTSUPP)")
    raise Error("landlock_create_ruleset failed (%s)" % errno.errorcode.get(err, err))


def handled(version):
    """The (file system, network, scope) rights handled at this ABI."""
    def pick(table):
        bits = 0
        for since, rights in table:
            if version >= since:
                bits |= rights
        return bits
    return pick(FS_BY_ABI), pick(NET_BY_ABI), pick(SCOPE_BY_ABI)


def _add_rule(ruleset_fd, path, rights):
    try:
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except OSError as exc:
        raise Error("cannot open %s (%s)" % (path, errno.errorcode.get(exc.errno, exc.errno)))
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            rights &= FILE_RIGHTS
        attr = PathBeneathAttr(rights, fd)
        result, err = _syscall(ctypes.c_long(SYS_LANDLOCK_ADD_RULE), ctypes.c_int(ruleset_fd),
                               ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(attr),
                               ctypes.c_uint32(0))
        if result != 0:
            raise Error("landlock_add_rule for %s failed (%s)"
                        % (path, errno.errorcode.get(err, err)))
    finally:
        os.close(fd)


def enforce(read_execute, read_write):
    """Restrict this thread, and what it executes, to the given paths.
    Returns the ABI version enforced. Raises Error if any step fails."""
    version = abi()
    fs, net, scoped = handled(version)
    attr = RulesetAttr(fs, net, scoped)
    ruleset_fd, err = _syscall(ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), ctypes.byref(attr),
                               ctypes.c_size_t(_attr_size(version)), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        raise Error("landlock_create_ruleset failed (%s)" % errno.errorcode.get(err, err))
    try:
        for paths, rights in ((read_execute, READ_EXECUTE), (read_write, READ_WRITE)):
            for path in paths:
                _add_rule(ruleset_fd, path, rights & fs)
        ctypes.set_errno(0)
        if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise Error("prctl(PR_SET_NO_NEW_PRIVS) failed (%s)"
                        % errno.errorcode.get(ctypes.get_errno(), ""))
        result, err = _syscall(ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
                               ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
        if result != 0:
            raise Error("landlock_restrict_self failed (%s)" % errno.errorcode.get(err, err))
    finally:
        os.close(ruleset_fd)
    return version


def describe():
    try:
        version = abi()
    except Error as exc:
        return {"error": str(exc)}
    fs, net, scoped = handled(version)
    return {"abi": version, "handledFs": fs, "handledNet": net, "scoped": scoped}


def _parse(argv):
    read_execute, read_write = [], []
    i = 0
    while i < len(argv) and argv[i] != "--":
        if argv[i] in ("--ro", "--rw") and i + 1 < len(argv) and os.path.isabs(argv[i + 1]):
            (read_execute if argv[i] == "--ro" else read_write).append(argv[i + 1])
            i += 2
        else:
            raise Error("usage: confine.py [--ro PATH]... [--rw PATH]... -- COMMAND [ARG]..., "
                        "with absolute paths")
    command = argv[i + 1:]
    if not command or not os.path.isabs(command[0]):
        raise Error("the command after -- must start with an absolute path")
    return read_execute, read_write, command


def main(argv):
    if argv == ["--describe"]:
        info = describe()
        print(json.dumps(info))
        return 1 if "error" in info else 0
    try:
        read_execute, read_write, command = _parse(argv)
        enforce(read_execute, read_write)
    except Error as exc:
        print("confine: %s; the command was not run" % exc, file=sys.stderr)
        return 125
    try:
        os.execv(command[0], command)
    except OSError as exc:
        print("confine: cannot execute %s (%s)" % (command[0], errno.errorcode.get(exc.errno, "")),
              file=sys.stderr)
        return 126


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
