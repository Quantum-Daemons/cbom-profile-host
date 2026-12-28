"""Daily backup and restore of the data directory (stage 1; no external sends).

backup <data_dir> <archive.tar.gz> writes users, history, accounts, ledger,
tokens, products, idempotency and contact files to a tar.gz archive and prints
its SHA-256. restore <archive.tar.gz> <empty_or_new_dir> extracts into a new
volume and prints what was restored. Only regular files and directories whose
names stay inside the target are accepted. Run restore against a new volume,
not over a live data directory.
"""

import hashlib
import os
import shutil
import sys
import tarfile
import tempfile

KEEP = ("users.json", "accounts.json", "history", "ledger", "products", "idempotency", "contact", "fastspring-products.json")


def backup(data_dir, archive_path):
    if not os.path.isdir(data_dir):
        raise SystemExit("data directory not found: %s" % data_dir)
    archive_path = os.path.abspath(archive_path)
    parent = os.path.dirname(archive_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".backup-", suffix=".tar.gz")
    os.close(fd)
    try:
        with tarfile.open(tmp, "w:gz") as tar:
            for name in KEEP:
                path = os.path.join(data_dir, name)
                if os.path.exists(path):
                    tar.add(path, arcname=name, recursive=True)
        digest = hashlib.sha256()
        with open(tmp, "rb") as fh:
            for block in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(block)
        os.replace(tmp, archive_path)
        os.chmod(archive_path, 0o600)
        return digest.hexdigest()
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def restore(archive_path, target_dir):
    target_dir = os.path.abspath(target_dir)
    if os.path.exists(target_dir) and os.listdir(target_dir):
        raise SystemExit("restore target must be new or empty: %s" % target_dir)
    os.makedirs(target_dir, mode=0o700, exist_ok=True)
    restored = []
    with tarfile.open(archive_path, "r:gz") as tar:
        members = tar.getmembers()
        for member in members:
            if member.name.startswith("/") or ".." in member.name.split("/"):
                raise SystemExit("archive member escapes the target: %s" % member.name)
            if not (member.isfile() or member.isdir()):
                raise SystemExit("archive member is not a file or directory: %s" % member.name)
        for member in members:
            path = os.path.join(target_dir, member.name)
            if member.isdir():
                os.makedirs(path, mode=0o700, exist_ok=True)
            else:
                parent = os.path.dirname(path)
                os.makedirs(parent, mode=0o700, exist_ok=True)
                src = tar.extractfile(member)
                with src, open(path, "wb") as fh:
                    shutil.copyfileobj(src, fh)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(path, 0o600)
            restored.append(member.name)
    return sorted(restored)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 3 and argv[0] == "backup":
        digest = backup(argv[1], argv[2])
        print(digest)
        return 0
    if len(argv) == 3 and argv[0] == "restore":
        restored = restore(argv[1], argv[2])
        print("restored %d entries: %s" % (len(restored), ", ".join(restored[:12])))
        return 0
    print("usage: backup <data_dir> <archive.tar.gz> | restore <archive.tar.gz> <new_dir>",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
