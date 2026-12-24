"""Customer-named products, owned by one account. Names are customer data."""

import datetime
import json
import os
import secrets
import tempfile
import threading

from .users import NAME_RE

FORMAT = "cbom-profile-host.products"


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _name(value):
    if (not isinstance(value, str) or not value.strip() or len(value.strip()) > 100
            or any(ord(c) < 32 for c in value.strip())):
        raise ValueError("product name must be 1 to 100 characters of printable text")
    return value.strip()


class Products:
    def __init__(self, data_dir):
        self.dir = os.path.join(data_dir, "products")
        self.path = os.path.join(self.dir, "products.json")
        self.lock = threading.Lock()

    def _read(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return {}
        if data.get("format") != FORMAT:
            raise ValueError("%s is not a products file" % self.path)
        return dict(data.get("products", {}))

    def _write(self, data):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".products-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"format": FORMAT, "products": data}, fh, indent=1, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    @staticmethod
    def _check(account):
        if not isinstance(account, str) or not NAME_RE.match(account):
            raise ValueError("not a user name")

    def create(self, account, name):
        self._check(account)
        clean = _name(name)
        pid = secrets.token_hex(8)
        rec = {"id": pid, "name": clean, "created": _now()}
        with self.lock:
            data = self._read()
            data.setdefault(account, []).append(rec)
            self._write(data)
        return rec

    def list(self, account):
        self._check(account)
        with self.lock:
            return [dict(p) for p in self._read().get(account, [])]

    def get(self, account, pid):
        self._check(account)
        with self.lock:
            for item in self._read().get(account, []):
                if item.get("id") == pid:
                    return dict(item)
        return None

    def delete(self, account, pid):
        self._check(account)
        with self.lock:
            data = self._read()
            items = data.get(account, [])
            kept = [p for p in items if p.get("id") != pid]
            if len(kept) == len(items):
                return False
            data[account] = kept
            self._write(data)
            return True

    def delete_account(self, account):
        self._check(account)
        with self.lock:
            data = self._read()
            if account in data:
                del data[account]
                self._write(data)
