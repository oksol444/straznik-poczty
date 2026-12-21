"""Skrzynka IMAP albo folder lokalny. Maile są tylko przenoszone lub oznaczane, nigdy usuwane."""

import base64
import imaplib
import re
import shutil
from pathlib import Path

# nazwy folderów IMAP (zmodyfikowane UTF-7)


def imap_utf7_encode(s: str) -> str:
    out, buf = [], []

    def flush():
        if buf:
            b = "".join(buf).encode("utf-16-be")
            out.append("&" + base64.b64encode(b).decode().rstrip("=").replace("/", ",") + "-")
            buf.clear()
    for c in s:
        if 0x20 <= ord(c) <= 0x7E:
            flush()
            out.append("&-" if c == "&" else c)
        else:
            buf.append(c)
    flush()
    return "".join(out)


def imap_utf7_decode(s: str) -> str:
    def dec(m):
        x = m.group(1)
        if not x:
            return "&"
        x = x.replace(",", "/")
        return base64.b64decode(x + "=" * (-len(x) % 4)).decode("utf-16-be")
    return re.sub(r"&([^-]*)-", dec, s)


def _q(name: str) -> str:
    return '"' + imap_utf7_encode(name).replace("\\", "\\\\").replace('"', '\\"') + '"'


# IMAP


class ImapMailbox:
    LIST_RE = re.compile(rb'\((?P<flags>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)')

    def __init__(self, host: str, port: int, user: str, password: str, gmail: bool = False):
        self.host, self.port, self.user, self.gmail = host, port, user, gmail
        self.conn = imaplib.IMAP4_SSL(host, port)
        self.conn.login(user, password)
        self.caps = {c.decode().upper() if isinstance(c, bytes) else str(c).upper() for c in self.conn.capabilities}
        self._selected = None

    def close(self):
        try:
            self.conn.logout()
        except Exception:
            pass

    def folders(self) -> dict:
        """{nazwa: atrybuty}, np. \\Junk."""
        typ, data = self.conn.list()
        out = {}
        for line in data or []:
            if not line:
                continue
            m = self.LIST_RE.match(line if isinstance(line, bytes) else line.encode())
            if not m:
                continue
            name = m.group("name").decode().strip()
            if name.startswith('"') and name.endswith('"'):
                name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            out[imap_utf7_decode(name)] = set(m.group("flags").decode().split())
        return out

    def find_spam_folder(self) -> str:
        fl = self.folders()
        for name, attrs in fl.items():
            if "\\Junk" in attrs:
                return name
        for cand in ("[Gmail]/Spam", "Spam", "Junk", "Bulk", "SPAM", "Junk E-mail", "Wiadomości-śmieci"):
            if cand in fl:
                return cand
        raise RuntimeError("Nie znaleziono folderu spam - ustaw 'spam_folder' w konfiguracji")

    def ensure_folder(self, name: str):
        if name not in self.folders():
            typ, data = self.conn.create(_q(name))
            if typ != "OK":
                raise RuntimeError(f"Nie udało się utworzyć folderu {name}: {data}")

    def _select(self, folder: str) -> int:
        typ, data = self.conn.select(_q(folder))
        if typ != "OK":
            raise RuntimeError(f"Nie można otworzyć folderu {folder}: {data}")
        self._selected = folder
        resp = self.conn.response("UIDVALIDITY")[1]
        return int(resp[0]) if resp and resp[0] else 0

    def uidvalidity(self, folder: str) -> int:
        return self._select(folder)

    def max_uid(self, folder: str) -> int:
        self._select(folder)
        typ, data = self.conn.uid("SEARCH", None, "ALL")
        uids = [int(u) for u in (data[0] or b"").split()]
        return max(uids, default=0)

    def uids_after(self, folder: str, last_uid: int) -> list:
        self._select(folder)
        typ, data = self.conn.uid("SEARCH", None, "UID", f"{last_uid + 1}:*")
        return sorted(int(u) for u in (data[0] or b"").split() if int(u) > last_uid)

    def all_uids(self, folder: str) -> list:
        self._select(folder)
        typ, data = self.conn.uid("SEARCH", None, "ALL")
        return sorted(int(u) for u in (data[0] or b"").split())

    def fetch(self, folder: str, uid: int, headers_only: bool = False) -> bytes:
        if self._selected != folder:
            self._select(folder)
        part = "BODY.PEEK[HEADER]" if headers_only else "BODY.PEEK[]"
        typ, data = self.conn.uid("FETCH", str(uid), f"({part})")
        for item in data or []:
            if isinstance(item, tuple) and len(item) == 2:
                return item[1]
        return b""

    def move(self, folder: str, uid: int, target: str):
        if self._selected != folder:
            self._select(folder)
        if "MOVE" in self.caps:
            typ, data = self.conn.uid("MOVE", str(uid), _q(target))
        else:  # serwery bez MOVE
            typ, data = self.conn.uid("COPY", str(uid), _q(target))
            if typ == "OK":
                self.conn.uid("STORE", str(uid), "+FLAGS", "(\\Deleted)")
                if "UIDPLUS" in self.caps:
                    self.conn.uid("EXPUNGE", str(uid))
                else:
                    self.conn.expunge()
        if typ != "OK":
            raise RuntimeError(f"Nie udało się przenieść UID {uid} do {target}: {data}")

    def mark_warning(self, folder: str, uid: int, label: str):
        if self._selected != folder:
            self._select(folder)
        if self.gmail:  # etykieta Gmaila
            self.conn.uid("STORE", str(uid), "+X-GM-LABELS", f"({_q(label)})")
        else:  # flaga w innych pocztach
            self.conn.uid("STORE", str(uid), "+FLAGS", "(\\Flagged)")

    def unmark_warning(self, folder: str, uid: int, label: str):
        if self._selected != folder:
            self._select(folder)
        if self.gmail:
            self.conn.uid("STORE", str(uid), "-X-GM-LABELS", f"({_q(label)})")
        else:
            self.conn.uid("STORE", str(uid), "-FLAGS", "(\\Flagged)")

    def find_by_message_id(self, folder: str, message_id: str):
        if not message_id:
            return None
        self._select(folder)
        typ, data = self.conn.uid("SEARCH", None, "HEADER", "Message-ID", f'"{message_id}"')
        uids = [int(u) for u in (data[0] or b"").split()] if typ == "OK" else []
        return uids[-1] if uids else None


# folder lokalny


class LocalMailbox:
    """Skrzynka jako katalogi <root>/<folder>/<uid>.eml."""

    def __init__(self, root: Path, gmail: bool = False):
        self.root, self.gmail = Path(root), gmail
        self.root.mkdir(parents=True, exist_ok=True)
        self.warnings = set()

    def close(self):
        pass

    def _dir(self, folder):
        d = self.root / folder.replace("/", "_")
        d.mkdir(parents=True, exist_ok=True)
        return d

    def folders(self):
        return {p.name: set() for p in self.root.iterdir() if p.is_dir()}

    def find_spam_folder(self):
        self._dir("Spam")
        return "Spam"

    def ensure_folder(self, name):
        self._dir(name)

    def uidvalidity(self, folder):
        return 1

    def all_uids(self, folder):
        return sorted(int(p.stem) for p in self._dir(folder).glob("*.eml"))

    def max_uid(self, folder):
        return max(self.all_uids(folder), default=0)

    def uids_after(self, folder, last_uid):
        return [u for u in self.all_uids(folder) if u > last_uid]

    def fetch(self, folder, uid, headers_only=False):
        data = (self._dir(folder) / f"{uid}.eml").read_bytes()
        return data.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0] if headers_only else data

    def _next_uid(self):
        return max([int(p.stem) for p in self.root.rglob("*.eml")], default=0) + 1

    def move(self, folder, uid, target):
        new = self._next_uid()
        shutil.move(str(self._dir(folder) / f"{uid}.eml"), str(self._dir(target) / f"{new}.eml"))
        if (folder, uid) in self.warnings:
            self.warnings.discard((folder, uid)); self.warnings.add((target, new))

    def mark_warning(self, folder, uid, label):
        self.warnings.add((folder, uid))

    def unmark_warning(self, folder, uid, label):
        self.warnings.discard((folder, uid))

    def find_by_message_id(self, folder, message_id):
        if not message_id:
            return None
        for uid in self.all_uids(folder):
            if message_id.encode() in self.fetch(folder, uid, headers_only=True):
                return uid
        return None
