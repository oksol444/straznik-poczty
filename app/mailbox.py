# Skrzynka IMAP albo folder lokalny.

import base64
import email
import imaplib
import re
import shutil
import ssl
from email import policy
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

TIMEOUT = 60  # s, także czas oczekiwania przy zatrzymaniu filtra
MAX_MAIL_BYTES = 30 * 2**20  # z większych maili pobieramy początek (Gmail i tak przyjmuje do 25 MB załączników)


class MailboxError(RuntimeError):
    # Problem całej skrzynki (połączenie, logowanie, limit), nie jednego maila.
    pass


class AuthError(MailboxError):
    pass


class QuotaError(MailboxError):
    pass


def _text(data) -> str:
    parts = []
    for x in data or []:
        if isinstance(x, tuple):
            x = x[0]
        parts.append(x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x))
    return " ".join(parts)


def _check(typ, data, what: str):
    if typ == "OK":
        return
    msg = f"{what}: {_text(data)}"
    if "OVERQUOTA" in msg.upper() or "QUOTA" in msg.upper():
        raise QuotaError(msg)
    raise RuntimeError(msg)


def tls_context() -> ssl.SSLContext:
    # Certyfikaty z magazynu Windows; certifi jako uzupełnienie, gdy jest dostępny.
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    return ctx


def _unquote(raw: bytes) -> str:
    s = raw.decode("utf-8", "replace").strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        s = re.sub(r'\\(.)', r"\1", s[1:-1])
    return s


class ImapMailbox:
    LIST_RE = re.compile(rb'\((?P<flags>[^)]*)\) (?P<delim>"(?:[^"\\]|\\.)*"|NIL) (?P<name>.*)')

    def __init__(self, host: str, port: int, user: str, password: str, gmail: bool = False):
        self.host, self.port, self.user, self.gmail = host, port, user, gmail
        self.conn = imaplib.IMAP4_SSL(host, port, ssl_context=tls_context(), timeout=TIMEOUT)
        try:
            self._login(user, password)
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error as e:
            self.close()
            raise AuthError(str(e)) from None
        self.caps = {c.decode().upper() if isinstance(c, bytes) else str(c).upper() for c in self.conn.capabilities}
        self._selected = None

    def _login(self, user: str, password: str):
        if (user + password).isascii():
            self.conn.login(user, password)
            return
        # hasło z polskimi literami: AUTHENTICATE PLAIN (UTF-8) albo LOGIN z literałem
        caps = {str(c).upper() for c in self.conn.capabilities}
        if "AUTH=PLAIN" in caps:
            cred = b"\0" + user.encode("utf-8") + b"\0" + password.encode("utf-8")
            self.conn.authenticate("PLAIN", lambda _: cred)
            return
        if not user.isascii():
            raise AuthError("Serwer nie obsługuje logowania z polskimi znakami w nazwie użytkownika")
        c = self.conn
        c.literal = password.encode("utf-8")
        typ, dat = c._simple_command("LOGIN", c._quote(user))
        if typ != "OK":
            raise c.error(_text(dat))
        c.state = "AUTH"
        c._refresh_capabilities()

    def close(self):
        try:
            self.conn.logout()
        except Exception:
            pass

    def noop(self):
        # Sprawdza połączenie przed cyklem.
        typ, data = self.conn.noop()
        if typ != "OK":
            raise MailboxError(f"Serwer nie odpowiada poprawnie: {_text(data)}")

    def folders(self) -> dict:
        # {nazwa: atrybuty}; nazwa może przyjść jako literał (krotka)
        typ, data = self.conn.list()
        out = {}
        for line in data or []:
            if not line:
                continue
            if isinstance(line, tuple):
                head, raw = line[0], line[1]
            else:
                head = raw = line if isinstance(line, bytes) else str(line).encode()
            m = self.LIST_RE.match(head)
            if not m:
                continue
            name = raw.decode("utf-8", "replace") if isinstance(line, tuple) else _unquote(m.group("name"))
            try:
                name = imap_utf7_decode(name)
            except Exception:
                pass
            out[name] = set(m.group("flags").decode("utf-8", "replace").split())
        return out

    def find_spam_folder(self) -> str:
        fl = self.folders()
        for name, attrs in fl.items():
            if "\\Junk" in attrs:
                return name
        for cand in ("[Gmail]/Spam", "Spam", "Junk", "Bulk", "SPAM", "Junk E-mail", "Wiadomości-śmieci"):
            if cand in fl:
                return cand
        raise MailboxError("Nie znaleziono folderu spam - ustaw 'spam_folder' w konfiguracji")

    def ensure_folder(self, name: str):
        if name not in self.folders():
            typ, data = self.conn.create(_q(name))
            if typ != "OK":
                raise MailboxError(f"Nie udało się utworzyć folderu {name}: {_text(data)}")

    def _select(self, folder: str) -> int:
        typ, data = self.conn.select(_q(folder))
        if typ != "OK":
            raise MailboxError(f"Nie można otworzyć folderu {folder}: {_text(data)}")
        self._selected = folder
        resp = self.conn.response("UIDVALIDITY")[1]
        return int(resp[0]) if resp and resp[0] else 0

    def _search(self, *crit) -> list:
        typ, data = self.conn.uid("SEARCH", None, *crit)
        if typ != "OK":
            raise MailboxError(f"Wyszukiwanie nie powiodło się: {_text(data)}")
        return sorted(int(u) for u in (data[0] or b"").split())

    def uidvalidity(self, folder: str) -> int:
        return self._select(folder)

    def max_uid(self, folder: str) -> int:
        self._select(folder)
        return max(self._search("ALL"), default=0)

    # maile oznaczone \Deleted (przeniesione bez MOVE/UIDPLUS) są pomijane
    def uids_after(self, folder: str, last_uid: int) -> list:
        self._select(folder)
        return [u for u in self._search("UID", f"{last_uid + 1}:*", "UNDELETED") if u > last_uid]

    def all_uids(self, folder: str) -> list:
        self._select(folder)
        return self._search("UNDELETED")

    def fetch(self, folder: str, uid: int, headers_only: bool = False) -> bytes:
        if self._selected != folder:
            self._select(folder)
        part = "BODY.PEEK[HEADER]" if headers_only else "BODY.PEEK[]"
        if not headers_only and self._size(uid) > MAX_MAIL_BYTES:
            part += f"<0.{MAX_MAIL_BYTES}>"
        typ, data = self.conn.uid("FETCH", str(uid), f"({part})")
        _check(typ, data, f"Nie udało się pobrać UID {uid}")
        for item in data or []:
            if isinstance(item, tuple) and len(item) == 2:
                return item[1]
        return b""

    def _size(self, uid: int) -> int:
        typ, data = self.conn.uid("FETCH", str(uid), "(RFC822.SIZE)")
        m = re.search(r"RFC822\.SIZE (\d+)", _text(data), re.IGNORECASE) if typ == "OK" else None
        return int(m.group(1)) if m else 0

    def move(self, folder: str, uid: int, target: str):
        # Nigdy EXPUNGE całego folderu - usunęłoby też maile użytkownika z flagą \Deleted.
        if self._selected != folder:
            self._select(folder)
        what = f"Nie udało się przenieść UID {uid} do {target}"
        if "MOVE" in self.caps:
            typ, data = self.conn.uid("MOVE", str(uid), _q(target))
            _check(typ, data, what)
            return
        typ, data = self.conn.uid("COPY", str(uid), _q(target))
        _check(typ, data, what)
        typ, data = self.conn.uid("STORE", str(uid), "+FLAGS", "(\\Deleted)")
        _check(typ, data, what)
        if "UIDPLUS" in self.caps:
            typ, data = self.conn.uid("EXPUNGE", str(uid))
            _check(typ, data, what)
        # bez UIDPLUS mail zostaje z flagą \Deleted; uids_after/all_uids go pomijają

    def mark_warning(self, folder: str, uid: int, label: str):
        if self._selected != folder:
            self._select(folder)
        if self.gmail:  # etykieta Gmaila
            typ, data = self.conn.uid("STORE", str(uid), "+X-GM-LABELS", f"({_q(label)})")
        else:  # flaga w innych pocztach
            typ, data = self.conn.uid("STORE", str(uid), "+FLAGS", "(\\Flagged)")
        _check(typ, data, f"Nie udało się oznaczyć UID {uid}")

    def unmark_warning(self, folder: str, uid: int, label: str):
        if self._selected != folder:
            self._select(folder)
        if self.gmail:
            typ, data = self.conn.uid("STORE", str(uid), "-X-GM-LABELS", f"({_q(label)})")
        else:
            typ, data = self.conn.uid("STORE", str(uid), "-FLAGS", "(\\Flagged)")
        _check(typ, data, f"Nie udało się zdjąć oznaczenia UID {uid}")

    def find_by_message_id(self, folder: str, message_id: str):
        # UID maila albo None; błąd wyszukiwania to wyjątek (wynik nieznany).
        if not message_id:
            return None
        self._select(folder)
        if message_id.isascii() and not re.search(r'["\\\x00-\x1f]', message_id):
            uids = self._search("HEADER", "Message-ID", f'"{message_id}"')
        else:  # znaki spoza ASCII albo cudzysłowy - jako literał
            if re.search(r"[\r\n\x00]", message_id):
                return None
            self.conn.literal = message_id.encode("utf-8")
            charset = None if message_id.isascii() else "CHARSET UTF-8"
            uids = self._search(*([charset] if charset else []), "HEADER", "Message-ID")
        return uids[-1] if uids else None


# folder lokalny


class LocalMailbox:
    # Skrzynka jako katalogi <root>/<folder>/<uid>.eml.

    def __init__(self, root: Path, gmail: bool = False):
        self.root, self.gmail = Path(root), gmail
        self.root.mkdir(parents=True, exist_ok=True)
        self.warnings = set()

    def close(self):
        pass

    def noop(self):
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
            head = self.fetch(folder, uid, headers_only=True)
            mid = email.message_from_bytes(head, policy=policy.default).get("Message-ID", "")
            if str(mid).strip() == message_id:
                return uid
        return None
