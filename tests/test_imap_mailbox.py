# ImapMailbox na sztucznym połączeniu: TLS, przenoszenie bez EXPUNGE, polskie znaki, literały.

import imaplib
import ssl
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app.mailbox as mbmod  # noqa: E402
from app.mailbox import AuthError, ImapMailbox, QuotaError  # noqa: E402


class FakeConn:
    error = imaplib.IMAP4.error

    def __init__(self, caps=("IMAP4REV1",), answers=None):
        self.capabilities = tuple(caps)
        self.calls, self.literal, self.literals = [], None, []
        self.answers = answers or {}
        self.state = "NONAUTH"

    def _ans(self, key, default=("OK", [b""])):
        return self.answers.get(key, default)

    def uid(self, cmd, *args):
        self.calls.append(("UID", cmd) + args)
        if self.literal is not None:
            self.literals.append(self.literal)
            self.literal = None
        return self._ans(cmd, ("OK", [b"7"]) if cmd == "SEARCH" else ("OK", [b""]))

    def select(self, folder):
        self.calls.append(("SELECT", folder))
        return "OK", [b"1"]

    def response(self, code):
        return code, [b"5"]

    def expunge(self):
        self.calls.append(("EXPUNGE",))
        return "OK", [b""]

    def list(self):
        return self._ans("LIST")

    def login(self, user, password):
        password.encode("ascii")  # jak imaplib
        self.calls.append(("LOGIN", user))
        return "OK", [b""]

    def authenticate(self, mech, fn):
        self.calls.append(("AUTHENTICATE", mech, fn(b"")))
        return "OK", [b""]

    def _quote(self, s):
        return '"' + s + '"'

    def _simple_command(self, name, *args):
        self.calls.append((name,) + args)
        self.literals.append(self.literal)
        self.literal = None
        return self._ans(name)

    def _refresh_capabilities(self):
        pass

    def logout(self):
        pass


def make(conn, gmail=False):
    m = ImapMailbox.__new__(ImapMailbox)
    m.host, m.port, m.user, m.gmail = "h", 993, "u", gmail
    m.conn, m._selected = conn, None
    m.caps = {str(c).upper() for c in conn.capabilities}
    return m


def test_tls_context_verifies_and_has_timeout(monkeypatch):
    got = {}

    class Fake(FakeConn):
        def __init__(self, host, port, ssl_context=None, timeout=None):
            super().__init__()
            got.update(ctx=ssl_context, timeout=timeout)

    monkeypatch.setattr(imaplib, "IMAP4_SSL", Fake)
    ImapMailbox("imap.example.com", 993, "u", "haslo")
    ctx = got["ctx"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.cert_store_stats()["x509_ca"] > 0  # magazyn Windows / certifi załadowany
    assert got["timeout"] == mbmod.TIMEOUT


def test_login_failure_is_auth_error(monkeypatch):
    class Fake(FakeConn):
        def __init__(self, *a, **k):
            super().__init__()

        def login(self, user, password):
            raise imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Invalid credentials")

    monkeypatch.setattr(imaplib, "IMAP4_SSL", Fake)
    with pytest.raises(AuthError):
        ImapMailbox("h", 993, "u", "zle")


def test_move_uses_move_when_available():
    c = FakeConn(caps=("MOVE",))
    make(c).move("INBOX", 3, "Spam")
    assert ("UID", "MOVE", "3", '"Spam"') in c.calls
    assert ("EXPUNGE",) not in c.calls


def test_move_with_uidplus_expunges_only_that_uid():
    c = FakeConn(caps=("UIDPLUS",))
    make(c).move("INBOX", 3, "Spam")
    assert ("UID", "EXPUNGE", "3") in c.calls
    assert ("EXPUNGE",) not in c.calls


def test_move_without_move_and_uidplus_never_expunges():
    c = FakeConn(caps=())
    make(c).move("INBOX", 3, "Spam")
    cmds = [x[:2] for x in c.calls]
    assert ("UID", "COPY") in cmds and ("UID", "STORE") in cmds
    assert ("EXPUNGE",) not in c.calls and ("UID", "EXPUNGE") not in cmds


def test_move_checks_copy_and_store_results():
    c = FakeConn(caps=(), answers={"STORE": ("NO", [b"store failed"])})
    with pytest.raises(RuntimeError):
        make(c).move("INBOX", 3, "Spam")
    c = FakeConn(caps=(), answers={"COPY": ("NO", [b"[OVERQUOTA] Quota exceeded"])})
    with pytest.raises(QuotaError):
        make(c).move("INBOX", 3, "Spam")
    assert not any(x[:2] == ("UID", "STORE") for x in c.calls)


def test_deleted_messages_are_skipped_in_search():
    c = FakeConn()
    make(c).uids_after("INBOX", 5)
    assert c.calls[-1] == ("UID", "SEARCH", None, "UID", "6:*", "UNDELETED")


def test_polish_password_uses_authenticate_plain(monkeypatch):
    class Fake(FakeConn):
        def __init__(self, *a, **k):
            super().__init__(caps=("IMAP4REV1", "AUTH=PLAIN"))

    monkeypatch.setattr(imaplib, "IMAP4_SSL", Fake)
    m = ImapMailbox("h", 993, "jan@wp.pl", "zażółć")
    auth = [x for x in m.conn.calls if x[0] == "AUTHENTICATE"]
    assert auth and auth[0][2] == b"\0jan@wp.pl\0" + "zażółć".encode("utf-8")


def test_polish_password_without_plain_uses_literal(monkeypatch):
    class Fake(FakeConn):
        def __init__(self, *a, **k):
            super().__init__(caps=("IMAP4REV1",))

    monkeypatch.setattr(imaplib, "IMAP4_SSL", Fake)
    m = ImapMailbox("h", 993, "jan@wp.pl", "hasło")
    assert ("LOGIN", '"jan@wp.pl"') in m.conn.calls
    assert "hasło".encode("utf-8") in m.conn.literals
    assert m.conn.state == "AUTH"


def test_folders_with_literal_names():
    data = [b'(\\HasNoChildren) "/" "INBOX"',
            (b'(\\HasNoChildren \\Junk) "/" {13}', b'Spam "osobny"'),
            b'',
            b'(\\HasNoChildren) "/" "Phishing - zg&AUI-o&AVs-"',
            b'(\\Noselect) NIL Archiwum']
    m = make(FakeConn(answers={"LIST": ("OK", data)}))
    f = m.folders()
    assert "INBOX" in f and "Phishing - zgłoś" in f and "Archiwum" in f
    assert 'Spam "osobny"' in f and "\\Junk" in f['Spam "osobny"']
    assert m.find_spam_folder() == 'Spam "osobny"'


@pytest.mark.parametrize("mid", ['<a"b@x>', "<zażółć@x>", "<a\\b@x>"])
def test_odd_message_id_search_uses_literal(mid):
    c = FakeConn()
    assert make(c).find_by_message_id("Spam", mid) == 7
    assert c.literals[-1] == mid.encode("utf-8")
    search = [x for x in c.calls if x[:2] == ("UID", "SEARCH")][-1]
    assert search[-2:] == ("HEADER", "Message-ID")
    assert ("CHARSET UTF-8" in search) == (not mid.isascii())


def test_message_id_with_newline_is_skipped():
    assert make(FakeConn()).find_by_message_id("Spam", "<a\r\nb>") is None


def test_failed_search_raises():
    c = FakeConn(answers={"SEARCH": ("NO", [b"bad"])})
    with pytest.raises(RuntimeError):
        make(c).find_by_message_id("Spam", "<a@b>")
