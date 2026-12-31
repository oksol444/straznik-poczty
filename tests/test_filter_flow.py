# Filtr na lokalnym folderze z prostym silnikiem: kopie Message-ID, oznaczenia, błędne maile, tryb próbny.

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from decision import Decision, OK, SPAM, WARNING, decide  # noqa: E402

import app.filter as filt  # noqa: E402
from app.config import Account  # noqa: E402
from app.mailbox import LocalMailbox  # noqa: E402
from app.state import State  # noqa: E402


class FakeEngine:
    params = {}
    thresholds = {"spam": 0.9, "warning": 0.5}

    def __init__(self):
        self.calls = 0

    def classify(self, rows, trusted=None):
        self.calls += 1
        out = []
        for _, r in rows.iterrows():
            if "BOOM" in r["subject"]:
                raise ValueError("zepsuty mail")
            s = 0.95 if "PHISH" in r["subject"] else 0.1
            out.append(Decision(decide(s, self.thresholds), s, s, ()))
        return out


def mail(subject, mid, sender="ktos@example.com", extra=""):
    return (f"From: {sender}\r\nTo: ja@example.com\r\nSubject: {subject}\r\nMessage-ID: {mid}\r\n"
            f"{extra}\r\nTreść maila {subject}\r\n").encode()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(filt, "PRIVATE", tmp_path / "private")
    fb = []
    monkeypatch.setattr(filt, "add_bytes", lambda *a, **k: fb.append((a, k)))
    mb = LocalMailbox(tmp_path / "mb")
    acc = Account(name="test", provider="local", local_path=str(tmp_path / "mb"))
    eng = FakeEngine()

    def make(state=None, dry=False):
        st = state or State(tmp_path / "state.sqlite")
        return filt.AccountFilter(acc, mb, st, dry, None, engine_loader=lambda: eng)

    f = make()
    f.init(0)
    return type("E", (), {"mb": mb, "f": f, "fb": fb, "eng": eng, "make": make, "tmp": tmp_path})


def deliver(mb, data, folder="INBOX"):
    # UID rośnie jak na serwerze, także po usunięciu plików
    uid = mb._last = max(mb._next_uid(), getattr(mb, "_last", 0) + 1)
    (mb._dir(folder) / f"{uid}.eml").write_bytes(data)
    return uid


def test_second_copy_with_same_message_id_is_classified(env):
    deliver(env.mb, mail("PHISH 1", "<x@evil>"))
    env.f.process_new()
    assert len(env.mb.all_uids("Spam")) == 1
    # ta sama wiadomość ponownie (inne nagłówki, ten sam Message-ID) - pierwsza kopia nadal w spamie
    deliver(env.mb, mail("PHISH 1", "<x@evil>", extra="Received: drugi raz\r\n"))
    env.f.process_new()
    assert len(env.mb.all_uids("Spam")) == 2
    assert env.mb.all_uids("INBOX") == []
    assert env.fb == []  # brak oznaczenia "bezpieczny"
    assert not env.f.trusted.addresses


def test_copy_after_spam_purge_is_not_rescue(env):
    deliver(env.mb, mail("PHISH 1", "<x@evil>"))
    env.f.process_new()
    for u in env.mb.all_uids("Spam"):  # serwer wyczyścił spam
        (env.mb._dir("Spam") / f"{u}.eml").unlink()
    deliver(env.mb, mail("PHISH 1", "<x@evil>", extra="Received: znowu\r\n"))
    env.f.process_new()
    assert len(env.mb.all_uids("Spam")) == 1
    assert env.fb == []


def test_rescue_from_spam_is_detected_in_process_new(env):
    deliver(env.mb, mail("PHISH 1", "<r@ok>", sender="szef@firma.pl"))
    env.f.process_new()
    spam_uid = env.mb.all_uids("Spam")[0]
    env.mb.move("Spam", spam_uid, "INBOX")  # użytkownik: "to nie spam"
    env.f.process_new()
    assert len(env.mb.all_uids("INBOX")) == 1 and env.mb.all_uids("Spam") == []
    assert len(env.fb) == 1 and env.fb[0][0][1] == "ham"
    rec = env.f.state.message("test", "<r@ok>")
    assert rec["feedback"] == "ham" and rec["action"] == "user-safe"
    assert env.f.trusted.addresses["szef@firma.pl"] >= 2


def test_process_feedback_does_not_search_spam_each_cycle(env, monkeypatch):
    deliver(env.mb, mail("PHISH 1", "<a@evil>"))
    env.f.process_new()
    calls = []
    monkeypatch.setattr(env.mb, "find_by_message_id", lambda *a: calls.append(a))
    env.f.process_feedback()
    env.f.process_feedback()
    assert calls == []


def test_safe_mail_not_in_db_is_recorded_and_not_reclassified(env):
    # mail, którego filtr nie widział (np. sprzed instalacji), trafia od razu do folderu "bezpieczne"
    deliver(env.mb, mail("PHISH ale dobry", "<safe@x>"), folder=env.f.acc.safe_folder)
    assert env.f.process_feedback() == 1
    rec = env.f.state.message("test", "<safe@x>")
    assert rec["decision"] == OK and rec["action"] == "user-safe" and rec["feedback"] == "ham"
    env.f.process_new()
    assert len(env.mb.all_uids("INBOX")) == 1 and env.mb.all_uids("Spam") == []


def test_poison_mail_does_not_block_mailbox(env):
    deliver(env.mb, mail("dobry 1", "<g1@x>"))
    bad = deliver(env.mb, mail("BOOM", "<bad@x>"))
    deliver(env.mb, mail("PHISH po złym", "<p@x>"))
    for i in range(filt.MAX_ATTEMPTS - 1):
        env.f.process_new()
        assert env.f.state.folder("test", "INBOX")[1] == bad - 1  # czeka na ponowną próbę
    env.f.process_new()
    assert env.f.state.folder("test", "INBOX")[1] >= bad
    rec = env.f.state.message("test", "<bad@x>")
    assert rec["decision"] == WARNING and rec["action"] == "warning"
    assert ("INBOX", bad) in env.mb.warnings  # ostrzeżenie, nie spam
    assert len(env.mb.all_uids("Spam")) == 1  # następny mail oceniony normalnie
    assert env.f.state.get("test", f"fail:INBOX:1:{bad}") is None


def test_engine_failure_for_whole_batch_raises(env, monkeypatch):
    deliver(env.mb, mail("dobry 1", "<g1@x>"))
    deliver(env.mb, mail("dobry 2", "<g2@x>"))
    monkeypatch.setattr(env.eng, "classify", lambda rows, trusted=None: (_ for _ in ()).throw(RuntimeError("silnik")))
    with pytest.raises(RuntimeError):
        env.f.process_new()
    assert env.f.state.folder("test", "INBOX")[1] == 0


def test_log_has_no_subject(env, caplog):
    deliver(env.mb, mail("Tajny temat faktury", "<t@x>"))
    with caplog.at_level("INFO", logger="phishing"):
        env.f.process_new()
    assert "Tajny temat" not in caplog.text and "ktos@example.com" not in caplog.text


def test_init_twice_does_not_double_trust_or_move_start(env):
    for i in range(3):
        deliver(env.mb, mail(f"stary {i}", f"<h{i}@x>", sender="znajomy@firma.pl"))
    env.f.init(10)
    first = env.f.trusted.addresses["znajomy@firma.pl"]
    last = env.f.state.folder("test", "INBOX")[1]
    deliver(env.mb, mail("nowy", "<n@x>"))
    env.f.init(10)
    assert env.f.trusted.addresses["znajomy@firma.pl"] == first == 3
    assert env.f.state.folder("test", "INBOX")[1] == last  # nowy mail nadal do oceny


def test_trusted_file_written_atomically(env):
    env.f.trusted.allow("a@b.pl")
    env.f.save_trusted()
    assert env.f.trusted_file.exists()
    assert not env.f.trusted_file.with_name(env.f.trusted_file.name + ".tmp").exists()


def test_dry_run_then_full_does_not_reprocess(env):
    dry_state = State(env.tmp / "dry.sqlite")
    real = env.f.state
    dry = env.make(state=dry_state, dry=True)
    dry.init(0)
    real.set("test", "last_cycle_ts", 1)  # pełny tryb działał dawno
    deliver(env.mb, mail("PHISH w trybie próbnym", "<d@x>"))
    dry.run_cycle(retrain_allowed=False)
    assert env.mb.all_uids("Spam") == []
    assert filt.carry_start_point("test", "INBOX", dry_state, real)
    deliver(env.mb, mail("PHISH po włączeniu", "<e@x>"))
    env.f.process_new()
    spam = [env.mb.fetch("Spam", u) for u in env.mb.all_uids("Spam")]
    assert len(spam) == 1 and b"po w" in spam[0]
    # punkt startowy nie cofa się
    assert not filt.carry_start_point("test", "INBOX", dry_state, real)


def test_unreadable_mails_do_not_block_mailbox(env):
    many = "".join(f"https://h{i}.pl/ " for i in range(4000))
    for i in range(2):
        deliver(env.mb, mail("dziwny", f"<u{i}@x>") + many.encode())
    env.f.process_new()  # bez wyjątku i bez czekania na kolejne próby
    assert env.f.state.folder("test", "INBOX")[1] == 2 and len(env.mb.warnings) == 2


def test_sender_cannot_mark_mail_as_already_seen(env):
    for text in ("PHISH 1", "PHISH 2"):
        deliver(env.mb, mail(text, "sha1:cokolwiek"))
        env.f.process_new()
    assert len(env.mb.all_uids("Spam")) == 2


def test_same_folder_in_two_roles_is_refused(env):
    env.f.acc.report_folder = "inbox"
    with pytest.raises(filt.MailboxError):
        env.make()


def test_log_reasons_hide_sender_text():
    assert filt.log_reasons(["niebezpieczny typ pliku: a\nb.exe", "AI: tekst"]) == "niebezpieczny typ pliku; AI"
