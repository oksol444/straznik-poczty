# Runner: błędy osobno dla kont, komunikaty dla klienta, powiadomienia, zatrzymanie.

import imaplib
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from desktop import runner as rmod  # noqa: E402
from desktop.runner import Job, Runner, friendly_error  # noqa: E402
from app.mailbox import AuthError, QuotaError  # noqa: E402


@pytest.mark.parametrize("exc, gmail, part", [
    (RuntimeError("Brak hasła dla konta 'a'. Ustaw..."), False, "Brak zapisanego hasła"),
    (AuthError("[AUTHENTICATIONFAILED] Invalid credentials"), True, "hasło do aplikacji"),
    (AuthError("LOGIN failed"), False, "odrzuciła login lub hasło"),
    (AuthError("[ALERT] Your account is not enabled for IMAP use."), True, "wyłączony dostęp IMAP"),
    (QuotaError("[OVERQUOTA] Quota exceeded"), False, "jest pełna"),
    (ssl.SSLCertVerificationError("certificate verify failed"), False, "certyfikat"),
    (TimeoutError("timed out"), False, "nie odpowiada"),
    (socket.gaierror(11001, "getaddrinfo failed"), False, "Sprawdź internet i adres serwera"),
    (ConnectionResetError("reset"), False, "Sprawdź internet"),
    (imaplib.IMAP4.abort("socket error: EOF"), False, "Sprawdź internet"),
    (ValueError("cokolwiek"), False, "Szczegóły są w dzienniku"),
])
def test_friendly_messages(exc, gmail, part):
    msg = friendly_error("praca", exc, gmail=gmail)
    assert part in msg and "praca" in msg


class FakeFilter:
    plan = {}  # konto -> lista wyników kolejnych cykli (wyjątek albo None)

    def __init__(self, acc, mb, state, dry, cfg, engine_loader=None):
        self.acc, self.mb = acc, mb

    def run_cycle(self, retrain_allowed=True):
        res = self.plan[self.acc.name].pop(0) if self.plan[self.acc.name] else None
        if res:
            raise res
        return 0, 0


@pytest.fixture
def fake_env(tmp_path, monkeypatch):
    import app.__main__ as amain
    import app.config as acfg
    import app.filter as afilt
    accs = [SimpleNamespace(name="a", gmail=True, inbox="INBOX"), SimpleNamespace(name="b", gmail=False, inbox="INBOX")]
    cfg = SimpleNamespace(accounts=accs, check_interval_seconds=0.05, retrain_min_feedback=999, retrain_min_hours=1)
    monkeypatch.setattr(acfg, "load_config", lambda: cfg)
    monkeypatch.setattr(amain, "open_mailbox", lambda acc: SimpleNamespace(close=lambda: None, noop=lambda: None))
    monkeypatch.setattr(afilt, "AccountFilter", FakeFilter)
    monkeypatch.setattr(rmod.paths, "PRIVATE", tmp_path)
    monkeypatch.setattr(Runner, "engine", lambda self: None)
    return cfg


def wait_for(cond, t=5):
    end = time.time() + t
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_per_account_errors_and_callbacks(fake_env):
    FakeFilter.plan = {"a": [AuthError("Invalid credentials"), AuthError("Invalid credentials")], "b": []}
    events = []
    r = Runner(Job(), on_error=lambda a, m: events.append(("err", a, m)), on_recover=lambda a: events.append(("ok", a)))
    r.start(dry_run=False)
    try:
        assert wait_for(lambda: "a" in r.errors and "b" in r.last_ok)
        assert "hasło do aplikacji" in r.errors["a"]
        assert "Invalid credentials" in r.error_details["a"]
        assert "b" not in r.errors
        assert r.errors["a"] in r.error  # podsumowanie
        assert wait_for(lambda: ("ok", "a") in events)
        assert "a" not in r.errors and "a" in r.last_ok
        errs = [e for e in events if e[0] == "err"]
        assert len(errs) == 1  # tylko przy przejściu OK -> błąd
    finally:
        r.stop()
    assert r.errors == {} and r.error == ""


def test_stop_keeps_thread_while_alive(fake_env, monkeypatch):
    r = Runner(Job())
    gate = threading.Event()
    t = threading.Thread(target=gate.wait, daemon=True)
    t.start()
    r._thread = t
    monkeypatch.setattr(t, "join", lambda timeout=None: None)  # wątek nie kończy się na czas
    r.stop()
    assert r._thread is t and not r.running and r.stopping
    with pytest.raises(RuntimeError, match="wyłącza"):
        r.start(dry_run=False)
    gate.set()
    monkeypatch.undo()
    t.join()
    assert not r.stopping


def test_reconnect_when_noop_fails(fake_env, monkeypatch):
    import app.__main__ as amain
    opened = []

    def open_mb(acc):
        def noop():
            raise imaplib.IMAP4.abort("EOF")
        opened.append(acc.name)
        return SimpleNamespace(close=lambda: None, noop=noop)
    monkeypatch.setattr(amain, "open_mailbox", open_mb)
    FakeFilter.plan = {"a": [], "b": []}
    r = Runner(Job())
    r.start(dry_run=True)
    try:
        assert wait_for(lambda: opened.count("a") >= 2)
        assert r.errors == {}
    finally:
        r.stop()


# silnik LLM: zła odpowiedź i zaufany nadawca

class BadProvider:
    def score(self, view):
        return {"score": "nie liczba"}


def test_bad_llm_answer_is_unknown_and_not_trusted(monkeypatch):
    import engines
    from decision import OK
    monkeypatch.setattr("llm_providers.llm_view", lambda r: "x")
    rows = pd.DataFrame([{"attachment_names": "", "url_domains": "", "from_domain": "firma.pl",
                          "from_address": "a@firma.pl", "auth_dkim": "pass"}])
    s, why = engines.score_rows(BadProvider(), rows, unknown=np.nan)
    assert np.isnan(s[0]) and "niepoprawną" in why[0][0]

    class Eng:
        thresholds = {"spam": 0.9, "warning": 0.4}

        def model_scores(self, rows):
            return np.array([np.nan]), [["AI nie oceniło"]]

    class AllTrusted:
        def is_trusted(self, row):
            return True
    d = engines._classify(Eng(), rows, AllTrusted())[0]
    assert d.action != OK and d.score >= 0.4
    assert not any("zaufany" in r for r in d.reasons)


def test_unexpected_error_does_not_end_protection(monkeypatch):
    r = Runner(Job())
    monkeypatch.setattr(r, "_loop", lambda: (_ for _ in ()).throw(OSError("dysk")))
    monkeypatch.setattr(r._stop, "wait", lambda s: r._stop.set())
    r._guarded_loop()
    assert "spróbuje ponownie" in r.config_error


def test_ai_that_scores_nothing_is_reported():
    import engines
    e = engines.LLMEngine.__new__(engines.LLMEngine)
    e.provider, e.problem = BadProvider(), ""
    e.model_scores(pd.DataFrame([{"body": "x"}]))
    assert e.problem
    assert "Model AI nie ocenia" in friendly_error("praca", rmod.EngineProblem(e.problem))
