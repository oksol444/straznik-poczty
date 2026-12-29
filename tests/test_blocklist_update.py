# Lista CERT: kopia z instalatora, aktualizacja (ETag, ochrona przed pustą listą) i wiek listy.

import io
import os
import sys
import threading
import time
import urllib.error
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parent.parent


def _ours(m) -> bool:
    f = getattr(m, "__file__", None)
    if not f:
        return False
    try:
        rel = Path(f).resolve().relative_to(PROJECT)
    except ValueError:
        return False
    return bool(rel.parts) and rel.parts[0] in ("src", "app", "desktop")


@pytest.fixture
def ub(tmp_path, monkeypatch):
    saved = {n: m for n, m in sys.modules.items() if m is not None and _ours(m)}
    for n in saved:
        del sys.modules[n]
    monkeypatch.setenv("PHISHING_HOME", str(tmp_path / "home"))
    import paths
    assert paths.HOME == tmp_path / "home"
    import update_blocklist
    seed = tmp_path / "seed" / "cert_domains.txt"
    seed.parent.mkdir()
    seed.write_text("a.top\nb.top\n", encoding="utf-8")
    monkeypatch.setattr(update_blocklist, "SEED", seed)
    yield update_blocklist
    for n in [n for n, m in sys.modules.items() if m is not None and _ours(m)]:
        del sys.modules[n]
    sys.modules.update(saved)


class Resp(io.BytesIO):
    def __init__(self, data, headers):
        super().__init__(data)
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_urlopen(calls, payload=None, status=200):
    def opener(req, timeout=None):
        calls.append(dict(req.header_items()))
        if status == 304:
            raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, None)
        return Resp(payload, {"ETag": '"v1"', "Last-Modified": "Mon, 28 Dec 2026 10:00:00 GMT"})
    return opener


def domains(n):
    return ("# komentarz\n" + "\n".join(f"d{i}.top" for i in range(n))).encode()


def test_seed_on_first_run_only(ub):
    assert ub.info() == {"domains": 0, "updated": None, "stale": True}
    assert ub.seed() is True
    assert ub.OUT.read_text(encoding="utf-8") == "a.top\nb.top\n"
    assert ub.info()["domains"] == 2
    ub.OUT.write_text("x.top\n", encoding="utf-8")
    assert ub.seed() is False and ub.OUT.read_text(encoding="utf-8") == "x.top\n"


def test_age_and_stale(ub):
    ub.seed()
    old = time.time() - 3 * 86400
    os.utime(ub.OUT, (old, old))
    i = ub.info()
    assert i["stale"] is True and abs(i["updated"] - old) < 2
    os.utime(ub.OUT, None)
    assert ub.info()["stale"] is False


def test_update_etag_and_304(ub, monkeypatch):
    calls = []
    monkeypatch.setattr(ub.urllib.request, "urlopen", fake_urlopen(calls, domains(1500)))
    assert "1500" in ub.update("StraznikPoczty/9.9.9")
    assert calls[0]["User-agent"] == "StraznikPoczty/9.9.9"
    assert ub.info()["domains"] == 1500
    monkeypatch.setattr(ub.urllib.request, "urlopen", fake_urlopen(calls, status=304))
    assert "aktualna" in ub.update("StraznikPoczty/9.9.9")
    assert calls[1]["If-none-match"] == '"v1"' and "If-modified-since" in calls[1]
    assert not list(ub.OUT.parent.glob("*.tmp"))


def test_too_few_domains_keep_old_list(ub, monkeypatch):
    ub.seed()
    monkeypatch.setattr(ub.urllib.request, "urlopen", fake_urlopen([], domains(10)))
    with pytest.raises(RuntimeError, match="mało domen"):
        ub.update()
    assert ub.OUT.read_text(encoding="utf-8") == "a.top\nb.top\n"


def test_background_updater_seeds_and_updates(ub, monkeypatch):
    from desktop import server
    done = threading.Event()
    monkeypatch.setattr(server, "update_blocklist_now", lambda: done.set() or "ok")
    stop = threading.Event()
    th = server.start_blocklist_updater(stop, first_delay=0.01)
    try:
        assert done.wait(5)
        assert ub.OUT.exists()  # kopia startowa przed pierwszym pobraniem
    finally:
        stop.set()
        th.join(5)
