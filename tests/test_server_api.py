# API okna aplikacji na pustym folderze danych (bez sieci, bez prawdziwego Menedżera poświadczeń).

import json
import sys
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
def srv(tmp_path, monkeypatch):
    # Świeże moduły projektu z PHISHING_HOME w katalogu tymczasowym.
    saved = {n: m for n, m in sys.modules.items() if m is not None and _ours(m)}
    for n in saved:
        del sys.modules[n]
    monkeypatch.setenv("PHISHING_HOME", str(tmp_path))
    import keyring
    store = {}
    monkeypatch.setattr(keyring, "get_password", lambda s, u: store.get((s, u)))
    monkeypatch.setattr(keyring, "set_password", lambda s, u, p: store.__setitem__((s, u), p))

    def delete(s, u):
        if (s, u) not in store:
            raise RuntimeError("brak")
        del store[(s, u)]
    monkeypatch.setattr(keyring, "delete_password", delete)
    import paths
    assert paths.HOME == tmp_path  # nigdy nie dotykamy prawdziwych danych
    from desktop import server
    server.app.testing = True
    client = server.app.test_client()
    client.environ_base["HTTP_X_TOKEN"] = server.TOKEN
    yield server, client, store, tmp_path
    for n in [n for n, m in sys.modules.items() if m is not None and _ours(m)]:
        del sys.modules[n]
    sys.modules.update(saved)


def add_account(client, name="jan_kowalski", **kw):
    data = {"name": name, "provider": "custom", "host": "imap.example.com", "user": "jan@example.com", **kw}
    r = client.post("/api/accounts", json=data)
    assert r.status_code == 200, r.get_json()
    return r.get_json()


def test_api_requires_token(srv):
    server, _, _, _ = srv
    anon = server.app.test_client()
    assert anon.get("/api/state").status_code == 403
    assert anon.get("/api/state", headers={"X-Token": "zly"}).status_code == 403


def test_index_needs_login_and_hides_token(srv):
    server, _, _, _ = srv
    c = server.app.test_client()
    r = c.get("/")
    assert r.status_code == 403 and server.TOKEN not in r.get_data(as_text=True)
    url = server.login_url("http://127.0.0.1:5000")
    key = url.split("?k=")[1]
    r = c.get(f"/?k={key}")
    assert r.status_code == 302
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    r = c.get("/")
    assert r.status_code == 200 and server.TOKEN not in r.get_data(as_text=True)
    assert c.get("/api/state").status_code == 200  # samo ciasteczko wystarcza
    assert server.app.test_client().get(f"/?k={key}").status_code == 403  # klucz jednorazowy


def test_state_fields(srv):
    server, client, _, _ = srv
    from desktop import VERSION
    add_account(client)
    s = client.get("/api/state").get_json()
    assert s["app"]["version"] == VERSION and s["app"]["home"]
    assert set(s["blocklist"]) == {"domains", "updated", "stale"}
    for k in ("errors", "error_details", "last_ok"):
        assert isinstance(s["runner"][k], dict)
    assert s["accounts_state"]["jan_kowalski"]["dry"] is False


def test_state_uses_dry_run_db(srv):
    server, client, _, _ = srv
    add_account(client)
    server.state_db(True).record("jan_kowalski", "<a@x>", "spam", 0.9, 0.9, [], "spam_dry", "t", "a@x.pl")
    server.RUNNER.dry_run = True
    s = client.get("/api/state").get_json()
    assert s["accounts_state"]["jan_kowalski"]["dry"] is True
    assert s["accounts_state"]["jan_kowalski"]["decisions"] == {"spam": 1}
    rows = client.get("/api/decisions").get_json()
    assert rows[0]["account"] == "jan_kowalski" and rows[0]["action"] == "spam_dry"
    assert client.get("/api/decisions?dry=0").get_json() == []


def test_new_account_with_taken_name_gets_suffix(srv):
    _, client, store, _ = srv
    assert add_account(client, password="p1") == {"ok": True, "restart": False, "is_new": True, "name": "jan_kowalski"}
    r = add_account(client, user="inny@example.com", password="p2")
    assert r["is_new"] is True and r["name"] == "jan_kowalski_2"
    names = [a["name"] for a in client.get("/api/state").get_json()["config"]["accounts"]]
    assert names == ["jan_kowalski", "jan_kowalski_2"]
    assert store[("phishing-detector", "jan_kowalski")] == "p1"  # pierwsze konto nienadpisane
    r = add_account(client, original_name="jan_kowalski", host="imap2.example.com")
    assert r["is_new"] is False and r["name"] == "jan_kowalski"
    accs = client.get("/api/state").get_json()["config"]["accounts"]
    assert len(accs) == 2 and accs[0]["host"] == "imap2.example.com"


def test_rename_moves_password_and_trusted(srv):
    server, client, store, home = srv
    add_account(client, password="tajne")
    (home / "data" / "private" / "trusted_jan_kowalski.json").write_text("{}", encoding="utf-8")
    r = add_account(client, name="jan", original_name="jan_kowalski")
    assert r["name"] == "jan" and r["is_new"] is False
    assert store == {("phishing-detector", "jan"): "tajne"}
    assert (home / "data" / "private" / "trusted_jan.json").exists()


def _private_files(home, name):
    (home / "data" / "private").mkdir(parents=True, exist_ok=True)
    t = home / "data" / "private" / f"trusted_{name}.json"
    t.write_text("{}", encoding="utf-8")
    fb = home / "data" / "feedback" / name / "ham"
    fb.mkdir(parents=True)
    (fb / "1.eml").write_bytes(b"x")
    (home / "models").mkdir(exist_ok=True)
    m = home / "models" / f"client_{name}_20260101_1200.joblib"
    m.write_bytes(b"x")
    return t, fb.parent, m


def test_delete_account_with_data(srv):
    server, client, store, home = srv
    add_account(client, password="p1")
    add_account(client, password="p2")  # jan_kowalski_2
    t, fb, m = _private_files(home, "jan_kowalski")
    other = _private_files(home, "jan_kowalski_2")
    server.state_db(False).record("jan_kowalski", "<a@x>", "ok", 0.1, 0.1, [], "none", "t", "a@x.pl")
    r = client.delete("/api/accounts/jan_kowalski?delete_data=1").get_json()
    assert r["ok"] and r["password_removed"] is True
    assert not t.exists() and not fb.exists() and not m.exists()
    assert all(p.exists() for p in other)  # podobna nazwa innego konta zostaje
    assert ("phishing-detector", "jan_kowalski") not in store
    assert ("phishing-detector", "jan_kowalski_2") in store
    assert client.get("/api/decisions?dry=0").get_json() == []


def test_delete_account_keeps_data_without_flag(srv):
    _, client, store, home = srv
    add_account(client, password="p1")
    t, fb, m = _private_files(home, "jan_kowalski")
    assert client.delete("/api/accounts/jan_kowalski").get_json()["removed"] == []
    assert t.exists() and fb.exists() and m.exists()
    assert store == {}  # hasło usunięte zawsze


def test_unknown_account_rejected(srv):
    _, client, _, _ = srv
    for r in (client.delete("/api/accounts/nie_ma"), client.post("/api/learn", json={"account": "../x"}),
              client.post("/api/accounts/nie_ma/init"), client.get("/api/decisions?account=nie_ma")):
        assert r.status_code == 400 and "Nie ma takiego konta" in r.get_json()["error"]


def test_source_must_be_https(srv):
    _, client, _, _ = srv
    r = client.post("/api/source", json={"source": "http://example.com/models"})
    assert r.status_code == 400 and "https" in r.get_json()["error"]


class FakeTray:
    def __init__(self):
        self.messages = []

    def notify(self, msg, title=""):
        self.messages.append((title, msg))

    def refresh(self):
        pass


def test_spam_notification_has_no_subject(srv):
    server, _, _, _ = srv
    server.TRAY = tray = FakeTray()
    subject = "PILNE: Twoje konto zostanie zablokowane, kliknij tutaj"
    server._notify_spam("jan", [(subject, "PKO <alert@pko-weryfikacja.top>")])
    server._notify_spam("jan", [(subject, "a@x.top"), (subject, "b@y.top"), (subject, "c@y.top")])
    (_, one), (_, many) = tray.messages
    assert subject not in one and "PILNE" not in many
    assert "1 podejrzany mail" in one and "pko-weryfikacja.top" in one
    assert many.startswith("3 podejrzane maile")


def test_error_notifications_once_per_transition(srv):
    server, _, _, _ = srv
    server.TRAY = tray = FakeTray()
    assert server.RUNNER.on_error is not None and server.RUNNER.on_recover is not None
    server._notify_error("jan", "Złe hasło")
    server._notify_error("jan", "Złe hasło")
    server._notify_recover("jan")
    server._notify_recover("jan")
    assert [t for t, _ in tray.messages] == ["Ochrona wymaga uwagi", server.APP_NAME]


def test_tray_status_needs_attention():
    from types import SimpleNamespace
    from desktop.tray import Tray
    r = SimpleNamespace(running=True, dry_run=False, error="", errors={"jan": "Złe hasło"})
    assert Tray(r, None, None).status_text() == "Ochrona: wymaga uwagi"
    r.errors = {}
    assert Tray(r, None, None).status_text() == "Ochrona: włączona"


def test_app_settings_saved_atomically(srv):
    server, _, _, home = srv
    server.models_store.save_app_settings(protection=True)
    cfg = home / "config"
    assert json.loads((cfg / "desktop.json").read_text(encoding="utf-8"))["protection"] is True
    assert [p.name for p in cfg.iterdir()] == ["desktop.json"]  # bez plików tymczasowych
