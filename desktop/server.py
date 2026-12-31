# Serwer okna aplikacji (127.0.0.1). Dostęp: ciasteczko sesji (okno) albo nagłówek X-Token.

import json
import logging
import re
import secrets
import shutil
import threading
import time
from pathlib import Path

import pandas as pd
from flask import Flask, abort, jsonify, redirect, request

import extras
import paths
import settings
from app.config import ACCOUNT_KEYS, APP_KEYS, KEYRING_SERVICE, MIN_INTERVAL, PROVIDERS as MAIL_PROVIDERS, config_as_dict, save_config
from app.state import State
from engines import ENGINE_FILE, MLEngine, load_engine, save_engine
from llm_providers import PROVIDERS as AI_PROVIDERS, get_key, make_provider, set_key

from desktop import APP_NAME, USER_AGENT, VERSION, models_store
from desktop.runner import Job, Runner

log = logging.getLogger("phishing")
TOKEN = secrets.token_urlsafe(24)
COOKIE = "straznik_sesja"
SESSION = secrets.token_urlsafe(32)  # wartość ciasteczka - inna niż token API
_LOGIN = {}  # jednorazowe klucze startowe: klucz -> termin ważności (None = do użycia)
_LOGIN_LOCK = threading.Lock()
STATIC = Path(__file__).resolve().parent / "static"
app = Flask(__name__)
JOB = Job()
TRAY = None  # ustawiane w __main__.py
SHOW_UI = None  # pokazanie okna, ustawiane w __main__.py


def login_url(base: str, ttl: float | None = 120) -> str:
    # Adres z jednorazowym kluczem; po wejściu zamieniany na ciasteczko HttpOnly.
    k = secrets.token_urlsafe(24)
    with _LOGIN_LOCK:
        now = time.time()
        for old in [x for x, exp in _LOGIN.items() if exp is not None and exp < now]:
            _LOGIN.pop(old, None)
        _LOGIN[k] = None if ttl is None else now + ttl
    return f"{base.rstrip('/')}/?k={k}"


def run_job(name, title, fn):
    # Błąd zadania trafia do logu z pełnym śladem.
    def wrapped(job_log):
        try:
            return fn(job_log)
        except Exception:
            log.exception(f"Zadanie nie powiodło się: {title}")
            raise
    JOB.run(name, title, wrapped)


def _auto_learn(account):
    try:
        cfg = json.loads(ENGINE_FILE.read_text(encoding="utf-8"))
        from desktop import learning
        fn = learning.retrain_ml if cfg.get("type") == "ml" else learning.recalibrate_llm
        run_job("learn", f"Automatyczne uczenie na oznaczeniach ({account})", lambda lg: fn(account, lg))
    except Exception as e:
        JOB.log(f"Automatyczne uczenie pominięte: {e}")


def _maile(n: int) -> str:
    if n == 1:
        return "1 podejrzany mail"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} podejrzane maile"
    return f"{n} podejrzanych maili"


def _sender_domain(sender: str) -> str:
    m = re.search(r"@([A-Za-z0-9.-]+)", sender or "")
    return m.group(1).lower().strip(".")[:60] if m else ""


def spam_message(account, rows) -> str:
    # Bez tematu maila - to tekst napastnika. Tylko liczba i domena nadawcy.
    doms = sorted({d for d in (_sender_domain(r[1]) for r in rows) if d})
    msg = f"{_maile(len(rows))} przeniesiono do spamu (konto {account})"
    if len(doms) == 1:
        msg += f". Nadawca z domeny: {doms[0]}"
    return msg


def _notify_spam(account, rows):
    if TRAY is not None and rows:
        TRAY.notify(spam_message(account, rows), "Wykryto phishing")


_ERR_NOTIFIED = set()  # konta, o których błędzie już powiadomiono


def _notify_error(account, message):
    # Jedno powiadomienie na przejście w stan błędu.
    first = account not in _ERR_NOTIFIED
    _ERR_NOTIFIED.add(account)
    if TRAY is not None:
        if first:
            TRAY.notify(f"Konto {account}: {message}"[:250], "Ochrona wymaga uwagi")
        TRAY.refresh()


def _notify_recover(account):
    if account not in _ERR_NOTIFIED:
        return
    _ERR_NOTIFIED.discard(account)
    if TRAY is not None:
        TRAY.notify(f"Konto {account} znowu jest sprawdzane", APP_NAME)
        TRAY.refresh()


def remember_protection(on: bool, dry: bool):
    models_store.save_app_settings(protection=on, protection_dry=dry)


RUNNER = Runner(JOB, on_learn=_auto_learn, on_spam=_notify_spam)
RUNNER.on_error, RUNNER.on_recover = _notify_error, _notify_recover  # działa też przed zmianą Runnera
WARM = threading.Event()


def warm_up():
    # Wczytuje biblioteki i silnik w tle.
    try:
        import sklearn.linear_model  # noqa: F401
        import train_baseline  # noqa: F401
        if ENGINE_FILE.exists():
            eng = RUNNER.engine()
            if getattr(eng, "kind", "") == "ml":  # próbna ocena wczytuje embeddingi i od razu pokazuje błąd
                from prepare import prepare_emails
                sample = (b"From: Test <test@example.com>\r\nSubject: Rozgrzewka\r\n"
                          b"Content-Type: text/plain; charset=utf-8\r\n\r\nWiadomosc testowa przy starcie aplikacji.\r\n")
                t0 = time.time()
                eng.classify(prepare_emails([sample], eng.params, source="warmup"))
                log.info(f"Silnik gotowy (próbna ocena {time.time() - t0:.1f} s)")
    except Exception as e:
        log.warning(f"Wstępne wczytanie: {e}")
    finally:
        WARM.set()


# lista CERT: kopia startowa i aktualizacja w tle
BLOCKLIST_EVERY = 6 * 3600
BLOCKLIST_RETRY = 1800


def update_blocklist_now() -> str:
    import update_blocklist
    return update_blocklist.update(USER_AGENT)


def start_blocklist_updater(stop: threading.Event | None = None, first_delay: float = 20):
    import update_blocklist
    try:
        if update_blocklist.seed():
            log.info("Lista CERT: wczytano kopię z instalatora")
    except Exception as e:
        log.warning(f"Lista CERT: nie udało się skopiować listy startowej: {e}")
    stop = stop or threading.Event()

    def loop():
        wait = first_delay
        while not stop.wait(wait):
            if not settings.get("blocklist", "enabled"):
                wait = BLOCKLIST_EVERY
                continue
            try:
                log.info(update_blocklist_now())
                wait = BLOCKLIST_EVERY
            except Exception as e:
                log.warning(f"Lista CERT: aktualizacja nie powiodła się ({e}), ponowię za 30 min")
                wait = BLOCKLIST_RETRY
    th = threading.Thread(target=loop, name="blocklist", daemon=True)
    th.start()
    return th


def _authorized() -> bool:
    h = request.headers.get("X-Token", "")
    c = request.cookies.get(COOKIE, "")
    if h and secrets.compare_digest(h, TOKEN):
        return True
    if not (c and secrets.compare_digest(c, SESSION)):
        return False
    # ciasteczko trafia też do innych usług na 127.0.0.1 - zmiany tylko z tej samej strony
    origin = request.headers.get("Origin") or request.headers.get("Referer") or ""
    if request.method not in ("GET", "HEAD") and origin and not origin.startswith(request.host_url.rstrip("/")):
        return False
    return True


@app.before_request
def guard():
    if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.path.startswith("/api/") and not _authorized():
        abort(403)


@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.errorhandler(Exception)
def err(e):
    code = getattr(e, "code", None)
    http = isinstance(code, int)
    if not http and not isinstance(e, (ValueError, KeyError, RuntimeError)):  # nieoczekiwany błąd programu
        log.exception(f"Błąd w {request.path}")
    code = code if http else 400
    return jsonify({"ok": False, "error": str(getattr(e, "description", e))}), code


def ok(**kw):
    return jsonify({"ok": True, **kw})


def body():
    return request.get_json(force=True, silent=True) or {}


LOCKED_PAGE = ("<!doctype html><meta charset=utf-8><title>{app}</title>"
               "<body style='font-family:Segoe UI,sans-serif;background:#0a101c;color:#e6edf7;padding:40px'>"
               "<h2>{app}</h2><p>Otwórz aplikację z menu Start albo klikając ikonę w zasobniku.</p>")


@app.get("/")
def index():
    k = request.args.get("k")
    if k:
        with _LOGIN_LOCK:
            known = k in _LOGIN
            exp = _LOGIN.pop(k, None)
        if not known or (exp is not None and exp < time.time()):
            if _authorized():  # przeładowanie okna z zużytym kluczem - sesja nadal ważna
                return redirect("/")
            return LOCKED_PAGE.format(app=APP_NAME), 403
        resp = redirect("/")
        resp.set_cookie(COOKIE, SESSION, httponly=True, samesite="Strict", path="/")
        return resp
    if not _authorized():
        return LOCKED_PAGE.format(app=APP_NAME), 403
    # token nie trafia do strony - przeglądarka wysyła ciasteczko
    return (STATIC / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", "").replace("__APP__", APP_NAME)


@app.post("/api/show")
def api_show():
    # Druga kopia programu prosi o pokazanie okna.
    if SHOW_UI is not None:
        threading.Thread(target=SHOW_UI, daemon=True).start()
    return ok()


# stan


def engine_info():
    if not ENGINE_FILE.exists():
        return {"configured": False}
    cfg = json.loads(ENGINE_FILE.read_text(encoding="utf-8"))
    if not WARM.is_set():
        return {"configured": True, "ok": True, "loading": True, "type": cfg.get("type"),
                "label": "wczytywanie silnika…", "thresholds": {"spam": "…", "warning": "…"}}
    try:
        eng = RUNNER.engine()  # ta sama kopia co w filtrze
        info = {"configured": True, "ok": True, "label": eng.label, "thresholds": eng.thresholds, "type": cfg["type"]}
        if cfg["type"] == "ml":
            info["metrics"] = eng.bundle.get("metrics") or {}
            info["client"] = eng.bundle.get("client")
            info["retrain"] = eng.bundle.get("retrain")
        else:
            info["calibration"] = cfg.get("calibration")
            info["provider"], info["model"], info["effort"] = cfg["provider"], cfg["model"], cfg.get("effort", "low")
        return info
    except Exception as e:
        return {"configured": True, "ok": False, "error": str(e), "type": cfg.get("type")}


def has_mail_password(name):
    try:
        import keyring
        return bool(keyring.get_password(KEYRING_SERVICE, name))
    except Exception:
        return False


def state_db(dry: bool) -> State:
    return State(paths.PRIVATE / ("app_state_dryrun.sqlite" if dry else "app_state.sqlite"))


def blocklist_info() -> dict:
    import update_blocklist
    try:
        return update_blocklist.info()
    except Exception:
        return {"domains": 0, "updated": None, "stale": True}


@app.get("/api/state")
def api_state():
    cfg = config_as_dict()
    for a in cfg["accounts"]:
        a["has_password"] = has_mail_password(a["name"])
    dry = bool(RUNNER.dry_run)
    st = state_db(dry)  # w trybie próbnym liczniki z bazy próbnej
    accounts = {}
    for a in cfg["accounts"]:
        dec, fb = st.summary(a["name"])
        d = paths.FEEDBACK / a["name"]
        files = {l: len(list((d / l).glob("*.eml"))) if (d / l).exists() else 0 for l in ("ham", "phishing")}
        accounts[a["name"]] = {"decisions": dec, "feedback": files, "dry": dry,
                               "last_retrain": float(st.get(a["name"], "last_retrain", 0))}
    return jsonify({
        "engine": engine_info(), "catalog": models_store.catalog(), "installed": models_store.installed_models(),
        "ai_providers": {k: {**v, "has_key": bool(get_key(k)) if v["needs_key"] else True} for k, v in AI_PROVIDERS.items()},
        "mail_providers": [p for p in MAIL_PROVIDERS if p != "local"], "config": cfg, "accounts_state": accounts,
        "runner": {"running": RUNNER.running, "dry_run": RUNNER.dry_run, "started": RUNNER.started,
                   "error": RUNNER.error, "last_cycle": RUNNER.last_cycle,
                   "errors": dict(getattr(RUNNER, "errors", None) or {}),
                   "error_details": dict(getattr(RUNNER, "error_details", None) or {}),
                   "last_ok": dict(getattr(RUNNER, "last_ok", None) or {})},
        "job": JOB.as_dict(), "settings": settings.load(), "settings_defaults": settings.DEFAULTS,
        "settings_help": settings.DESCRIPTIONS, "app_settings": models_store.app_settings(),
        "home": str(paths.HOME),
        "app": {"name": APP_NAME, "version": VERSION, "home": str(paths.HOME)},
        "blocklist": blocklist_info(),
        "system": {"autostart": _autostart(), "extras": extras.status(), "tray": TRAY is not None,
                   "extras_path": models_store.app_settings().get("extras_site_packages", "")},
    })


@app.get("/api/decisions")
def api_decisions():
    # ?dry=1/0 (domyślnie tryb, w którym działa ochrona), ?account=nazwa
    dry = request.args.get("dry")
    st = state_db(RUNNER.dry_run if dry is None else dry == "1")
    sql = "SELECT account, ts, decision, action, score, sender, subject, reasons, feedback FROM messages"
    args = ()
    if request.args.get("account"):
        sql, args = sql + " WHERE account=?", (require_account(request.args["account"]),)
    rows = st.db.execute(sql + " ORDER BY ts DESC LIMIT 200", args).fetchall()
    keys = ("account", "ts", "decision", "action", "score", "sender", "subject", "reasons", "feedback")
    return jsonify([dict(zip(keys, r)) for r in rows])


@app.get("/api/log")
def api_log():
    f = paths.PRIVATE / "app.log"
    if not f.exists():
        return jsonify([])
    with open(f, "rb") as fh:
        fh.seek(0, 2)
        fh.seek(max(0, fh.tell() - 100_000))
        return jsonify(fh.read().decode("utf-8", "replace").splitlines()[-150:])


# silnik: model ML


@app.post("/api/source")
def api_source():
    src = (body().get("source") or "").strip()
    if not src:
        raise ValueError("Podaj folder albo adres URL katalogu modeli")
    models_store.save_app_settings(model_source=models_store.check_source(src))
    return ok(catalog=models_store.catalog())


@app.post("/api/ml/download")
def api_ml_download():
    mid = body().get("id")

    def work(log):
        f = models_store.download_model(mid, progress=log)
        save_engine({"type": "ml", "model_file": f.name})
        log(f"Wybrano silnik: {f.name}")
        return f.name
    run_job("download", "Pobieranie modelu", work)
    return ok()


@app.post("/api/ml/select")
def api_ml_select():
    name = body().get("file")
    if name not in models_store.installed_models():
        raise ValueError("Nie ma takiego pliku modelu")
    MLEngine(models_store.STORE / name)  # uszkodzony model daje błąd, zanim zastąpi działający
    save_engine({"type": "ml", "model_file": name})
    load_engine()
    return ok()


# silnik: model językowy


@app.post("/api/ai/key")
def api_ai_key():
    b = body()
    if b.get("provider") not in AI_PROVIDERS or not b.get("key"):
        raise ValueError("Podaj dostawcę i klucz API")
    set_key(b["provider"], b["key"].strip())
    return ok()


@app.get("/api/ai/models")
def api_ai_models():
    p = request.args.get("provider")
    models = make_provider(p, AI_PROVIDERS[p]["default_model"] or "x").list_models()
    return ok(models=models, default=AI_PROVIDERS[p]["default_model"])


@app.post("/api/ai/test")
def api_ai_test():
    b = body()
    prov = make_provider(b["provider"], b["model"], effort=b.get("effort", "low"))
    sample = {"from_name": "PKO Bank Polski", "from_address": "powiadomienia@pko-weryfikacja.top",
              "subject": "Twoje konto zostanie zablokowane", "body": "Zaloguj się w ciągu 24 godzin, aby uniknąć "
              "blokady konta: https://pko-weryfikacja.top/login", "urls": "https://pko-weryfikacja.top/login"}
    from llm_providers import llm_view
    t0 = time.time()
    res = prov.score(llm_view(sample))
    return ok(result=res, seconds=round(time.time() - t0, 1))


@app.post("/api/ai/calibrate")
def api_ai_calibrate():
    b = body()
    provider, model, effort = b["provider"], b["model"], b.get("effort", "low")

    def work(log):
        from engines import calibrate_llm
        from train_baseline import prepare_frame
        rows = prepare_frame(pd.DataFrame([json.loads(l) for l in models_store.data_file("calibration_set")
                                           .read_text(encoding="utf-8").split(chr(10)) if l.strip()]))
        log(f"Kalibracja {AI_PROVIDERS[provider]['name']} / {model} na {len(rows)} oznaczonych mailach...")
        res = calibrate_llm(provider, model, rows, effort,
                            progress=lambda d, n: log(f"  oceniono {d}/{n}") if d % 10 == 0 or d == n else None)
        save_engine({"type": "llm", "provider": provider, "model": model, "effort": effort, **res})
        c = res["calibration"]
        log(f"Gotowe: progi {res['thresholds']}, trafność {c['accuracy_at_warning']:.0%}, "
            f"nieocenione {c['failed']}" + (f"; uwagi: {'; '.join(c['notes'])}" if c["notes"] else ""))
        return res
    run_job("calibrate", "Kalibracja modelu AI", work)
    return ok()


# konta pocztowe


def _write_anonymize(accounts):
    # Dane z adresów kont do anonimizacji.
    cfgf = paths.PRIVATE / "anonymize.json"
    addrs = sorted({a["user"].lower() for a in accounts if a.get("user")})
    names = {p for a in addrs for p in re.split(r"[._+-]", a.split("@")[0]) if len(p) > 2 and p.isalpha()}
    names |= {p for a in accounts for p in re.split(r"[\s-]+", (a.get("owner") or "").lower()) if len(p) > 2}
    names = sorted(names)
    paths.write_atomic(cfgf, json.dumps({"addresses": addrs, "names": names, "org_domains": [], "org_names": []},
                                        ensure_ascii=False, indent=2))


def account_names() -> list:
    return [a["name"] for a in config_as_dict()["accounts"]]


def require_account(name) -> str:
    # Tylko konta z konfiguracji (nazwa trafia do ścieżek plików).
    if not isinstance(name, str) or name not in account_names():
        raise ValueError("Nie ma takiego konta")
    return name


def unique_name(name: str, taken) -> str:
    # jan_kowalski zajęte -> jan_kowalski_2, _3...
    if name not in taken:
        return name
    i = 2
    while f"{name}_{i}" in taken:
        i += 1
    return f"{name}_{i}"


def _keyring(op, name, password=None):
    try:
        import keyring
        if op == "get":
            return keyring.get_password(KEYRING_SERVICE, name)
        if op == "set":
            keyring.set_password(KEYRING_SERVICE, name, password)
        elif op == "delete":
            keyring.delete_password(KEYRING_SERVICE, name)
        return True
    except Exception as e:
        if op == "set":
            raise
        if op == "get":
            return None
        log.info(f"Hasło konta {name}: nie usunięto z Menedżera poświadczeń ({e})")
        return False


def _client_models(name: str) -> list:
    pat = re.compile(rf"^client_{re.escape(name)}(_\d{{8}}_\d{{4}})?\.joblib$")
    return sorted(p for p in paths.MODELS.glob("client_*.joblib") if pat.match(p.name))


def _rename_account_data(old: str, new: str):
    # Zmiana nazwy konta: hasło, lista zaufanych, oznaczenia i historia idą za kontem.
    pw = _keyring("get", old)
    if pw and not _keyring("get", new):
        _keyring("set", new, pw)
    _keyring("delete", old)
    for pattern in ("trusted_{}.json", "history_{}.csv"):
        t_old, t_new = paths.PRIVATE / pattern.format(old), paths.PRIVATE / pattern.format(new)
        if t_old.exists() and not t_new.exists():
            t_old.replace(t_new)
    f_old, f_new = paths.FEEDBACK / old, paths.FEEDBACK / new
    if f_old.is_dir() and not f_new.exists():
        f_old.rename(f_new)
    for dry in (False, True):
        st = state_db(dry)
        for table in ("folders", "messages", "feedback", "meta"):
            st.db.execute(f"UPDATE OR IGNORE {table} SET account=? WHERE account=?", (new, old))
        st.db.commit()


def delete_account_data(name: str) -> list:
    # Prywatne pliki konta: lista zaufanych, oznaczenia, historia decyzji, modele klienta.
    removed = []
    for t in (paths.PRIVATE / f"trusted_{name}.json", paths.PRIVATE / f"history_{name}.csv"):
        if t.exists():
            t.unlink()
            removed.append(t.name)
    fb = paths.FEEDBACK / name
    if fb.resolve().parent != paths.FEEDBACK.resolve():  # nazwa nie może wyjść poza folder oznaczeń
        raise ValueError("Niepoprawna nazwa konta")
    if fb.is_dir():
        shutil.rmtree(fb)
        removed.append(f"feedback/{name}")
    for dry in (False, True):
        st = state_db(dry)
        for table in ("folders", "messages", "feedback", "meta"):
            st.db.execute(f"DELETE FROM {table} WHERE account=?", (name,))
        st.db.commit()
    active = ""
    if ENGINE_FILE.exists():
        try:
            active = json.loads(ENGINE_FILE.read_text(encoding="utf-8")).get("model_file", "")
        except Exception:
            pass
    for f in _client_models(name):
        if f.name == active:  # aktywny silnik: wracamy do modelu, z którego powstał
            from decision import load_bundle
            base = (load_bundle(f).get("base_model") or "")
            if not base or not (paths.MODELS / base).exists():
                log.warning(f"Model {f.name} jest używany i nie ma modelu bazowego - zostaje")
                continue
            save_engine({"type": "ml", "model_file": base})
        f.unlink()
        removed.append(f.name)
    return removed


@app.post("/api/accounts")
def api_account_save():
    cfg = config_as_dict()
    a = body()
    names = [x["name"] for x in cfg["accounts"]]
    original = a.pop("original_name", None)
    is_new = original not in names
    name = str(a.get("name") or "").strip()
    if not name:
        raise ValueError("Podaj nazwę konta")
    if not re.fullmatch(r"[A-Za-z0-9_]{1,40}", name):
        raise ValueError("Nazwa konta może zawierać tylko litery bez polskich znaków, cyfry i _")
    # nowe konto o zajętej nazwie nie nadpisuje istniejącego
    a["name"] = name = unique_name(name, [n for n in names if is_new or n != original])
    acc = {k: a[k] for k in ACCOUNT_KEYS if k in a and a[k] not in (None, "")}
    acc["port"] = int(acc.get("port") or 993)
    if is_new:
        accounts = cfg["accounts"] + [acc]
    else:
        accounts = [acc if x["name"] == original else x for x in cfg["accounts"]]
    save_config(cfg["app"], accounts)
    if not is_new and original != name:
        _rename_account_data(original, name)
    if a.get("password"):
        _keyring("set", name, a["password"])
    _write_anonymize(accounts)
    return ok(restart=RUNNER.running, is_new=is_new, name=name)


@app.delete("/api/accounts/<name>")
def api_account_delete(name):
    # ?delete_data=1 (albo {"delete_data": true}) usuwa też prywatne pliki konta - po potwierdzeniu w oknie
    require_account(name)
    flag = request.args.get("delete_data") or body().get("delete_data")
    delete_data = flag in (True, 1, "1", "true", "tak")
    cfg = config_as_dict()
    accounts = [x for x in cfg["accounts"] if x["name"] != name]
    save_config(cfg["app"], accounts)
    _write_anonymize(accounts)
    password_removed = _keyring("delete", name)
    removed = delete_account_data(name) if delete_data else []
    return ok(password_removed=password_removed, removed=removed)


ADAPT_HISTORY = 150  # maile z historii do szybkiego dopasowania modelu


@app.post("/api/accounts/<name>/init")
def api_account_init(name):
    require_account(name)

    def work(log):
        from app.__main__ import open_mailbox
        from app.config import load_config
        from app.filter import AccountFilter
        cfg = load_config()
        acc = cfg.account(name)
        log(f"Łączenie z {acc.host}...")
        mb = open_mailbox(acc)
        history = []
        try:
            AccountFilter(acc, mb, State(paths.PRIVATE / "app_state.sqlite"), False, cfg,
                          engine_loader=RUNNER.engine).init(cfg.initial_history)
            st = State(paths.PRIVATE / "app_state.sqlite")
            if getattr(RUNNER.engine(), "kind", "") == "ml" and not st.get(name, "adapted"):
                uids = mb.all_uids(acc.inbox)[-ADAPT_HISTORY:]
                log(f"Pobieranie {len(uids)} ostatnich maili do dopasowania modelu...")
                history = [mb.fetch(acc.inbox, u) for u in uids]
        finally:
            mb.close()
        log("Konto gotowe: foldery utworzone, lista zaufanych nadawców zbudowana")
        if history:
            # dopasowanie modelu do skrzynki; błąd nie przerywa zakładania konta
            from desktop import learning
            log("Dopasowywanie modelu do Twojej poczty (ok. 1 minuty)...")
            try:
                res = learning.adapt_to_history(name, history, log)
                State(paths.PRIVATE / "app_state.sqlite").set(name, "adapted", time.time())
                log("Model dopasowany" if res.get("accepted", True) else "Dopasowanie odrzucone - zostaje dotychczasowy model")
            except Exception as e:
                log(f"Dopasowanie pominięte: {e}")
    run_job("init", f"Przygotowanie konta {name}", work)
    return ok()


@app.post("/api/app")
def api_app():
    cfg = config_as_dict()
    for k in APP_KEYS:
        if k in body():
            cfg["app"][k] = float(body()[k]) if k == "retrain_min_hours" else int(body()[k])
    if cfg["app"]["check_interval_seconds"] < MIN_INTERVAL:
        raise ValueError(f"Pocztę można sprawdzać najczęściej co {MIN_INTERVAL} sekund")
    save_config(cfg["app"], cfg["accounts"])
    return ok()


# filtr i uczenie


@app.post("/api/run/start")
def api_run_start():
    if not config_as_dict()["accounts"]:
        raise ValueError("Najpierw dodaj konto pocztowe")
    dry = bool(body().get("dry_run"))
    RUNNER.start(dry)
    remember_protection(True, dry)
    if TRAY:
        TRAY.refresh()
    return ok()


@app.post("/api/run/stop")
def api_run_stop():
    RUNNER.stop()
    remember_protection(False, False)
    if TRAY:
        TRAY.refresh()
    return ok()


@app.post("/api/learn")
def api_learn():
    account = body().get("account")
    if not account:
        raise ValueError("Wybierz konto")
    require_account(account)
    from desktop import learning
    cfg = json.loads(ENGINE_FILE.read_text(encoding="utf-8"))
    fn, title = ((learning.retrain_ml, "Douczanie modelu na oznaczeniach") if cfg["type"] == "ml"
                 else (learning.recalibrate_llm, "Ponowna kalibracja modelu AI"))
    run_job("learn", f"{title} ({account})", lambda lg: fn(account, lg))
    return ok()


@app.post("/api/settings")
def api_settings():
    settings.save(body())
    return ok()


@app.post("/api/blocklist")
def api_blocklist():
    # w procesie aplikacji - w .exe nie ma osobnego Pythona
    def work(log):
        msg = update_blocklist_now()
        log(msg)
        return blocklist_info()
    run_job("blocklist", "Aktualizacja Listy ostrzeżeń CERT", work)
    return ok()


# system


def _autostart():
    try:
        from desktop.tray import autostart_enabled
        return autostart_enabled()
    except Exception:
        return False


@app.post("/api/autostart")
def api_autostart():
    from desktop.tray import set_autostart
    set_autostart(bool(body().get("enabled")))
    if TRAY:
        TRAY.refresh()
    return ok(autostart=_autostart())


@app.post("/api/extras")
def api_extras():
    # Folder site-packages z PyTorchem.
    p = (body().get("path") or "").strip().strip('"')
    if p:
        problem = extras.check(Path(p))
        if problem:
            raise ValueError(f"Ten folder się nie nadaje: {problem}")
    models_store.save_app_settings(extras_site_packages=p)
    st = extras.activate()
    if p and not st["available"]:
        raise ValueError(st["error"] or "Komponenty nie zostały wczytane")
    return ok(extras=st)
