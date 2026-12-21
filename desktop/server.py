"""Serwer okna aplikacji (127.0.0.1, z tokenem)."""

import json
import secrets
import time
from pathlib import Path

import pandas as pd
from flask import Flask, abort, jsonify, request

import extras
import paths
import settings
from app.config import ACCOUNT_KEYS, APP_KEYS, KEYRING_SERVICE, PROVIDERS as MAIL_PROVIDERS, config_as_dict, save_config
from app.state import State
from engines import ENGINE_FILE, load_engine, save_engine
from llm_providers import PROVIDERS as AI_PROVIDERS, get_key, make_provider, set_key

from desktop import APP_NAME, models_store
from desktop.runner import Job, Runner

TOKEN = secrets.token_urlsafe(24)
STATIC = Path(__file__).resolve().parent / "static"
app = Flask(__name__)
JOB = Job()


def _auto_learn(account):
    try:
        cfg = json.loads(ENGINE_FILE.read_text(encoding="utf-8"))
        from desktop import learning
        fn = learning.retrain_ml if cfg.get("type") == "ml" else learning.recalibrate_llm
        JOB.run("learn", f"Automatyczne uczenie na oznaczeniach ({account})", lambda log: fn(account, log))
    except Exception as e:
        JOB.log(f"Automatyczne uczenie pominięte: {e}")


TRAY = None  # ustawiane w __main__.py


def _notify_spam(account, rows):
    if TRAY is None:
        return
    if len(rows) == 1:
        TRAY.notify(f"Przeniesiono do spamu: {rows[0][0][:120]} (od: {rows[0][1][:80]})", "Wykryto phishing")
    else:
        TRAY.notify(f"Przeniesiono do spamu {len(rows)} maili phishingowych", "Wykryto phishing")


def remember_protection(on: bool, dry: bool):
    """Zapamiętuje stan ochrony na następne uruchomienie."""
    models_store.save_app_settings(protection=on, protection_dry=dry)


RUNNER = Runner(JOB, on_learn=_auto_learn, on_spam=_notify_spam)
WARM = __import__("threading").Event()


def warm_up():
    """Wczytuje biblioteki i silnik w tle."""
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
                __import__("logging").getLogger("phishing").info(f"Silnik gotowy (próbna ocena {time.time() - t0:.1f} s)")
    except Exception as e:
        __import__("logging").getLogger("phishing").warning(f"Wstępne wczytanie: {e}")
    finally:
        WARM.set()


@app.before_request
def guard():
    if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.path.startswith("/api/") and request.headers.get("X-Token") != TOKEN:
        abort(403)


@app.errorhandler(Exception)
def err(e):
    code = getattr(e, "code", 400)
    return jsonify({"ok": False, "error": str(getattr(e, "description", e))}), code if isinstance(code, int) else 400


def ok(**kw):
    return jsonify({"ok": True, **kw})


def body():
    return request.get_json(force=True) or {}


@app.get("/")
def index():
    return (STATIC / "index.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN).replace("__APP__", APP_NAME)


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


@app.get("/api/state")
def api_state():
    cfg = config_as_dict()
    for a in cfg["accounts"]:
        a["has_password"] = has_mail_password(a["name"])
    st = State(paths.PRIVATE / "app_state.sqlite")
    accounts = {}
    for a in cfg["accounts"]:
        dec, fb = st.summary(a["name"])
        d = paths.FEEDBACK / a["name"]
        files = {l: len(list((d / l).glob("*.eml"))) if (d / l).exists() else 0 for l in ("ham", "phishing")}
        accounts[a["name"]] = {"decisions": dec, "feedback": files,
                               "last_retrain": float(st.get(a["name"], "last_retrain", 0))}
    return jsonify({
        "engine": engine_info(), "catalog": models_store.catalog(), "installed": models_store.installed_models(),
        "ai_providers": {k: {**v, "has_key": bool(get_key(k)) if v["needs_key"] else True} for k, v in AI_PROVIDERS.items()},
        "mail_providers": [p for p in MAIL_PROVIDERS if p != "local"], "config": cfg, "accounts_state": accounts,
        "runner": {"running": RUNNER.running, "dry_run": RUNNER.dry_run, "started": RUNNER.started,
                   "error": RUNNER.error, "last_cycle": RUNNER.last_cycle},
        "job": JOB.as_dict(), "settings": settings.load(), "settings_defaults": settings.DEFAULTS,
        "settings_help": settings.DESCRIPTIONS, "app_settings": models_store.app_settings(),
        "home": str(paths.HOME),
        "system": {"autostart": _autostart(), "extras": extras.status(), "tray": TRAY is not None,
                   "extras_path": models_store.app_settings().get("extras_site_packages", "")},
    })


@app.get("/api/decisions")
def api_decisions():
    st = State(paths.PRIVATE / ("app_state_dryrun.sqlite" if request.args.get("dry") == "1" else "app_state.sqlite"))
    rows = st.db.execute("SELECT account, ts, decision, score, sender, subject, reasons, feedback FROM messages "
                         "ORDER BY ts DESC LIMIT 200").fetchall()
    keys = ("account", "ts", "decision", "score", "sender", "subject", "reasons", "feedback")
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
    models_store.save_app_settings(model_source=src)
    return ok(catalog=models_store.catalog())


@app.post("/api/ml/download")
def api_ml_download():
    mid = body().get("id")

    def work(log):
        f = models_store.download_model(mid, progress=log)
        save_engine({"type": "ml", "model_file": f.name})
        log(f"Wybrano silnik: {f.name}")
        return f.name
    JOB.run("download", "Pobieranie modelu", work)
    return ok()


@app.post("/api/ml/select")
def api_ml_select():
    name = body().get("file")
    if name not in models_store.installed_models():
        raise ValueError("Nie ma takiego pliku modelu")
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
    JOB.run("calibrate", "Kalibracja modelu AI", work)
    return ok()


# konta pocztowe


def _write_anonymize(accounts):
    """Dane z adresów kont do anonimizacji."""
    import re
    cfgf = paths.PRIVATE / "anonymize.json"
    addrs = sorted({a["user"].lower() for a in accounts if a.get("user")})
    names = sorted({p for a in addrs for p in re.split(r"[._+-]", a.split("@")[0]) if len(p) > 2 and p.isalpha()})
    paths.PRIVATE.mkdir(parents=True, exist_ok=True)
    cfgf.write_text(json.dumps({"addresses": addrs, "names": names, "org_domains": [], "org_names": []},
                               ensure_ascii=False, indent=2), encoding="utf-8")


@app.post("/api/accounts")
def api_account_save():
    cfg = config_as_dict()
    a = body()
    original = a.pop("original_name", None) or a.get("name")
    acc = {k: a[k] for k in ACCOUNT_KEYS if k in a and a[k] not in (None, "")}
    acc["port"] = int(acc.get("port") or 993)
    accounts = [x for x in cfg["accounts"] if x["name"] != original] + [acc]
    save_config(cfg["app"], accounts)
    if a.get("password"):
        import keyring
        keyring.set_password(KEYRING_SERVICE, acc["name"], a["password"])
    _write_anonymize(accounts)
    return ok(restart=RUNNER.running)


@app.delete("/api/accounts/<name>")
def api_account_delete(name):
    cfg = config_as_dict()
    accounts = [x for x in cfg["accounts"] if x["name"] != name]
    save_config(cfg["app"], accounts)
    _write_anonymize(accounts)
    return ok()


@app.post("/api/accounts/<name>/init")
def api_account_init(name):
    def work(log):
        from app.__main__ import open_mailbox
        from app.config import load_config
        from app.filter import AccountFilter
        cfg = load_config()
        acc = cfg.account(name)
        log(f"Łączenie z {acc.host}...")
        mb = open_mailbox(acc)
        try:
            AccountFilter(acc, mb, State(paths.PRIVATE / "app_state.sqlite"), False, cfg,
                          engine_loader=RUNNER.engine).init(cfg.initial_history)
        finally:
            mb.close()
        log("Konto gotowe: foldery utworzone, lista zaufanych nadawców zbudowana")
    JOB.run("init", f"Przygotowanie konta {name}", work)
    return ok()


@app.post("/api/app")
def api_app():
    cfg = config_as_dict()
    for k in APP_KEYS:
        if k in body():
            cfg["app"][k] = float(body()[k]) if k == "retrain_min_hours" else int(body()[k])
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
    from desktop import learning
    cfg = json.loads(ENGINE_FILE.read_text(encoding="utf-8"))
    fn, title = ((learning.retrain_ml, "Douczanie modelu na oznaczeniach") if cfg["type"] == "ml"
                 else (learning.recalibrate_llm, "Ponowna kalibracja modelu AI"))
    JOB.run("learn", f"{title} ({account})", lambda log: fn(account, log))
    return ok()


@app.post("/api/settings")
def api_settings():
    settings.save(body())
    return ok()


@app.post("/api/blocklist")
def api_blocklist():
    def work(log):
        # w procesie aplikacji - w .exe nie ma osobnego Pythona
        import contextlib
        import io
        import update_blocklist
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = update_blocklist.main()
        log(buf.getvalue().strip()[-300:])
        if code:
            raise RuntimeError("Aktualizacja nie powiodła się")
    JOB.run("blocklist", "Aktualizacja Listy ostrzeżeń CERT", work)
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
    """Folder site-packages z PyTorchem."""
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
