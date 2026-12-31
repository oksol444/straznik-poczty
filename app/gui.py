# Panel w przeglądarce (python -m app gui). Tylko 127.0.0.1, API wymaga X-Token.

import collections
import ctypes
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

from flask import Flask, abort, jsonify, request

from app.config import (ACCOUNT_KEYS, APP_KEYS, CONFIG_FILE, KEYRING_SERVICE, PROVIDERS, ROOT, config_as_dict,
                        save_config)

sys.path.insert(0, str(ROOT / "src"))
import settings  # noqa: E402

import paths  # noqa: E402
PRIVATE = paths.PRIVATE
MODELS = paths.MODELS
REPORTS = ROOT / "reports"
BEST = MODELS / "best_params.json"
FILTER_PID = PRIVATE / "filter.json"
STATIC = Path(__file__).resolve().parent / "static"
PY = sys.executable
TOKEN = secrets.token_urlsafe(24)
PORT = 8765

app = Flask(__name__)

# zadania w tle
JOBS = {
    "train": ("Trening modelu (czyszczenie → progi → model)",
              [["-I", "src/clean_dataset.py"], ["src/tune.py", "--threshold-only"], ["src/train_baseline.py"]]),
    "thresholds": ("Przelicz progi z walidacji krzyżowej i wytrenuj model",
                   [["src/tune.py", "--threshold-only"], ["src/train_baseline.py"]]),
    "tune": ("Pełne strojenie parametrów (długo!) + trening",
             [["src/tune.py"], ["src/tune.py", "--threshold-only"], ["src/train_baseline.py"]]),
    "rebuild_data": ("Przebuduj dane od zera (konwersja + czyszczenie)",
                     [["-I", "src/phishplens_to_csv.py"], ["-I", "src/mailbox_to_csv.py"], ["src/jsonl_to_csv.py"],
                      ["src/feedback.py", "build"], ["-I", "src/clean_dataset.py"]]),
    "blocklist": ("Aktualizuj Listę ostrzeżeń CERT", [["-I", "src/update_blocklist.py"]]),
    "demo": ("Pokaz na lokalnych plikach", [["-m", "app", "demo"]]),
}


class Job:
    def __init__(self):
        self.name, self.title, self.status, self.lines = None, "", "idle", collections.deque(maxlen=400)
        self.started = self.finished = None
        self.lock = threading.Lock()

    def run(self, name, title, steps):
        with self.lock:
            if self.status == "running":
                raise RuntimeError(f"Trwa już zadanie: {self.title}")
            self.name, self.title, self.status = name, title, "running"
            self.lines.clear()
            self.started, self.finished = time.time(), None
        threading.Thread(target=self._work, args=(steps,), daemon=True).start()

    def _work(self, steps):
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        try:
            for args in steps:
                self.lines.append(f"$ python {' '.join(args)}")
                p = subprocess.Popen([PY, *args], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, encoding="utf-8", errors="replace")
                for line in p.stdout:
                    line = line.rstrip()
                    if line and "Batches:" not in line and "Loading weights" not in line:
                        self.lines.append(line[-300:])
                if p.wait() != 0:
                    raise RuntimeError(f"krok zakończony kodem {p.returncode}")
            self.status = "ok"
        except Exception as e:
            self.lines.append(f"BŁĄD: {e}")
            self.status = "failed"
        self.finished = time.time()

    def as_dict(self):
        return {"name": self.name, "title": self.title, "status": self.status, "lines": list(self.lines)[-200:],
                "started": self.started, "finished": self.finished}


JOB = Job()

# proces filtra


def _pid_alive(pid: int) -> bool:
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    k = ctypes.windll.kernel32  # os.kill(pid, 0) na Windows zabija proces
    h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    code = ctypes.c_ulong()
    k.GetExitCodeProcess(h, ctypes.byref(code))
    k.CloseHandle(h)
    return code.value == 259  # STILL_ACTIVE


def _pid_born(pid: int):
    if os.name != "nt":
        return None
    k = ctypes.windll.kernel32
    h = k.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    t = [ctypes.c_ulonglong() for _ in range(4)]
    done = k.GetProcessTimes(h, *map(ctypes.byref, t))
    k.CloseHandle(h)
    return t[0].value if done else None


def filter_status():
    if not FILTER_PID.exists():
        return {"running": False}
    info = json.loads(FILTER_PID.read_text(encoding="utf-8"))
    # numer procesu bywa użyty ponownie, dlatego sprawdzamy też czas jego startu
    info["running"] = _pid_alive(info["pid"]) and info.get("born") == _pid_born(info["pid"])
    return info


def filter_start(dry_run: bool):
    if filter_status().get("running"):
        raise RuntimeError("Filtr już działa")
    args = [PY, "-m", "app", "run"] + (["--dry-run"] if dry_run else [])
    flags = (0x00000008 | 0x00000200) if os.name == "nt" else 0  # DETACHED_PROCESS | NEW_PROCESS_GROUP
    p = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=flags, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    PRIVATE.mkdir(parents=True, exist_ok=True)
    FILTER_PID.write_text(json.dumps({"pid": p.pid, "born": _pid_born(p.pid), "dry_run": dry_run, "started": time.time()}), encoding="utf-8")


def filter_stop():
    st = filter_status()
    if st.get("running"):
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(st["pid"]), "/T", "/F"], capture_output=True)
        else:
            os.kill(st["pid"], 15)
    FILTER_PID.unlink(missing_ok=True)


# dane do wyświetlenia

_bundle_cache = {}


def model_files():
    out = []
    for f in sorted(MODELS.glob("*.joblib")):
        key = (f.name, f.stat().st_mtime)
        if key not in _bundle_cache:
            try:
                import joblib
                b = joblib.load(f)
                _bundle_cache[key] = {"thresholds": b.get("thresholds"), "params": b.get("params"),
                                      "client": b.get("client")}
            except Exception as e:
                _bundle_cache[key] = {"error": str(e)}
        out.append({"file": f.name, "modified": f.stat().st_mtime, **_bundle_cache[key]})
    return out


def has_password(name: str) -> bool:
    try:
        import keyring
        return bool(keyring.get_password(KEYRING_SERVICE, name))
    except Exception:
        return False


def feedback_info(name: str):
    d = paths.FEEDBACK / name
    counts = {l: len(list((d / l).glob("*.eml"))) if (d / l).exists() else 0 for l in ("ham", "phishing")}
    recent = []
    if (d / "log.jsonl").exists():
        recent = [json.loads(l) for l in (d / "log.jsonl").read_text(encoding="utf-8").splitlines()[-50:]][::-1]
    return {"counts": counts, "recent": recent}


def state_db():
    from app.state import State
    return State(PRIVATE / "app_state.sqlite")


def tail(path: Path, n=200):
    if not path.exists():
        return []
    with open(path, "rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - 200_000))
        return f.read().decode("utf-8", "replace").splitlines()[-n:]


# bezpieczeństwo


@app.before_request
def guard():
    host = request.host.split(":")[0]
    if host not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.path.startswith("/api/") and request.headers.get("X-Token") != TOKEN:
        abort(403)


def body():
    return request.get_json(force=True, silent=False) or {}


def ok(**kw):
    return jsonify({"ok": True, **kw})


@app.errorhandler(Exception)
def err(e):
    code = getattr(e, "code", 400)
    return jsonify({"ok": False, "error": str(getattr(e, "description", e))}), code if isinstance(code, int) else 400


# strona


@app.get("/")
def index():
    # strona zawiera token API, więc dostaje ją tylko przeglądarka otwarta z adresu wypisanego w konsoli
    if not secrets.compare_digest(request.args.get("k", "").encode(), TOKEN.encode()):
        abort(403, "Otwórz panel z adresu wypisanego w konsoli")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    return html.replace("__TOKEN__", TOKEN)


# API: odczyt


@app.get("/api/state")
def api_state():
    cfg = config_as_dict()
    for a in cfg["accounts"]:
        a["has_password"] = has_password(a["name"])
    best = json.loads(BEST.read_text(encoding="utf-8")) if BEST.exists() else {}
    results = json.loads((REPORTS / "baseline_results.json").read_text(encoding="utf-8")) \
        if (REPORTS / "baseline_results.json").exists() else {}
    bl = paths.BLOCKLISTS / "cert_domains.txt"
    st = state_db()
    accounts_state = {}
    for a in cfg["accounts"]:
        dec, fb = st.summary(a["name"])
        last = float(st.get(a["name"], "last_retrain", 0))
        accounts_state[a["name"]] = {"decisions": dec, "feedback": fb, "last_retrain": last,
                                     "feedback_files": feedback_info(a["name"])["counts"]}
    return jsonify({
        "config": cfg, "config_exists": CONFIG_FILE.exists(), "providers": list(PROVIDERS),
        "settings": settings.load(), "settings_defaults": settings.DEFAULTS, "settings_help": settings.DESCRIPTIONS,
        "best": best, "results": {k: results.get(k) for k in ("decisions", "main_split", "cert_pl", "thresholds")},
        "models": model_files(),
        "blocklist": {"count": sum(1 for _ in open(bl, encoding="utf-8")) if bl.exists() else 0,
                      "modified": bl.stat().st_mtime if bl.exists() else None},
        "filter": filter_status(), "job": JOB.as_dict(), "jobs": {k: v[0] for k, v in JOBS.items()},
        "accounts_state": accounts_state,
    })


@app.get("/api/messages/<name>")
def api_messages(name):
    limit = min(int(request.args.get("limit", 200)), 2000)
    st = state_db()
    rows = st.db.execute("SELECT ts, decision, score, model_score, action, sender, subject, reasons, feedback "
                         "FROM messages WHERE account=? ORDER BY ts DESC LIMIT ?", (name, limit)).fetchall()
    keys = ("ts", "decision", "score", "model_score", "action", "sender", "subject", "reasons", "feedback")
    return jsonify([dict(zip(keys, r)) for r in rows])


@app.get("/api/log")
def api_log():
    return jsonify(tail(PRIVATE / "app.log"))


@app.get("/api/feedback/<name>")
def api_feedback(name):
    return jsonify(feedback_info(name))


@app.get("/api/trusted/<name>")
def api_trusted(name):
    from trusted_senders import TrustedSenders, min_address_count, min_domain_count
    f = PRIVATE / f"trusted_{name}.json"
    t = TrustedSenders.load(f) if f.exists() else TrustedSenders({}, {})
    return jsonify({"addresses": sorted(t.addresses.items(), key=lambda x: -x[1]),
                    "domains": sorted(t.domains.items(), key=lambda x: -x[1]), "blocked": sorted(t.blocked),
                    "min_address_count": min_address_count(), "min_domain_count": min_domain_count()})


@app.get("/api/report")
def api_report():
    f = REPORTS / "baseline_report.md"
    return jsonify({"text": f.read_text(encoding="utf-8") if f.exists() else ""})


# API: zmiany


@app.post("/api/app")
def api_app():
    cfg = config_as_dict()
    new = body()
    for k in APP_KEYS:
        if k in new:
            v = float(new[k])
            if v < 0:
                raise ValueError(f"{k}: wartość nie może być ujemna")
            cfg["app"][k] = int(v) if k != "retrain_min_hours" else v
    save_config(cfg["app"], cfg["accounts"])
    return ok(restart_filter=filter_status().get("running", False))


@app.post("/api/accounts")
def api_account_save():
    cfg = config_as_dict()
    a = body()
    original = a.pop("original_name", None) or a.get("name")
    acc = {k: a[k] for k in ACCOUNT_KEYS if k in a}
    acc["port"] = int(acc.get("port") or 993)
    accounts = [x for x in cfg["accounts"] if x["name"] != original]
    accounts.append(acc)
    save_config(cfg["app"], accounts)
    if a.get("password"):
        import keyring
        keyring.set_password(KEYRING_SERVICE, acc["name"], a["password"])
    return ok(restart_filter=filter_status().get("running", False))


@app.delete("/api/accounts/<name>")
def api_account_delete(name):
    cfg = config_as_dict()
    save_config(cfg["app"], [x for x in cfg["accounts"] if x["name"] != name])
    try:
        import keyring
        keyring.delete_password(KEYRING_SERVICE, name)
    except Exception:
        pass
    return ok()


@app.post("/api/password")
def api_password():
    import keyring
    b = body()
    if not b.get("account") or not b.get("password"):
        raise ValueError("Podaj konto i hasło")
    keyring.set_password(KEYRING_SERVICE, b["account"], b["password"])
    return ok()


@app.post("/api/settings")
def api_settings():
    settings.save(body())
    return ok(settings=settings.load())


@app.post("/api/settings/reset")
def api_settings_reset():
    sec = body().get("section")
    cur = settings.load()
    if sec:
        cur = {**cur, sec: settings.DEFAULTS[sec]}
    else:
        cur = settings.DEFAULTS
    settings.save(cur)
    return ok(settings=settings.load())


@app.post("/api/thresholds")
def api_thresholds():
    # Ręczne progi trafiają do best_params.json i do plików modeli.
    import joblib
    from decision import validate_thresholds
    b = body()
    t = validate_thresholds({"spam": float(b["spam"]), "warning": float(b["warning"])})
    best = json.loads(BEST.read_text(encoding="utf-8"))
    for k in ("spam", "warning"):
        best.setdefault("thresholds", {}).setdefault(k, {})["value"] = t[k]
    best["thresholds"]["manual"] = True
    best["thresholds"]["note"] = "Progi ustawione RĘCZNIE w interfejsie (nie z walidacji krzyżowej)."
    BEST.write_text(json.dumps(best, indent=2, ensure_ascii=False), encoding="utf-8")
    for f in MODELS.glob("*.joblib"):
        bundle = joblib.load(f)
        bundle["thresholds"] = t
        joblib.dump(bundle, f)
    return ok(thresholds=t)


@app.post("/api/params")
def api_params():
    b = body()
    best = json.loads(BEST.read_text(encoding="utf-8")) if BEST.exists() else {"params": {}}
    p = best.setdefault("params", {})
    for k in ("C", "min_df", "max_features", "max_body_chars", "embedding_scale"):
        if k in b:
            v = float(b[k])
            if v <= 0:
                raise ValueError(f"{k} musi być dodatnie")
            p[k] = v if k in ("C", "embedding_scale") else int(v)
    for k in ("word_ngram", "char_ngram"):
        if k in b:
            lo, hi = int(b[k][0]), int(b[k][1])
            if not 1 <= lo <= hi <= 8:
                raise ValueError(f"{k}: zakres 1-8, od ≤ do")
            p[k] = [lo, hi]
    if "engineered_features" in b:
        p["engineered_features"] = bool(b["engineered_features"])
    if "embedding_model" in b:
        p["embedding_model"] = b["embedding_model"].strip() or None
    BEST.write_text(json.dumps(best, indent=2, ensure_ascii=False), encoding="utf-8")
    return ok(params=p)


@app.post("/api/trusted/<name>")
def api_trusted_change(name):
    from trusted_senders import TrustedSenders
    b = body()
    f = PRIVATE / f"trusted_{name}.json"
    t = TrustedSenders.load(f) if f.exists() else TrustedSenders({}, {})
    addr, act = (b.get("value") or "").strip().lower(), b.get("action")
    if not addr:
        raise ValueError("Podaj adres lub domenę")
    if act == "allow":
        t.allow(addr)
    elif act == "block":
        t.block(addr)
    elif act == "unblock":
        t.blocked.discard(addr)
    elif act == "remove":
        t.addresses.pop(addr, None)
    elif act == "allow_domain":
        from trusted_senders import min_domain_count
        t.domains[addr] = max(t.domains[addr], min_domain_count())
    elif act == "remove_domain":
        t.domains.pop(addr, None)
    else:
        raise ValueError("Nieznana akcja")
    t.save(f)
    return ok()


@app.post("/api/jobs/<name>")
def api_job(name):
    if name in JOBS:
        title, steps = JOBS[name]
    elif name in ("init", "retrain", "build_trusted"):
        acc = body().get("account")
        if not acc:
            raise ValueError("Wybierz konto")
        title, steps = {
            "init": (f"Pierwsze uruchomienie konta {acc}", [["-m", "app", "init", acc]]),
            "retrain": (f"Douczanie modelu klienta {acc}", [["-m", "app", "retrain", acc]]),
            "build_trusted": (f"Lista zaufanych z danych treningowych ({acc})",
                              [["src/build_trusted.py", "--source", acc]]),
        }[name]
    else:
        abort(404)
    JOB.run(name, title, steps)
    return ok()


@app.post("/api/filter/start")
def api_filter_start():
    filter_start(bool(body().get("dry_run")))
    return ok(filter=filter_status())


@app.post("/api/filter/stop")
def api_filter_stop():
    filter_stop()
    return ok(filter=filter_status())


def serve(open_browser: bool = True):
    url = f"http://127.0.0.1:{PORT}/?k={TOKEN}"
    print(f"Panel: {url}  (Ctrl+C kończy panel; filtr uruchomiony z panelu działa dalej)")
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=PORT, debug=False, use_reloader=False)
