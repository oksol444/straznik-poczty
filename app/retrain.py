# Douczanie modelu klienta.

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS, REPORTS = ROOT / "models", ROOT / "reports"
RESULTS = REPORTS / "baseline_results.json"

# tolerancje kontroli jakości są w ustawieniach (retrain_gate)
sys.path.insert(0, str(ROOT / "src"))
import settings  # noqa: E402


def _run(args, log):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run([sys.executable, *args], cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8")
    log(f"$ {' '.join(args)} -> kod {p.returncode}")
    if p.returncode != 0:
        raise RuntimeError(f"Krok {args[0]} nie powiódł się:\n{p.stderr[-2000:]}")
    return p.stdout


def _key_metrics(results: dict) -> dict:
    d = results.get("decisions", {})
    pct = lambda g, a: 100 * d.get(g, {}).get(a, 0.0)
    return {"ham_spam": pct("bezpieczne (test)", "spam"), "phish_spam": pct("phishing (test)", "spam"),
            "cert_ok": pct("CERT 2026 (tylko test)", "ok")}


def gate(old: dict, new: dict):
    GATE = settings.load()["retrain_gate"]
    problems = []
    if new["ham_spam"] - old["ham_spam"] > GATE["ham_spam_max_increase"]:
        problems.append(f"bezpieczne→spam {old['ham_spam']:.1f}% → {new['ham_spam']:.1f}%")
    if old["phish_spam"] - new["phish_spam"] > GATE["phish_spam_max_decrease"]:
        problems.append(f"phishing→spam {old['phish_spam']:.1f}% → {new['phish_spam']:.1f}%")
    if new["cert_ok"] - old["cert_ok"] > GATE["cert_ok_max_increase"]:
        problems.append(f"CERT bez reakcji {old['cert_ok']:.1f}% → {new['cert_ok']:.1f}%")
    return not problems, problems


def retrain(client: str, log=print) -> bool:
    model_file = MODELS / f"client_{client}.joblib"
    backups = {MODELS / "best_params.json": MODELS / "best_params.json.bak",
               RESULTS: RESULTS.with_suffix(".json.bak")}
    for src, dst in backups.items():
        if src.exists():
            shutil.copy2(src, dst)
    if not RESULTS.exists():
        log("Douczanie pominięte: brak wyników obecnego modelu do porównania. Uruchom src/train_baseline.py.")
        return False
    old = _key_metrics(json.loads(RESULTS.read_text(encoding="utf-8")))
    new_file = MODELS / f"client_{client}.nowy.joblib"  # działający filtr dostaje model dopiero po kontroli
    t0 = time.time()
    try:
        _run(["src/feedback.py", "build"], log)
        _run(["-I", "src/clean_dataset.py"], log)
        _run(["src/tune.py", "--threshold-only"], log)
        _run(["src/train_baseline.py", "--client", client, "--model-out", str(new_file)], log)
        new = _key_metrics(json.loads(RESULTS.read_text(encoding="utf-8")))
        ok, problems = gate(old, new)
    except Exception as e:
        ok, problems, new = False, [str(e)], None
    if ok:
        os.replace(new_file, model_file)
        log(f"Douczanie zakończone w {(time.time() - t0) / 60:.1f} min - nowy model przyjęty: {new}")
    else:
        for src, dst in backups.items():
            if dst.exists():
                shutil.copy2(dst, src)
        new_file.unlink(missing_ok=True)
        log("Douczanie ODRZUCONE - przywrócono poprzedni model. Powody: " + "; ".join(problems))
    for dst in backups.values():
        dst.unlink(missing_ok=True)
    return ok
