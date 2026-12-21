"""Uczenie na poczcie klienta.

Model ML jest douczany na danych publicznych i oznaczeniach; zostaje tylko, gdy nie jest gorszy.
Dla modelu językowego progi są kalibrowane ponownie.
"""

import json
import time

import joblib
import numpy as np
import pandas as pd

import paths
import settings
from decision import SPAM, OK, decide, validate_thresholds
from engines import LLMEngine, MLEngine, calibrate_llm, load_engine, save_engine
from prepare import prepare_emails
from scoring import final_scores
from train_baseline import build_model, prepare_frame
from tune import TARGET_PRECISION, TARGET_PRECISION_WARNING, cross_val_scores, cv_threshold

from desktop.models_store import STORE, data_file


def feedback_rows(account: str, params: dict) -> pd.DataFrame:
    rows = []
    for label in ("ham", "phishing"):
        d = paths.FEEDBACK / account / label
        files = sorted(d.glob("*.eml")) if d.exists() else []
        if files:
            r = prepare_emails([f.read_bytes() for f in files], params, source=f"fb_{account}",
                               ids=[f.stem for f in files])
            r["label"], r["is_phishing"], r["y"] = label, int(label == "phishing"), int(label == "phishing")
            rows.append(r)
    return pd.concat(rows) if rows else pd.DataFrame()


def _public(params):
    df = pd.read_csv(data_file("train_public"), keep_default_na=False, dtype=str, compression="gzip")
    test = pd.read_csv(data_file("test_cert2026"), keep_default_na=False, dtype=str)
    return prepare_frame(df, params["max_body_chars"]), prepare_frame(test, params["max_body_chars"])


def _cv_thresholds(params, train):
    oof = np.array(final_scores(cross_val_scores(params, train, train.iloc[:0]), train))
    y = train.y.values
    t = {"spam": cv_threshold(y, oof, TARGET_PRECISION)[0], "warning": cv_threshold(y, oof, TARGET_PRECISION_WARNING)[0]}
    t["spam"] = min(t["spam"], 0.99)
    t["warning"] = min(t["warning"], t["spam"])
    return validate_thresholds({k: round(v, 4) for k, v in t.items()})


def _metrics(model, thresholds, holdout, test):
    ph = np.array(final_scores(model.predict_proba(holdout)[:, 1], holdout))
    pt = np.array(final_scores(model.predict_proba(test)[:, 1], test))
    ham, y = holdout.y.values == 0, holdout.y.values
    act_h = np.array([decide(s, thresholds) for s in ph])
    act_t = [decide(s, thresholds) for s in pt]
    return {"ham_spam": 100 * float((act_h[ham] == SPAM).mean()), "phish_spam": 100 * float((act_h[y == 1] == SPAM).mean()),
            "cert_ok": 100 * act_t.count(OK) / max(len(act_t), 1)}


def _upweight(df, account):
    reps = np.where(df.source == f"fb_{account}", settings.get("feedback", "client_repeat"), 1)
    return df.loc[df.index.repeat(reps)]


def retrain_ml(account: str, log=print) -> dict:
    eng = load_engine()
    if not isinstance(eng, MLEngine):
        raise RuntimeError("Douczanie dotyczy modelu ML - dla modelu AI użyj ponownej kalibracji")
    params = eng.params
    fb = feedback_rows(account, params)
    if fb.empty:
        raise RuntimeError("Brak oznaczeń tego konta - nie ma na czym douczać")
    log(f"Oznaczenia klienta: {int((fb.y == 0).sum())} bezpiecznych, {int((fb.y == 1).sum())} phishing")
    public, test = _public(params)
    public = public.reset_index(drop=True)
    rng = np.random.RandomState(42)
    hold_idx = rng.permutation(len(public))[: len(public) // 5]
    holdout, pub80 = public.loc[hold_idx], public.drop(index=hold_idx)
    fb = fb.reset_index(drop=True)
    fb.index = fb.index + 10_000_000  # rozłączne indeksy

    log("Model 'przed' (bez oznaczeń)...")
    t_old = _cv_thresholds(params, pub80)
    m_old = build_model(params).fit(pub80, pub80.y)
    old = _metrics(m_old, t_old, holdout, test)
    log("Model 'po' (z oznaczeniami klienta)...")
    with_fb = pd.concat([pub80, fb])
    t_new = _cv_thresholds(params, with_fb)
    tr = _upweight(with_fb, account)
    m_new = build_model(params).fit(tr, tr.y)
    new = _metrics(m_new, t_new, holdout, test)
    g = settings.load()["retrain_gate"]
    problems = []
    if new["ham_spam"] - old["ham_spam"] > g["ham_spam_max_increase"]:
        problems.append(f"bezpieczne→spam {old['ham_spam']:.1f}% → {new['ham_spam']:.1f}%")
    if old["phish_spam"] - new["phish_spam"] > g["phish_spam_max_decrease"]:
        problems.append(f"phishing→spam {old['phish_spam']:.1f}% → {new['phish_spam']:.1f}%")
    if new["cert_ok"] - old["cert_ok"] > g["cert_ok_max_increase"]:
        problems.append(f"CERT bez reakcji {old['cert_ok']:.1f}% → {new['cert_ok']:.1f}%")
    result = {"before": old, "after": new, "accepted": not problems, "problems": problems,
              "feedback": int(len(fb)), "date": time.strftime("%Y-%m-%d %H:%M")}
    if problems:
        log("Douczony model ODRZUCONY (gorszy): " + "; ".join(problems))
        return result
    log("Kontrola jakości przeszła - trening końcowy na wszystkich danych...")
    full = pd.concat([public, fb])
    tr = _upweight(full, account)
    final = build_model(params).fit(tr, tr.y)
    bundle = {**{k: v for k, v in eng.bundle.items() if k not in ("model", "thresholds")},
              "model": final, "thresholds": t_new, "client": account, "retrain": result,
              "base_model": eng.file.name}
    f = STORE / f"client_{account}_{time.strftime('%Y%m%d_%H%M')}.joblib"
    joblib.dump(bundle, f, compress=3)
    save_engine({"type": "ml", "model_file": f.name})
    log(f"Nowy model klienta: {f.name}, progi {t_new}")
    result["model_file"] = f.name
    return result


def recalibrate_llm(account: str, log=print) -> dict:
    eng = load_engine()
    if not isinstance(eng, LLMEngine):
        raise RuntimeError("Ponowna kalibracja dotyczy modelu AI")
    calib = prepare_frame(pd.DataFrame([json.loads(l) for l in
                                        data_file("calibration_set").read_text(encoding="utf-8").split(chr(10)) if l.strip()]))
    fb = feedback_rows(account, eng.params)
    rows = pd.concat([calib, fb]) if not fb.empty else calib
    log(f"Kalibracja na {len(calib)} mailach publicznych + {len(fb)} oznaczeniach klienta "
        f"({len(rows)} zapytań do {eng.cfg['provider']})...")
    res = calibrate_llm(eng.cfg["provider"], eng.cfg["model"], rows, eng.cfg.get("effort", "low"),
                        progress=lambda d, n: log(f"  {d}/{n}") if d % 20 == 0 or d == n else None)
    cfg = {**eng.cfg, **res}
    cfg["calibration"]["feedback"] = int(len(fb))
    save_engine(cfg)
    log(f"Nowe progi: {res['thresholds']}")
    return res
