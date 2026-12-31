# Uczenie na poczcie klienta. Douczony model ML zostaje tylko, gdy nie jest gorszy.

import json
import time

import joblib
import numpy as np
import pandas as pd

import paths
import settings
from attachment_rules import attachment_risk
from clean_dataset import OUTPUT_FIELDS
from decision import SPAM, WARNING, OK, decide, validate_thresholds
from engines import LLMEngine, MLEngine, calibrate_llm, load_engine, save_engine
from prepare import prepare_emails
from scoring import blocklisted, final_scores, link_hosts, sender_host
from train_baseline import build_model, prepare_frame
from tune import choose_thresholds, cross_val_scores

from desktop.models_store import STORE, data_file


def feedback_rows(account: str, params: dict) -> pd.DataFrame:
    rows = []
    for label in ("ham", "phishing"):
        d = paths.FEEDBACK / account / label
        files = sorted(d.glob("*.eml")) if d.exists() else []
        if files:
            r = prepare_emails([f.read_bytes() for f in files], params, source=f"fb_{account}",
                               ids=[f.stem for f in files], skip_unreadable=True)
            r["label"], r["is_phishing"], r["y"] = label, int(label == "phishing"), int(label == "phishing")
            rows.append(r)
    return pd.concat(rows) if rows else pd.DataFrame()


# historia skrzynki przy zakładaniu konta: słabe etykiety "bezpieczny"
HISTORY_WEIGHT = 0.3
HISTORY_MAX = 500
# kontrola jakości: minimalna różnica w liczbie maili i poziom istotności
GATE_MIN_COUNT = 3
GATE_ALPHA = 0.15


def history_file(account: str):
    # Zanonimizowane maile z dopasowania do skrzynki, tylko na tym komputerze.
    return paths.PRIVATE / f"history_{account}.csv"


def _public(params):
    df = pd.read_csv(data_file("train_public"), keep_default_na=False, dtype=str, compression="gzip")
    test = pd.read_csv(data_file("test_cert2026"), keep_default_na=False, dtype=str)
    return prepare_frame(df, params["max_body_chars"]), prepare_frame(test, params["max_body_chars"])


def _method(bundle) -> dict:
    # ta sama metoda progów co w modelu bazowym (stare modele: precyzja)
    info = bundle.get("thresholds_info") or {}
    kw = {"method": info.get("method", "precision")}
    if kw["method"] == "fpr":
        kw.update(spam_fpr=info["spam"]["max_ham_fpr"], warning_fpr=info["warning"]["max_ham_fpr"])
    return kw


def _cv_thresholds(params, train, weights, method, n_public):
    # Progi z wyników poza próbą, tylko na danych publicznych (pierwsze n_public wierszy). Oznaczenia klienta to
    # głównie trudne przypadki: liczone tutaj podnosiłyby progi i kontrola jakości odrzucałaby każde uczenie.
    oof = np.array(final_scores(cross_val_scores(params, train, train.iloc[:0], weights), train))
    ch = choose_thresholds(train.y.values[:n_public], oof[:n_public], **method)
    return validate_thresholds(ch["thresholds"]), ch["info"]


def _fit(params, train, weights):
    return build_model(params).fit(train, train.y, clf__sample_weight=weights)


def _actions(model, thresholds, rows):
    s = np.array(final_scores(model.predict_proba(rows)[:, 1], rows))
    return np.array([decide(x, thresholds) for x in s])


def _metrics(model, thresholds, holdout, test):
    act_h, act_t = _actions(model, thresholds, holdout), _actions(model, thresholds, test)
    y = holdout.y.values
    flags = {"ham_spam": act_h[y == 0] == SPAM, "ham_warning": act_h[y == 0] != OK, "phish_spam": act_h[y == 1] == SPAM, "cert_ok": act_t == OK}
    pct = {k: 100 * float(v.mean()) if len(v) else 0.0 for k, v in flags.items()}
    return pct, flags


def _worse(before, after, max_pp, n_min=GATE_MIN_COUNT, alpha=GATE_ALPHA) -> bool:
    # Gorzej tylko, gdy wzrost > max_pp, o co najmniej n_min maili i istotny (test znaków na parach).
    from scipy.stats import binomtest
    up, down = int((~before & after).sum()), int((before & ~after).sum())
    if up - down < n_min or 100 * (up - down) / max(len(before), 1) <= max_pp:
        return False
    return binomtest(up, up + down, 0.5, alternative="greater").pvalue < alpha


def quality_gate(old_flags, new_flags, g=None) -> list:
    g = g or settings.load()["retrain_gate"]
    checks = [("ham_spam", False, g["ham_spam_max_increase"], "bezpieczne→spam"),
              ("ham_warning", False, g["ham_warning_max_increase"], "bezpieczne→ostrzeżenie lub spam"),
              ("phish_spam", True, g["phish_spam_max_decrease"], "phishing→spam"),
              ("cert_ok", False, g["cert_ok_max_increase"], "CERT bez reakcji")]
    problems = []
    for key, invert, max_pp, label in checks:
        b, a = old_flags[key], new_flags[key]
        if invert:
            b, a = ~b, ~a
        if _worse(b, a, max_pp):
            problems.append(f"{label} {100 * old_flags[key].mean():.1f}% → {100 * new_flags[key].mean():.1f}%")
    return problems


def _train_client(account, eng, extra, extra_w, log, kind):
    # Wspólne: przed/po na 20% danych publicznych + CERT, zapis modelu klienta.
    params, method = eng.params, _method(eng.bundle)
    public, test = _public(params)
    public = public.reset_index(drop=True)
    rng = np.random.RandomState(42)
    hold_idx = rng.permutation(len(public))[: len(public) // 5]
    holdout, pub80 = public.loc[hold_idx], public.drop(index=hold_idx)
    extra = extra.reset_index(drop=True)
    extra.index = extra.index + 10_000_000  # rozłączne indeksy

    log("Model 'przed'...")
    w_old = np.ones(len(pub80))
    t_old, _ = _cv_thresholds(params, pub80, w_old, method, len(pub80))
    old, old_f = _metrics(_fit(params, pub80, w_old), t_old, holdout, test)
    log("Model 'po'...")
    with_x = pd.concat([pub80, extra])
    w_new = np.concatenate([np.ones(len(pub80)), extra_w])
    t_new, info = _cv_thresholds(params, with_x, w_new, method, len(pub80))
    new, new_f = _metrics(_fit(params, with_x, w_new), t_new, holdout, test)
    problems = quality_gate(old_f, new_f)
    result = {"kind": kind, "before": old, "after": new, "accepted": not problems, "problems": problems,
              "rows": int(len(extra)), "thresholds_before": t_old, "thresholds_after": t_new,
              "date": time.strftime("%Y-%m-%d %H:%M")}
    if problems:
        log("Douczony model ODRZUCONY (gorszy): " + "; ".join(problems))
        return result
    log("Kontrola jakości przeszła - trening końcowy na wszystkich danych...")
    full = pd.concat([public, extra])
    w_full = np.concatenate([np.ones(len(public)), extra_w])
    final = _fit(params, full, w_full)
    bundle = {**{k: v for k, v in eng.bundle.items() if k not in ("model", "thresholds", "thresholds_info")},
              "model": final, "thresholds": t_new, "thresholds_info": info, "client": account,
              "retrain": result, "base_model": eng.bundle.get("base_model", eng.file.name)}
    f = STORE / f"client_{account}_{time.strftime('%Y%m%d_%H%M')}.joblib"
    joblib.dump(bundle, f, compress=3)
    save_engine({"type": "ml", "model_file": f.name})
    log(f"Nowy model klienta: {f.name}, progi {t_new}")
    result["model_file"] = f.name
    return result


def _ml_engine():
    eng = load_engine()
    if not isinstance(eng, MLEngine):
        raise RuntimeError("Douczanie dotyczy modelu ML - dla modelu AI użyj ponownej kalibracji")
    return eng


def retrain_ml(account: str, log=print) -> dict:
    eng = _ml_engine()
    fb = feedback_rows(account, eng.params)
    if fb.empty:
        raise RuntimeError("Brak oznaczeń tego konta - nie ma na czym douczać")
    log(f"Oznaczenia klienta: {int((fb.y == 0).sum())} bezpiecznych, {int((fb.y == 1).sum())} phishing")
    w = np.full(len(fb), float(settings.get("feedback", "client_repeat")))
    f = history_file(account)
    if f.exists():  # bez tego douczenie kasowałoby wcześniejsze dopasowanie do skrzynki
        hist = prepare_frame(pd.read_csv(f, keep_default_na=False, dtype=str), eng.params["max_body_chars"])
        hist = hist[~hist["body"].isin(set(fb["body"]))]  # oznaczenie użytkownika jest ważniejsze
        fb_and_hist = pd.concat([fb, hist])
        w = np.concatenate([w, np.full(len(hist), HISTORY_WEIGHT)])
    else:
        fb_and_hist = fb
    res = _train_client(account, eng, fb_and_hist, w, log, "feedback")
    res["feedback"] = int(len(fb))
    return res


def history_ham(model, thresholds, rows) -> pd.DataFrame:
    # Maile z historii, które można uznać za bezpieczne: poniżej progu ostrzeżenia, bez listy CERT i groźnych załączników.
    s = np.array(final_scores(model.predict_proba(rows)[:, 1], rows))
    keep = s < thresholds["warning"]  # maile z ostrzeżeniem nie są uczone jako bezpieczne
    keep &= np.array([not blocklisted(link_hosts(r) + [sender_host(r)]) for _, r in rows.iterrows()])
    keep &= np.array([attachment_risk(a)[0] == "none" for a in rows["attachment_names"]])
    out = rows[keep].copy()
    out["label"], out["is_phishing"], out["y"] = "ham", 0, 0
    return out


def adapt_to_history(account: str, emails: list, log=print) -> dict:
    # Szybkie dopasowanie przy zakładaniu konta: ostatnie maile jako słabe "bezpieczne".
    eng = _ml_engine()
    emails = list(emails)[-HISTORY_MAX:]
    if not emails:
        raise RuntimeError("Brak maili w historii skrzynki")
    rows = prepare_emails(emails, eng.params, source=f"hist_{account}", skip_unreadable=True)
    ham = history_ham(eng.bundle["model"], eng.thresholds, rows)
    log(f"Historia: {len(rows)} maili, jako bezpieczne {len(ham)} (pominięto {len(rows) - len(ham)} podejrzanych)")
    if len(ham) < 20:
        raise RuntimeError("Za mało bezpiecznych maili w historii, by dopasować model")
    res = _train_client(account, eng, ham, np.full(len(ham), HISTORY_WEIGHT), log, "history")
    history_file(account).parent.mkdir(parents=True, exist_ok=True)
    paths.write_atomic(history_file(account), ham[[c for c in OUTPUT_FIELDS if c in ham]].to_csv(index=False))
    res["history"] = {"emails": len(rows), "used": int(len(ham)), "weight": HISTORY_WEIGHT}
    return res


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
