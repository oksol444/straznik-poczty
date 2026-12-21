"""Strojenie parametrów i progów. Wynik: models/best_params.json i reports/tuning_*.

Ocena: walidacja krzyżowa, fałszywe alarmy na nieznanej skrzynce i polski PhishPLENS.
Progi: spam = precyzja >= 99%, ostrzeżenie = precyzja >= 95% (na wyniku z regułami).

Użycie:
    .venv/Scripts/python src/tune.py [--quick | --threshold-only]
"""

import argparse
import itertools
import json
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.metrics import f1_score, precision_recall_curve, roc_auc_score
from sklearn.model_selection import StratifiedKFold

sys.path.insert(0, str(Path(__file__).resolve().parent))
from train_baseline import (BEST_PARAMS_FILE, DEFAULT_DATA, DEFAULT_PARAMS, REPORTS, TEST_ONLY_SOURCES,  # noqa: E402
                            TRAIN_ONLY_SOURCES, build_model, load, set_text, strat_key)

from scoring import final_scores  # noqa: E402

SEED = 42
N_FOLDS = 4
# wymagana precyzja dla progów spam i ostrzeżenie
TARGET_PRECISION = 0.99
TARGET_PRECISION_WARNING = 0.95
GRID = {
    "C": [0.25, 0.5, 1.0, 2.0, 4.0, 8.0],
    "word_ngram": [[1, 1], [1, 2], [1, 3]],
    "char_ngram": [[3, 5], [2, 5], [3, 6]],
    "min_df": [2, 5],
    "max_body_chars": [2000, 5000],
}


def cv_threshold(y, scores, target_precision: float = TARGET_PRECISION):
    """Najniższy próg z precyzją >= target_precision.
    Zwraca (próg, precyzja, wykrywalność, % bezpiecznych oznaczonych)."""
    prec, rec, thr = precision_recall_curve(y, scores)
    ok = np.where(prec[:-1] >= target_precision)[0]
    if not len(ok):
        return 1.0, float("nan"), 0.0, 0.0
    i = ok[np.argmax(rec[:-1][ok])]
    t = float(thr[i])
    return t, float(prec[i]), float(rec[i]), float((scores[y == 0] >= t).mean())


def cross_val_scores(params: dict, main: pd.DataFrame, synth: pd.DataFrame) -> np.ndarray:
    """Wyniki out-of-fold."""
    oof = np.zeros(len(main))
    for tr_idx, te_idx in StratifiedKFold(N_FOLDS, shuffle=True, random_state=SEED).split(main, strat_key(main).values):
        tr = pd.concat([main.iloc[tr_idx], synth])
        oof[te_idx] = build_model(params).fit(tr, tr.y).predict_proba(main.iloc[te_idx])[:, 1]
    return oof


def split_sources(df: pd.DataFrame, params: dict):
    df = set_text(df, params["max_body_chars"])
    trainable = df[~df.source.isin(TEST_ONLY_SOURCES)]
    synth = trainable[trainable.source.isin(TRAIN_ONLY_SOURCES)]
    main = trainable[~trainable.source.isin(TRAIN_ONLY_SOURCES)]
    return trainable, synth, main


def evaluate(params: dict, df: pd.DataFrame) -> dict:
    """Ocena jednej kombinacji parametrów."""
    t0 = time.time()
    trainable, synth, main = split_sources(df, params)

    # walidacja krzyżowa
    oof = cross_val_scores(params, main, synth)
    y = main.y.values
    pred = oof >= 0.5
    prec, rec, _ = precision_recall_curve(y, oof)
    ok = rec[:-1][prec[:-1] >= 0.99]
    # progi na wyniku z regułami, jak w aplikacji
    final = np.array(final_scores(oof, main))
    thr, thr_prec, thr_rec, thr_fp = cv_threshold(y, final, TARGET_PRECISION)
    wthr, wthr_prec, wthr_rec, wthr_fp = cv_threshold(y, final, TARGET_PRECISION_WARNING)
    out = {
        "cv_f1": f1_score(y, pred),
        "cv_auc": roc_auc_score(y, oof),
        "cv_recall": pred[y == 1].mean(),
        "cv_fp": pred[y == 0].mean(),
        "cv_recall_at_p99": float(ok.max()) if len(ok) else 0.0,
        "thr_p99": thr, "thr_precision": thr_prec, "thr_recall": thr_rec, "thr_fp": thr_fp,
        "thr_p95": wthr, "wthr_precision": wthr_prec, "wthr_recall": wthr_rec, "wthr_fp": wthr_fp,
    }

    # nieznana skrzynka
    if "moje" in set(trainable.source):
        tr, te = trainable[trainable.source != "moje"], trainable[trainable.source == "moje"]
        p = build_model(params).fit(tr, tr.y).predict_proba(te)[:, 1]
        out["moje_fp"] = float((p >= 0.5).mean())
    else:
        out["moje_fp"] = float("nan")

    # trening bez PhishPLENS
    tr, te = trainable[trainable.source != "phishplens"], trainable[trainable.source == "phishplens"]
    p = build_model(params).fit(tr, tr.y).predict_proba(te)[:, 1]
    pl = (te.language == "pl").values
    yp, pp = te.y.values[pl], p[pl] >= 0.5
    out["pp_pl_recall"] = float(pp[yp == 1].mean())
    out["pp_pl_fp"] = float(pp[yp == 0].mean())
    out["pp_pl_bal_acc"] = (out["pp_pl_recall"] + (1 - out["pp_pl_fp"])) / 2

    parts = [out["cv_f1"], out["pp_pl_bal_acc"]] + ([] if np.isnan(out["moje_fp"]) else [1 - out["moje_fp"]])
    out["score"] = float(np.mean(parts))
    out["seconds"] = round(time.time() - t0, 1)
    return {**{k: json.dumps(v) if isinstance(v, list) else v for k, v in params.items()}, **out}


def threshold_record(spam: tuple, warning: tuple) -> dict:
    """Słownik progów spam i warning."""
    def one(vals, target, action):
        thr, prec, rec, fp = vals
        return {"value": round(thr, 4), "target_precision": target, "cv_precision": prec, "cv_recall": rec,
                "cv_ham_flagged": fp, "action": action}
    return {
        "spam": one(spam, TARGET_PRECISION, "przenieś do spamu"),
        "warning": one(warning, TARGET_PRECISION_WARNING, "zostaw w skrzynce z ostrzeżeniem w temacie"),
        "note": f"Progi z {N_FOLDS}-krotnej walidacji krzyżowej na wyniku model + reguły załączników. "
                "Aplikacja MUSI stosować je przez src/decision.py.",
    }


def threshold_only() -> int:
    """Tylko progi dla obecnych parametrów."""
    from train_baseline import load_params
    params = load_params()
    df = load(DEFAULT_DATA, params["max_body_chars"])
    _, synth, main = split_sources(df, params)
    print(f"Walidacja krzyżowa ({N_FOLDS} podziały) dla parametrów: {params}")
    oof = cross_val_scores(params, main, synth)
    final = np.array(final_scores(oof, main))
    spam = cv_threshold(main.y.values, final, TARGET_PRECISION)
    warning = cv_threshold(main.y.values, final, TARGET_PRECISION_WARNING)
    for name, (thr, prec, rec, fp), target in [("spam", spam, TARGET_PRECISION),
                                               ("ostrzeżenie", warning, TARGET_PRECISION_WARNING)]:
        print(f"Próg „{name}” (precyzja ≥{target:.0%}): {thr:.3f}  "
              f"(precyzja {prec:.3f}, wykrywalność {rec:.3f}, bezpieczne oznaczone {100 * fp:.2f}%)")
    data = json.loads(BEST_PARAMS_FILE.read_text(encoding="utf-8")) if BEST_PARAMS_FILE.exists() else {"params": params}
    data.pop("threshold", None)  # stary format (jeden próg)
    data["thresholds"] = threshold_record(spam, warning)
    BEST_PARAMS_FILE.parent.mkdir(exist_ok=True)
    BEST_PARAMS_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Zapisano progi do {BEST_PARAMS_FILE}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="tylko 30 losowych kombinacji")
    ap.add_argument("--threshold-only", action="store_true",
                    help="bez siatki: tylko próg z walidacji krzyżowej dla obecnych parametrów (~1 min)")
    ap.add_argument("--jobs", type=int, default=-2, help="liczba procesów (domyślnie: wszystkie rdzenie - 1)")
    args = ap.parse_args()
    if args.threshold_only:
        return threshold_only()

    df = load(DEFAULT_DATA)
    keys = list(GRID)
    configs = [dict(zip(keys, vals)) for vals in itertools.product(*GRID.values())]
    configs = [{**DEFAULT_PARAMS, **c} for c in configs]
    if args.quick:
        configs = random.Random(SEED).sample(configs, 30)
    default = dict(DEFAULT_PARAMS)
    if default not in configs:
        configs.insert(0, default)
    print(f"Sprawdzam {len(configs)} kombinacji × {N_FOLDS + 2} trenowań "
          f"(bez CERT; źródła: {', '.join(sorted(set(df.source) - TEST_ONLY_SOURCES))})")

    t0 = time.time()
    rows = Parallel(n_jobs=args.jobs, verbose=5)(delayed(evaluate)(c, df) for c in configs)
    print(f"Gotowe w {(time.time() - t0) / 60:.1f} min")

    res = pd.DataFrame(rows).sort_values("score", ascending=False).reset_index(drop=True)
    default_key = {k: json.dumps(v) if isinstance(v, list) else v for k, v in default.items()}
    is_default = np.logical_and.reduce([res[k] == v for k, v in default_key.items()])
    res["default"] = is_default

    REPORTS.mkdir(exist_ok=True)
    res.to_csv(REPORTS / "tuning_results.csv", index=False)

    show = ["score", "cv_f1", "thr_p99", "thr_recall", "thr_p95", "wthr_recall", "moje_fp", "pp_pl_recall",
            "pp_pl_fp", *keys]
    fmt = res.copy()
    for c in ["cv_f1", "cv_recall_at_p99", "score", "thr_p99", "thr_recall", "thr_p95", "wthr_recall"]:
        fmt[c] = fmt[c].map(lambda v: f"{v:.3f}")
    for c in ["moje_fp", "pp_pl_recall", "pp_pl_fp"]:
        fmt[c] = fmt[c].map(lambda v: f"{100 * v:.1f}%")
    top = fmt.head(10)[show]
    dflt = fmt[res.default][show]
    print("\nNajlepsze 10:")
    print(top.to_string(index=True))
    print("\nParametry domyślne (miejsce w rankingu: %d):" % (dflt.index[0] + 1))
    print(dflt.to_string(index=False))

    best = res.iloc[0]
    best_params = {k: (json.loads(best[k]) if isinstance(best[k], str) else best[k].item()
                       if hasattr(best[k], "item") else best[k]) for k in DEFAULT_PARAMS}
    BEST_PARAMS_FILE.parent.mkdir(exist_ok=True)
    BEST_PARAMS_FILE.write_text(json.dumps({
        "params": best_params,
        "metrics": {k: float(best[k]) for k in ["score", "cv_f1", "cv_recall_at_p99", "moje_fp",
                                                 "pp_pl_recall", "pp_pl_fp"]},
        "default_metrics": {k: float(res[res.default].iloc[0][k]) for k in ["score", "cv_f1", "moje_fp",
                                                                              "pp_pl_recall", "pp_pl_fp"]},
        "thresholds": threshold_record(
            tuple(float(best[k]) for k in ["thr_p99", "thr_precision", "thr_recall", "thr_fp"]),
            tuple(float(best[k]) for k in ["thr_p95", "wthr_precision", "wthr_recall", "wthr_fp"])),
        "note": "Wybrane przez src/tune.py. Usuń ten plik albo użyj --default-params, by wrócić do domyślnych.",
    }, indent=2, ensure_ascii=False), encoding="utf-8")

    def as_table(frame: pd.DataFrame) -> str:
        cols = list(frame.columns)
        lines = ["| # | " + " | ".join(cols) + " |", "|" + "---|" * (len(cols) + 1)]
        lines += [f"| {i + 1} | " + " | ".join(str(v) for v in row) + " |" for i, row in zip(frame.index, frame.values)]
        return "\n".join(lines) + "\n"

    md = ["# Strojenie parametrów\n\n",
          f"{len(configs)} kombinacji, {N_FOLDS}-krotna walidacja krzyżowa + 2 testy przenoszenia. "
          "Zbiór CERT nie był używany.\n\n",
          "score = średnia z (F1 walidacji, 1 − % Twoich maili oznaczonych gdy model ich nie znał, "
          "zrównoważona trafność na polskim PhishPLENS gdy model go nie znał)\n\n",
          "## Najlepsze 10\n\n", as_table(top), "\n",
          f"## Parametry domyślne (miejsce {dflt.index[0] + 1} z {len(res)})\n\n", as_table(dflt), "\n",
          f"Zapisano najlepsze parametry: `{BEST_PARAMS_FILE.name}`: `{json.dumps(best_params)}`\n"]
    (REPORTS / "tuning_report.md").write_text("".join(md), encoding="utf-8")
    print(f"\nNajlepsze parametry zapisane do {BEST_PARAMS_FILE} - train_baseline.py użyje ich automatycznie.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
