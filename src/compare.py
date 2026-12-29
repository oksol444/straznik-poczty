# Porównanie wariantów modelu na tych samych podziałach, każdy z własnymi progami.

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.metrics import precision_recall_curve, roc_auc_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parent))
from decision import OK, SPAM, WARNING, decide  # noqa: E402
from scoring import final_scores  # noqa: E402
from train_baseline import (DEFAULT_DATA, REPORTS, TEST_ONLY_SOURCES, TRAIN_ONLY_SOURCES,  # noqa: E402
                            build_model, load, load_params, set_text, strat_key)
from tune import TARGET_PRECISION, TARGET_PRECISION_WARNING, cross_val_scores, cv_threshold  # noqa: E402

N_SEEDS = 5
VARIANTS = {
    "base": {"engineered_features": False},
    "eng": {"engineered_features": True},  # + cechy marki i linków
    "eng_trust": {"engineered_features": True, "_trust": True},  # + zaufani nadawcy
    # + embeddingi z różną wagą
    "e5": {"engineered_features": True, "_trust": True, "embedding_model": "intfloat/multilingual-e5-base"},
    "e5x2": {"engineered_features": True, "_trust": True, "embedding_model": "intfloat/multilingual-e5-base",
             "embedding_scale": 2.0},
    "e5x3": {"engineered_features": True, "_trust": True, "embedding_model": "intfloat/multilingual-e5-base",
             "embedding_scale": 3.0},
}
PROCESSED = Path(__file__).resolve().parent.parent / "data" / "processed"


def moje_halves(df: pd.DataFrame):
    # Własne maile: starsza połowa jako historia, nowsza do oceny.
    from email.utils import parsedate_to_datetime
    raw = pd.read_csv(PROCESSED / "moje.csv", keep_default_na=False, dtype=str)[["id", "date"]]

    def ts(s):
        try:
            return parsedate_to_datetime(s).timestamp()
        except Exception:
            return np.nan
    dates = dict(zip("moje/" + raw["id"].str.split("/", n=1).str[1], raw["date"].map(ts)))
    moje = df[df.source == "moje"].copy()
    moje["_ts"] = moje["id"].map(dates)
    moje = moje.sort_values("_ts", na_position="first")
    half = len(moje) // 2
    return moje.iloc[:half], moje.iloc[half:]


def score(model, rows, trusted=None) -> np.ndarray:
    return np.array(final_scores(model.predict_proba(rows)[:, 1], rows, trusted=trusted))


def run_variant(name: str, df: pd.DataFrame) -> dict:
    from trusted_senders import TrustedSenders
    variant = VARIANTS[name]
    params = {**load_params(), **{k: v for k, v in variant.items() if not k.startswith("_")}}
    df = set_text(df, params["max_body_chars"])
    moje_hist, moje_eval = moje_halves(df)
    trusted = TrustedSenders.from_history(moje_hist) if variant.get("_trust") else None
    cert = df[df.source.isin(TEST_ONLY_SOURCES)]
    trainable = df[~df.source.isin(TEST_ONLY_SOURCES)]
    synth = trainable[trainable.source.isin(TRAIN_ONLY_SOURCES)]
    main = trainable[~trainable.source.isin(TRAIN_ONLY_SOURCES)]

    oof = np.array(final_scores(cross_val_scores(params, main, synth), main))
    thr = {"spam": cv_threshold(main.y.values, oof, TARGET_PRECISION)[0],
           "warning": cv_threshold(main.y.values, oof, TARGET_PRECISION_WARNING)[0]}
    out = {"thresholds": thr}

    split_rows = []
    for seed in range(N_SEEDS):
        tr, te = train_test_split(main, test_size=0.2, random_state=seed, stratify=strat_key(main))
        tr = pd.concat([tr, synth])
        p = score(build_model(params).fit(tr, tr.y), te, trusted)
        prec, rec, _ = precision_recall_curve(te.y, p)
        ok = rec[:-1][prec[:-1] >= 0.99]
        ham = te.y.values == 0
        split_rows.append({"auc": roc_auc_score(te.y, p), "recall_p99": float(ok.max()) if len(ok) else 0.0,
                           "ham_spam": float((p[ham] >= thr["spam"]).mean()),
                           "ham_warning_or_spam": float((p[ham] >= thr["warning"]).mean()),
                           "phish_spam": float((p[~ham] >= thr["spam"]).mean())})
    out.update(pd.DataFrame(split_rows).mean().to_dict())

    # CERT 2026
    full = build_model(params).fit(trainable, trainable.y)
    acts = [decide(s, thr) for s in score(full, cert, trusted)]
    out.update({f"cert_{a}": acts.count(a) / len(acts) for a in (SPAM, WARNING, OK)})

    # własna skrzynka, której model nie widział
    tr = trainable[trainable.source != "moje"]
    acts = [decide(s, thr) for s in score(build_model(params).fit(tr, tr.y), moje_eval, trusted)]
    out.update({"moje_unseen_spam": acts.count(SPAM) / len(acts), "moje_unseen_warning": acts.count(WARNING) / len(acts)})
    if trusted is not None:
        out["moje_eval_trusted_share"] = float(np.mean([trusted.is_trusted(r) for _, r in moje_eval.iterrows()]))
        out["phishing_trusted_count"] = int(sum(trusted.is_trusted(r) for _, r in df[df.y == 1].iterrows()))

    # polski PhishPLENS, którego model nie widział
    tr, te = trainable[trainable.source != "phishplens"], trainable[trainable.source == "phishplens"]
    p = score(build_model(params).fit(tr, tr.y), te, trusted)
    pl = (te.language == "pl").values
    out["pp_pl_unseen_recall"] = float((p[pl & (te.y.values == 1)] >= thr["warning"]).mean())
    out["pp_pl_unseen_ham_flagged"] = float((p[pl & (te.y.values == 0)] >= thr["warning"]).mean())
    return out


ROWS = [  # (klucz, opis, czy wyżej = lepiej)
    ("auc", "AUC (5 podziałów)", True),
    ("recall_p99", "wykrywalność przy precyzji 99%", True),
    ("phish_spam", "phishing → spam (próg spam)", True),
    ("ham_spam", "bezpieczne → spam", False),
    ("ham_warning_or_spam", "bezpieczne → ostrzeżenie lub spam", False),
    ("cert_spam", "CERT 2026 → spam", True),
    ("cert_ok", "CERT 2026 → bez reakcji", False),
    ("moje_unseen_spam", "Twoje maile (model ich nie znał) → spam", False),
    ("moje_unseen_warning", "Twoje maile (model ich nie znał) → ostrzeżenie", False),
    ("pp_pl_unseen_recall", "PhishPLENS/pl (nieznany) phishing wykryty", True),
    ("pp_pl_unseen_ham_flagged", "PhishPLENS/pl (nieznany) bezpieczne oznaczone", False),
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Porównanie wariantów modelu na tych samych podziałach i miarach (każdy z własnymi progami).", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("variants", nargs="+", choices=list(VARIANTS))
    args = ap.parse_args()
    df = load(DEFAULT_DATA)
    res = dict(zip(args.variants, Parallel(n_jobs=len(args.variants))(delayed(run_variant)(v, df) for v in args.variants)))

    names = args.variants
    lines = ["| miara | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    lines.append("| progi spam / ostrzeżenie | " + " | ".join(
        f"{res[n]['thresholds']['spam']:.2f} / {res[n]['thresholds']['warning']:.2f}" for n in names) + " |")
    for key, label, _ in ROWS:
        fmt = (lambda v: f"{v:.3f}") if key == "auc" else (lambda v: f"{100 * v:.1f}%")
        lines.append(f"| {label} | " + " | ".join(fmt(res[n][key]) for n in names) + " |")
    for n in names:
        if "moje_eval_trusted_share" in res[n]:
            lines.append(f"\n{n}: zaufani nadawcy obejmują {100 * res[n]['moje_eval_trusted_share']:.1f}% Twoich "
                         f"późniejszych maili; maili phishingowych uznanych za zaufane: {res[n]['phishing_trusted_count']}")
    table = "\n".join(lines)
    print(table)
    REPORTS.mkdir(exist_ok=True)
    tag = "_vs_".join(names)
    (REPORTS / f"compare_{tag}.md").write_text(table + "\n", encoding="utf-8")
    (REPORTS / f"compare_{tag}.json").write_text(json.dumps(res, indent=2, default=float), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
