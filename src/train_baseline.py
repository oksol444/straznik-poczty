# Trening modelu, raport z testów i zapis do models/.

import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (confusion_matrix, f1_score, precision_recall_curve, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from attachment_rules import attachment_risk  # noqa: E402
from scoring import final_scores  # noqa: E402
from decision import OK, SPAM, WARNING, decide, validate_thresholds  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = PROJECT_ROOT / "data" / "processed" / "dataset_clean.csv"
MODELS = PROJECT_ROOT / "models"
REPORTS = PROJECT_ROOT / "reports"
SEED = 42
MAX_BODY_CHARS = 5000
THRESHOLD = 0.5
# cert_pl tylko do testu, synth_pl tylko do treningu
TEST_ONLY_SOURCES = {"cert_pl"}
TRAIN_ONLY_SOURCES = {"synth_pl"}


# Domyślne parametry; tune.py zapisuje lepsze do models/best_params.json.
DEFAULT_PARAMS = {
    "C": 4.0,  # mniejsze = prostszy model
    "word_ngram": [1, 2],
    "char_ngram": [3, 5],  # fragmenty słów
    "min_df": 2,
    "max_features": 100_000,
    "max_body_chars": MAX_BODY_CHARS,
    "engineered_features": True,  # cechy marki i linków
    "embedding_model": "intfloat/multilingual-e5-base",
    "embedding_scale": 3.0,  # waga embeddingów (3 wypadło najlepiej)
}
BEST_PARAMS_FILE = Path(__file__).resolve().parent.parent / "models" / "best_params.json"


# dane i cechy
def set_text(df: pd.DataFrame, max_body_chars: int) -> pd.DataFrame:
    df = df.copy()
    df["text"] = df["subject"] + "\n" + df["body"].str.slice(0, int(max_body_chars))
    return df


def load(path: Path, max_body_chars: int = MAX_BODY_CHARS) -> pd.DataFrame:
    return prepare_frame(pd.read_csv(path, keep_default_na=False, dtype=str), max_body_chars)


def prepare_frame(df: pd.DataFrame, max_body_chars: int = MAX_BODY_CHARS) -> pd.DataFrame:
    # Oczyszczone wiersze -> kolumny wejściowe modelu (trening i aplikacja).
    df = df.copy()
    df["y"] = pd.to_numeric(df["is_phishing"], errors="coerce").fillna(0).astype(int)
    df["source"] = df["id"].str.split("/").str[0]
    df["group"] = df["source"] + "/" + df["language"]
    df["text"] = df["subject"] + "\n" + df["body"].str.slice(0, int(max_body_chars))

    def meta(r):
        toks = [f"from:{r.from_domain or 'none'}"]
        toks += [f"url:{d}" for d in r.url_domains.split()[:30]]
        toks += [f"att:{a.rsplit('.', 1)[-1].lower()[:10]}" for a in r.attachment_names.split("; ") if a]
        return " ".join(toks)

    df["meta"] = [meta(r) for r in df.itertuples()]
    df["reply_to_differs"] = df["reply_to_differs"].astype(float)
    df["num_urls"] = df["num_urls"].astype(float)
    return df


# Oznaczenia użytkowników są powtarzane w treningu, żeby miały większy wpływ.
import settings  # noqa: E402


def upweight_feedback(df: pd.DataFrame, client: str | None = None) -> pd.DataFrame:
    # Powtarza oznaczenia użytkowników (tylko w danych treningowych).
    fb = df.source.str.startswith("fb_")
    if not fb.any():
        return df
    rep, crep = settings.get("feedback", "repeat"), settings.get("feedback", "client_repeat")
    reps = np.where(df.source == f"fb_{client}", crep, np.where(fb, rep, 1))
    return df.loc[df.index.repeat(reps)]


def strat_key(df: pd.DataFrame, min_count: int = 5) -> pd.Series:
    # Klucz podziału warstwowego; zbyt małe grupy łączone z największą o tej samej etykiecie.
    key = df["group"] + "|" + df["y"].astype(str)
    counts = key.value_counts()
    largest = {y: counts[[k for k in counts.index if k.endswith(f"|{y}")]].idxmax() for y in df["y"].unique()}
    small = key.map(counts) < min_count
    return key.where(~small, df["y"].map(largest))


from features import (ENGINEERED_COLUMNS, NUMERIC_V2_COLUMNS, EmbeddingFeatures, MetaTokens,  # noqa: E402
                      engineered, engineered_names, numeric, numeric_names, numeric_v2, numeric_v2_names)


def load_thresholds(use_default: bool = False):
    if use_default or not BEST_PARAMS_FILE.exists():
        return None
    t = json.loads(BEST_PARAMS_FILE.read_text(encoding="utf-8")).get("thresholds")
    if not t:
        return None
    return validate_thresholds({"spam": t["spam"]["value"], "warning": t["warning"]["value"]})


def load_params(use_default: bool = False) -> dict:
    params = dict(DEFAULT_PARAMS)
    if not use_default and BEST_PARAMS_FILE.exists():
        params.update(json.loads(BEST_PARAMS_FILE.read_text(encoding="utf-8")).get("params", {}))
    return params


def build_model(params: dict | None = None) -> Pipeline:
    p = {**DEFAULT_PARAMS, **(params or {})}
    # wersja 2: meta bez artefaktów źródeł, liczba linków w przedziałach, Reply-To po domenie
    meta_v2 = [
        ("meta", MetaTokens(p.get("meta_domains", "multi_source"), p.get("meta_min_sources", 2)), ["meta", "source"]),
        ("num", FunctionTransformer(numeric_v2, feature_names_out=numeric_v2_names), NUMERIC_V2_COLUMNS),
    ]
    features = ColumnTransformer([
        ("words", TfidfVectorizer(ngram_range=tuple(p["word_ngram"]), min_df=p["min_df"],
                                  max_features=p["max_features"], sublinear_tf=True, lowercase=True), "text"),
        # n-gramy znakowe łapią literówki typu "paypa1"
        ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=tuple(p["char_ngram"]),
                                  min_df=max(3, p["min_df"]), max_features=p["max_features"],
                                  sublinear_tf=True), "text"),
    ] + (meta_v2 if p.get("features_version", 1) >= 2 else [
        ("meta", TfidfVectorizer(token_pattern=r"\S+", lowercase=True, min_df=2), "meta"),
        ("num", FunctionTransformer(numeric, feature_names_out=numeric_names), ["reply_to_differs", "num_urls"]),
    ]) + ([("eng", FunctionTransformer(engineered, feature_names_out=engineered_names), ENGINEERED_COLUMNS)]
         if p.get("engineered_features") else [])
      + ([("emb", EmbeddingFeatures(p["embedding_model"], p.get("embedding_scale", 1.0)), ["text"])]
         if p.get("embedding_model") else []))
    clf = LogisticRegression(C=p["C"], class_weight="balanced", max_iter=3000, solver="liblinear")
    return Pipeline([("features", features), ("clf", clf)])


# metryki
def metrics(y, p, thr=THRESHOLD) -> dict:
    pred = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    out = {
        "n": int(len(y)), "phishing": int(y.sum()), "ham": int((1 - y).sum()),
        "precision": precision_score(y, pred, zero_division=0),
        "recall": recall_score(y, pred, zero_division=0),
        "f1": f1_score(y, pred, zero_division=0),
        "false_positives": int(fp), "false_negatives": int(fn),
        "ham_wrongly_flagged_%": 100 * fp / max(tn + fp, 1),
    }
    out["auc"] = roc_auc_score(y, p) if len(set(y)) == 2 else float("nan")
    nan = float("nan")
    if tp + fn == 0:  # brak phishingu w grupie
        out.update(precision=nan, recall=nan, f1=nan)
    if tn + fp == 0:
        out["ham_wrongly_flagged_%"] = nan
    return out


def table(rows: dict) -> str:
    cols = ["n", "phishing", "ham", "precision", "recall", "f1", "auc", "false_positives",
            "false_negatives", "ham_wrongly_flagged_%"]
    head = "| grupa | " + " | ".join(cols) + " |\n|" + "---|" * (len(cols) + 1) + "\n"
    body = ""
    for name, m in rows.items():
        cells = [("–" if np.isnan(m[c]) else f"{m[c]:.1f}" if c == "ham_wrongly_flagged_%" else f"{m[c]:.3f}")
                 if isinstance(m[c], float) else str(m[c]) for c in cols]
        body += f"| {name} | " + " | ".join(cells) + " |\n"
    return head + body


def per_group(df, p) -> dict:
    rows = {"RAZEM": metrics(df.y.values, p)}
    for key in ("source", "group"):
        for g in sorted(df[key].unique()):
            m = (df[key] == g).values
            if key == "group" and df.loc[m, "source"].nunique() == 1 and \
                    df[df.source == df.loc[m, "source"].iloc[0]].group.nunique() == 1:
                continue
            rows[g] = metrics(df.y.values[m], p[m])
    return rows


def top_features(model: Pipeline, k=25):
    names = model.named_steps["features"].get_feature_names_out()
    coef = model.named_steps["clf"].coef_[0]
    order = np.argsort(coef)
    return ([(names[i], round(float(coef[i]), 2)) for i in order[:k]],
            [(names[i], round(float(coef[i]), 2)) for i in order[::-1][:k]])


def main() -> int:
    ap = argparse.ArgumentParser(description="Trening modelu TF-IDF + regresja logistyczna, raport z testów i zapis do models/.", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA)
    ap.add_argument("--default-params", action="store_true",
                    help="ignoruj models/best_params.json i użyj parametrów domyślnych")
    ap.add_argument("--client", help="model dla klienta: jego oznaczenia (fb_<klient>) z wagą feedback.client_repeat, "
                                     "zapis do models/client_<klient>.joblib")
    ap.add_argument("--model-out", type=Path, help="zapisz model w tym pliku zamiast w models/")
    args = ap.parse_args()

    params = load_params(args.default_params)
    source = "domyślne" if args.default_params or not BEST_PARAMS_FILE.exists() else "models/best_params.json"
    print(f"Parametry ({source}): {params}")
    df = load(args.data, params["max_body_chars"])
    print(f"Wczytano {len(df)} maili: phishing={df.y.sum()}, ham={(1 - df.y).sum()}")
    report = ["# Model bazowy: TF-IDF + regresja logistyczna\n",
              f"Dane: `{args.data.relative_to(PROJECT_ROOT)}`, {len(df)} maili "
              f"(phishing={df.y.sum()}, ham={(1 - df.y).sum()}). Próg decyzji: {THRESHOLD}.\n",
              f"\nParametry ({source}): `{json.dumps(params)}`\n"]
    results = {"params": params}

    cert = df[df.source.isin(TEST_ONLY_SOURCES)]
    synth = df[df.source.isin(TRAIN_ONLY_SOURCES)]
    trainable = df[~df.source.isin(TEST_ONLY_SOURCES)]
    main = trainable[~trainable.source.isin(TRAIN_ONLY_SOURCES)]

    # podział 80/20
    train_split, test = train_test_split(main, test_size=0.2, random_state=SEED, stratify=strat_key(main))
    train = upweight_feedback(pd.concat([train_split, synth]), args.client)
    model = build_model(params).fit(train, train.y)
    p_test = model.predict_proba(test)[:, 1]
    rows = per_group(test, p_test)
    results["main_split"] = rows
    print("\n[1] Podział 80/20 - zbiór testowy")
    print(table(rows))
    report += ["## 1. Podział 80/20 (zbiór testowy)\n", table(rows)]

    # progi z tune.py, stosowane przez decision.py
    thresholds = load_thresholds(args.default_params)
    results["thresholds"] = thresholds
    if thresholds is None:
        line = ("UWAGA: brak progów decyzji w models/best_params.json. Uruchom "
                "`.venv/Scripts/python src/tune.py --threshold-only`. Bez nich model NIE będzie "
                "używalny w aplikacji (src/decision.py odmówi działania).")
        print(line + "\n")
        report.append("\n" + line + "\n")
    else:
        dec_rows = {}
        p_rules_test = np.array(final_scores(p_test, test))
        groups = {"phishing (test)": test[test.y == 1], "bezpieczne (test)": test[test.y == 0],
                  "Twoje maile (test)": test[test.source == "moje"], "CERT 2026 (tylko test)": cert}
        for gname, g in groups.items():
            if not len(g):
                continue
            sc = np.array(final_scores(model.predict_proba(g)[:, 1], g))
            acts = [decide(s, thresholds) for s in sc]
            dec_rows[gname] = {a: acts.count(a) / len(acts) for a in (SPAM, WARNING, OK)} | {"n": len(acts)}
        results["decisions"] = dec_rows
        head = (f"Progi: spam ≥ {thresholds['spam']:.2f} (precyzja ≥99%), ostrzeżenie ≥ {thresholds['warning']:.2f} "
                "(precyzja ≥95%), z walidacji krzyżowej.\n\n"
                "| grupa | n | do spamu | ostrzeżenie | bez zmian |\n|---|---|---|---|---|\n")
        body = "".join(f"| {g} | {d['n']} | {100 * d[SPAM]:.1f}% | {100 * d[WARNING]:.1f}% | {100 * d[OK]:.1f}% |\n"
                       for g, d in dec_rows.items())
        print("[1a] Decyzje filtra (src/decision.py)\n" + head + body)
        report += ["\n## 1a. Decyzje filtra (dwa progi, src/decision.py)\n\n", head, body]

    # CERT: sam model i model z regułami
    if len(cert):
        hp_thr = thresholds["spam"] if thresholds else THRESHOLD
        base_name = "model (z wygenerowanymi)" if len(synth) else "model"
        variants = {base_name: (model, False), f"{base_name} + reguły załączników": (model, True)}
        if len(synth):
            variants["model bez wygenerowanych"] = (build_model(params).fit(train_split, train_split.y), False)
        moje_m = (test.source == "moje").values
        pl_m = ((test.source == "phishplens") & (test.language == "pl")).values
        cmp_rows, results["cert_pl"] = [], {}
        for name, (mdl, use_rules) in variants.items():
            pc = mdl.predict_proba(cert)[:, 1]
            pt = mdl.predict_proba(test)[:, 1]
            if use_rules:
                pc = np.array(final_scores(pc, cert))
                pt = np.array(final_scores(pt, test))
            row = {
                "cert_recall": float((pc >= THRESHOLD).mean()),
                "cert_recall_hp": float((pc >= hp_thr).mean()),
                "cert_pl_recall": float((pc[(cert.language == "pl").values] >= THRESHOLD).mean()),
                "test_f1": f1_score(test.y, pt >= THRESHOLD),
                "phishplens_pl_f1": f1_score(test.y[pl_m], pt[pl_m] >= THRESHOLD),
                "moje_fp_%": metrics(test.y.values[moje_m], pt[moje_m])["ham_wrongly_flagged_%"] if moje_m.any() else float("nan"),
            }
            results["cert_pl"][name] = row
            cmp_rows.append(f"| {name} | {row['cert_recall']:.3f} | {row['cert_recall_hp']:.3f} | "
                            f"{row['test_f1']:.3f} | {row['phishplens_pl_f1']:.3f} | {row['moje_fp_%']:.1f}% |\n")
            if use_rules and name.startswith(base_name):
                missed = cert.assign(p=pc).sort_values("p").head(10)
                # fałszywe alarmy samych reguł na wszystkich bezpiecznych mailach
                ham_all = trainable[trainable.y == 0]
                rule_fp = ham_all[[attachment_risk(a)[0] == "high" for a in ham_all.attachment_names]]
                results["rule_false_positives"] = rule_fp.id.tolist()
        head = ("| model | CERT wykryte (próg 0.5) | CERT do spamu (próg "
                f"{hp_thr:.2f}) | F1 test | F1 PhishPLENS/pl | % Twoich maili oznaczonych |\n|---|---|---|---|---|---|\n")
        print(f"[1b] Prawdziwy polski phishing z CERT ({len(cert)} maili, tylko test)")
        print(head + "".join(cmp_rows))
        fp_line = (f"Reguła HIGH na wszystkich {len(ham_all)} bezpiecznych mailach: {len(rule_fp)} fałszywych alarmów"
                   + (f" ({', '.join(rule_fp.id)})" if len(rule_fp) else "") + "\n")
        print(fp_line)
        report += [f"\n## 1b. Prawdziwy phishing z CERT Polska ({len(cert)} maili, nigdy w treningu)\n\n",
                   head, *cmp_rows, "\n" + fp_line,
                   "\nNajsłabiej rozpoznane maile z CERT (model + reguły):\n\n",
                   "| P(phishing) | id | temat |\n|---|---|---|\n"]
        report += [f"| {r.p:.2f} | {r.id} | {r.subject[:70].replace('|', '/')} |\n" for r in missed.itertuples()]

    # każde źródło sprawdzane na modelu, który go nie widział
    report.append("\n## 2. Testy przenoszenia (źródło testowe nie było w treningu)\n")
    results["transfer"] = {}
    for held in [s for s in ("phishplens", "moje") if s in set(df.source)]:
        tr2, te2 = trainable[trainable.source != held], trainable[trainable.source == held]
        p2 = build_model(params).fit(tr2, tr2.y).predict_proba(te2)[:, 1]
        rows2 = {f"{held} (całość)": metrics(te2.y.values, p2)}
        if te2.language.nunique() > 1:
            for lang in sorted(te2.language.unique()):
                m = (te2.language == lang).values
                rows2[f"{held}/{lang}"] = metrics(te2.y.values[m], p2[m])
        results["transfer"][held] = rows2
        train_sources = ", ".join(sorted(set(tr2.source)))
        print(f"[2] Trening: {train_sources}  ->  test: {held}")
        print(table(rows2))
        report += [f"\n### Test: {held} (trening: {train_sources})\n\n", table(rows2)]
        if held == "moje":
            worst = te2.assign(p=p2).sort_values("p", ascending=False).head(15)
            report += ["\nTwoje bezpieczne maile, które model najbardziej podejrzewa:\n\n",
                       "| P(phishing) | język | od (domena) | temat |\n|---|---|---|---|\n"]
            report += [f"| {r.p:.2f} | {r.language} | {r.from_domain} | {r.subject[:60].replace('|', '/')} |\n"
                       for r in worst.itertuples()]

    # krzywa uczenia
    fracs, seeds = [0.1, 0.25, 0.5, 0.75, 1.0], [1, 2, 3]
    pp_mask = (test.source == "phishplens").values
    pl_mask = (test.language == "pl").values
    curve = []
    print("[3] Krzywa uczenia (średnia z 3 losowań)")
    for f in fracs:
        scores = {"all": [], "phishplens": [], "pl": [], "fp_%": []}
        for s in seeds:
            sub = train if f == 1.0 else train.sample(frac=f, random_state=s)
            if sub.y.nunique() < 2:
                continue
            p = build_model(params).fit(sub, sub.y).predict_proba(test)[:, 1]
            scores["all"].append(f1_score(test.y, p >= THRESHOLD))
            scores["phishplens"].append(f1_score(test.y[pp_mask], p[pp_mask] >= THRESHOLD))
            scores["pl"].append(f1_score(test.y[pl_mask], p[pl_mask] >= THRESHOLD))
            scores["fp_%"].append(metrics(test.y.values, p)["ham_wrongly_flagged_%"])
            if f == 1.0:
                break
        row = {"fraction": f, "n_train": int(len(train) * f), **{k: float(np.mean(v)) for k, v in scores.items()}}
        curve.append(row)
        print(f"  {f:>4.0%}  n={row['n_train']:5d}  F1 razem={row['all']:.3f}  "
              f"F1 PhishPLENS={row['phishplens']:.3f}  F1 polskie={row['pl']:.3f}  "
              f"fałszywe alarmy={row['fp_%']:.1f}%")
    results["learning_curve"] = curve
    report += ["\n## 3. Krzywa uczenia (F1 na tym samym zbiorze testowym)\n",
               "| część treningu | n | F1 razem | F1 PhishPLENS | F1 polskie | % bezpiecznych oznaczonych |\n"
               "|---|---|---|---|---|---|\n"]
    report += [f"| {r['fraction']:.0%} | {r['n_train']} | {r['all']:.3f} | {r['phishplens']:.3f} | "
               f"{r['pl']:.3f} | {r['fp_%']:.1f}% |\n" for r in curve]

    # najsilniejsze cechy
    ham_f, phish_f = top_features(model)
    results["top_features"] = {"ham": ham_f, "phishing": phish_f}
    print("\n[4] Najsilniejsze cechy")
    print("  -> bezpieczny:", ", ".join(n for n, _ in ham_f))
    print("  -> phishing:  ", ", ".join(n for n, _ in phish_f))
    report += ["\n## 4. Najsilniejsze cechy\n",
               "**Za \"bezpieczny\":** " + ", ".join(f"`{n}` ({c})" for n, c in ham_f) + "\n\n",
               "**Za \"phishing\":** " + ", ".join(f"`{n}` ({c})" for n, c in phish_f) + "\n"]

    test = test.assign(p=p_test)
    errs = test[((test.p >= THRESHOLD).astype(int)) != test.y].sort_values("p")
    report += ["\n## 5. Błędy na zbiorze testowym\n",
               "| id | etykieta | P(phishing) | temat |\n|---|---|---|---|\n"]
    report += [f"| {r.id} | {r.label} | {r.p:.2f} | {r.subject[:70].replace('|', '/')} |\n"
               for r in errs.itertuples()]

    # model końcowy na całości
    final_train = upweight_feedback(trainable, args.client)  # bez źródeł testowych
    final = build_model(params).fit(final_train, final_train.y)
    n_fb = int(trainable.source.str.startswith("fb_").sum())
    if n_fb:
        print(f"Oznaczenia użytkowników w treningu: {n_fb} (waga ×{settings.get('feedback', 'repeat')}"
              + (f", klient {args.client}: ×{settings.get('feedback', 'client_repeat')}" if args.client else "") + ")")
    MODELS.mkdir(exist_ok=True)
    REPORTS.mkdir(exist_ok=True)
    bundle = {"model": final, "params": params,
              "postprocess": "src/scoring.py:final_scores",
              "decision": "src/decision.py"}
    if thresholds:
        bundle["thresholds"] = thresholds
    model_file = MODELS / (f"client_{args.client}.joblib" if args.client else "baseline_tfidf_lr.joblib")
    model_file = (args.model_out or model_file).resolve()
    if args.client:
        bundle["client"] = args.client
    joblib.dump(bundle, model_file)
    if not thresholds:
        print("UWAGA: zapisany model NIE ma progów - src/decision.py odmówi jego użycia.")
    (REPORTS / "baseline_report.md").write_text("".join(report), encoding="utf-8")
    (REPORTS / "baseline_results.json").write_text(json.dumps(results, indent=2, default=float), encoding="utf-8")
    print(f"\nZapisano: {model_file.name}, reports/baseline_report.md, reports/baseline_results.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
