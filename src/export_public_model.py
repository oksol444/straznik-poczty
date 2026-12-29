# Modele publiczne (domyślnie do dist_models/), bez maili właściciela, oznaczeń i historii użytkowników.

import argparse
import gzip
import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from decision import OK, SPAM, WARNING, decide  # noqa: E402
from scoring import final_scores  # noqa: E402
from train_baseline import DEFAULT_DATA, build_model, load, load_params, set_text  # noqa: E402
from tune import MAX_HAM_FPR_SPAM, MAX_HAM_FPR_WARNING, choose_thresholds, cross_val_scores  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "dist_models"
PRIVATE_SOURCES = ("moje", "fb_", "hist_")  # nigdy w modelu publicznym
TEST_SOURCES = {"cert_pl"}                  # CERT 2026 - tylko test
CALIB_N = {"pl": 70, "en": 50}  # rozmiar zestawu kalibracyjnego
N_JOBS = 4
EXPORT_COLUMNS = ["id", "label", "is_phishing", "language", "from_address", "from_domain", "reply_to_address",
                  "reply_to_differs", "subject", "body", "num_urls", "urls", "url_domains", "attachment_names",
                  "from_name", "auth_spf", "auth_dkim", "auth_dmarc"]
VARIANTS = {
    "light": {"name": "Model lekki", "embedding_model": None,
              "description": "TF-IDF + cechy marki, domen i linków. Działa na każdym komputerze, bez PyTorcha.",
              "requires": []},
    "full": {"name": "Model pełny (e5)", "embedding_model": "intfloat/multilingual-e5-base",
             "description": "Dodatkowo rozumie znaczenie zdań (embeddingi e5). Lepszy na polskich mailach "
                            "z nieznanych źródeł; wymaga PyTorcha (~2-3 GB) i pobrania modelu e5 (~1 GB).",
             "requires": ["torch", "sentence_transformers"]},
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def public_frame(params) -> tuple:
    df = load(DEFAULT_DATA, params["max_body_chars"])
    private = df.source.str.startswith(PRIVATE_SOURCES)
    df = df[~private]
    test = df[df.source.isin(TEST_SOURCES)]
    train = df[~df.source.isin(TEST_SOURCES) & (df.source != "synth_pl")]
    return train, test


def check_privacy(bundle_model) -> list:
    # Sprawdza, czy w słowniku modelu nie ma danych właściciela.
    cfg_file = ROOT / "data" / "private" / "anonymize.json"
    if not cfg_file.exists():
        return []
    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    needles = {n.lower() for n in cfg.get("names", []) if len(n) > 3}
    needles |= {a.lower() for a in cfg.get("addresses", [])} | {a.split("@")[0].lower() for a in cfg.get("addresses", [])}
    found = set()
    for name, tr, _ in bundle_model.named_steps["features"].transformers_:
        vocab = getattr(tr, "vocabulary_", None)
        if vocab:
            for term in vocab:
                t = str(term).lower()
                found |= {n for n in needles if n in t.split() or t == n}
    return sorted(found)


def export_variant(key: str, train: pd.DataFrame, test: pd.DataFrame, base_params: dict, stamp: str,
                   method: dict | None = None) -> dict:
    v = VARIANTS[key]
    params = {**base_params, "embedding_model": v["embedding_model"]}
    if not v["embedding_model"]:
        params.pop("embedding_scale", None)
    train, test = set_text(train, params["max_body_chars"]), set_text(test, params["max_body_chars"])
    t0 = time.time()
    print(f"[{key}] walidacja krzyżowa ({len(train)} maili)...")
    oof = np.array(final_scores(cross_val_scores(params, train, train.iloc[:0], jobs=N_JOBS), train))
    y = train.y.values
    # progi tylko z danych publicznych (poza próbą)
    ch = choose_thresholds(y, oof, **(method or {"method": "precision"}))
    thresholds, info = ch["thresholds"], ch["info"]
    spam = [info["spam"][k] for k in ("value", "cv_precision", "cv_recall", "cv_ham_flagged")]
    warn = [info["warning"][k] for k in ("value", "cv_precision", "cv_recall", "cv_ham_flagged")]
    print(f"[{key}] progi {thresholds}; trening końcowy...")
    model = build_model(params).fit(train, train.y)
    leaks = check_privacy(model)
    if leaks:
        raise SystemExit(f"[{key}] PRZERWANO: w słowniku modelu są dane właściciela: {leaks}")
    pc = np.array(final_scores(model.predict_proba(test)[:, 1], test))
    acts = [decide(s, thresholds) for s in pc]
    metrics = {
        "cv_precision_spam": spam[1], "cv_recall_spam": spam[2], "cv_ham_flagged_spam": spam[3],
        "cv_precision_warning": warn[1], "cv_recall_warning": warn[2], "cv_ham_flagged_warning": warn[3],
        "cert2026_spam": acts.count(SPAM) / len(acts), "cert2026_warning": acts.count(WARNING) / len(acts),
        "cert2026_ok": acts.count(OK) / len(acts), "train_size": int(len(train)),
    }
    bundle = {"model": model, "params": params, "thresholds": thresholds, "thresholds_info": info,
              "postprocess": "src/scoring.py:final_scores", "decision": "src/decision.py",
              "public": True, "variant": key, "version": stamp, "metrics": metrics,
              "trained_on": sorted(set(train.source)), "requires": v["requires"]}
    f = OUT / f"phishguard-{key}-{stamp}.joblib"
    joblib.dump(bundle, f, compress=3)
    print(f"[{key}] zapisano {f.name} ({f.stat().st_size / 1e6:.1f} MB) w {(time.time() - t0) / 60:.1f} min; "
          f"CERT 2026: spam {metrics['cert2026_spam']:.0%}, ostrzeżenie {metrics['cert2026_warning']:.0%}, "
          f"bez reakcji {metrics['cert2026_ok']:.0%}")
    return {"id": f"phishguard-{key}", "name": v["name"], "description": v["description"], "variant": key,
            "version": stamp, "file": f.name, "sha256": sha256(f), "size": f.stat().st_size,
            "requires": v["requires"], "thresholds": thresholds, "thresholds_method": info["method"],
            "metrics": metrics}


def export_data(train: pd.DataFrame, test: pd.DataFrame) -> dict:
    rng = np.random.RandomState(42)
    parts = []
    for lang, n in CALIB_N.items():
        for lab in ("phishing", "ham"):
            pool = train[(train.language == lang) & (train.label == lab)]
            parts.append(pool.iloc[rng.permutation(len(pool))[: n // 2]])
    calib = pd.concat(parts)
    files = {}
    p = OUT / "calibration_set.jsonl"
    with open(p, "w", encoding="utf-8") as f:
        for r in calib[EXPORT_COLUMNS].astype(str).to_dict("records"):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    files["calibration_set"] = p
    p = OUT / "train_public.csv.gz"
    with gzip.open(p, "wt", encoding="utf-8", newline="") as f:
        train[EXPORT_COLUMNS].to_csv(f, index=False)
    files["train_public"] = p
    p = OUT / "test_cert2026.csv"
    test[EXPORT_COLUMNS].to_csv(p, index=False)
    files["test_cert2026"] = p
    print(f"Dane: kalibracja {len(calib)} maili ({calib.label.value_counts().to_dict()}), "
          f"trening {len(train)}, test CERT {len(test)}")
    return {k: {"file": v.name, "sha256": sha256(v), "size": v.stat().st_size} for k, v in files.items()}


LICENSES = """Dane treningowe modeli publicznych:
- PhishPLENS (Zenodo 10.5281/zenodo.23579138) - CC BY 4.0
- Nazario Phishing Corpus 2023-2025 (monkey.org/~jose/phishing) - CC BY 4.0
- SpamAssassin Public Corpus easy_ham (spamassassin.apache.org/old/publiccorpus) - korpus publiczny
- CERT Polska, komunikaty moje.cert.pl 2025 (trening) i 2026 (test) - CC BY-SA 4.0
- Lista ostrzeżeń CERT Polska (hole.cert.pl) - pobierana w aplikacji
Modele NIE zawierają maili właściciela projektu ani oznaczeń użytkowników.
"""


def main() -> int:
    global OUT
    ap = argparse.ArgumentParser(description="Modele publiczne do dist_models/ (lekki i pełny), trenowane tylko na danych publicznych, bez maili właściciela i oznaczeń użytkowników.", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=list(VARIANTS))
    ap.add_argument("--out", type=Path, default=OUT, help="folder wyjściowy (domyślnie dist_models)")
    ap.add_argument("--thresholds", choices=["fpr", "precision"], default="fpr",
                    help="fpr: wg odsetka bezpiecznych oznaczonych; precision: stara metoda (precyzja 99%%/95%%)")
    ap.add_argument("--spam-fpr", type=float, default=MAX_HAM_FPR_SPAM)
    ap.add_argument("--warning-fpr", type=float, default=MAX_HAM_FPR_WARNING)
    ap.add_argument("--features-version", type=int, default=2, help="2 = cechy bez artefaktów źródeł, 1 = stare")
    ap.add_argument("--meta-domains", choices=["none", "multi_source", "all"], default="none")
    args = ap.parse_args()
    OUT = args.out
    OUT.mkdir(exist_ok=True)
    base = load_params()
    if args.features_version:
        base["features_version"] = args.features_version
    if args.meta_domains:
        base["meta_domains"] = args.meta_domains
    method = {"method": args.thresholds}
    if args.thresholds == "fpr":
        method.update(spam_fpr=args.spam_fpr, warning_fpr=args.warning_fpr)
    stamp = time.strftime("%Y%m%d")
    train, test = public_frame(base)
    print(f"Źródła w modelu publicznym: {sorted(set(train.source))}")
    cat_file = OUT / "catalog.json"
    catalog = json.loads(cat_file.read_text(encoding="utf-8")) if cat_file.exists() else {"models": []}
    for key in ([args.only] if args.only else list(VARIANTS)):
        entry = export_variant(key, train, test, base, stamp, method)
        catalog["models"] = [m for m in catalog["models"] if m["id"] != entry["id"]] + [entry]
    catalog["data"] = export_data(train, test)
    (OUT / "LICENSES.txt").write_text(LICENSES, encoding="utf-8")
    catalog.update({"format": 1, "updated": time.strftime("%Y-%m-%d %H:%M"), "licenses": "LICENSES.txt"})
    cat_file.write_text(json.dumps(catalog, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Katalog: {cat_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
