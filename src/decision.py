# Decyzja z dwóch progów z pliku modelu: >= spam -> SPAM, >= warning -> WARNING, inaczej OK.
# Brak progów to ThresholdError (bez wartości domyślnych).

import sys
from dataclasses import dataclass
from pathlib import Path

# model odwołuje się do src/features.py
sys.path.insert(0, str(Path(__file__).resolve().parent))

SPAM, WARNING, OK = "spam", "warning", "ok"
WARNING_SUBJECT_PREFIX = "[UWAGA: możliwy phishing] "
import paths  # noqa: E402
DEFAULT_MODEL = paths.MODELS / "baseline_tfidf_lr.joblib"


class ThresholdError(ValueError):
    # Brak lub niepoprawne progi w pliku modelu.
    pass


@dataclass(frozen=True)
class Decision:
    action: str
    score: float  # model + reguły
    model_score: float
    reasons: tuple = ()


def validate_thresholds(thresholds) -> dict:
    if not isinstance(thresholds, dict) or not {"spam", "warning"} <= set(thresholds):
        raise ThresholdError("Plik modelu nie zawiera progów 'spam' i 'warning'. "
                             "Uruchom src/tune.py --threshold-only, a potem src/train_baseline.py.")
    spam, warning = float(thresholds["spam"]), float(thresholds["warning"])
    if not 0.0 < warning <= spam < 1.0:
        raise ThresholdError(f"Niepoprawne progi: warning={warning}, spam={spam} (wymagane 0 < warning ≤ spam < 1).")
    return {"spam": spam, "warning": warning}


def decide(score: float, thresholds: dict) -> str:
    t = validate_thresholds(thresholds)
    if score >= t["spam"]:
        return SPAM
    if score >= t["warning"]:
        return WARNING
    return OK


def load_bundle(path: Path = DEFAULT_MODEL) -> dict:
    import joblib
    bundle = joblib.load(path)
    bundle["thresholds"] = validate_thresholds(bundle.get("thresholds"))
    return bundle


def classify(bundle: dict, rows, trusted=None) -> list:
    # rows z prepare.py; trusted - opcjonalnie TrustedSenders.
    from scoring import final_scores, reasons
    model_scores = bundle["model"].predict_proba(rows)[:, 1]
    final = final_scores(model_scores, rows, trusted=trusted)
    out = []
    for m, s, (_, row) in zip(model_scores, final, rows.iterrows()):
        why = list(reasons(row))
        if trusted is not None and trusted.is_trusted(row):
            why.append("zaufany nadawca (znany z historii skrzynki, zweryfikowany DMARC/DKIM)")
        out.append(Decision(decide(s, bundle["thresholds"]), float(s), float(m), tuple(why)))
    return out
