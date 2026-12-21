"""Surowe maile (.eml) -> wiersze dla modelu, tą samą drogą co dane treningowe."""

import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from clean_dataset import OUTPUT_FIELDS, clean_row, load_private_config, make_anonymizer  # noqa: E402
from email_features import detect_language, message_from_bytes, parse_message  # noqa: E402
from train_baseline import MAX_BODY_CHARS, prepare_frame  # noqa: E402

_ANONYMIZER = None


def _anonymizer():
    global _ANONYMIZER
    if _ANONYMIZER is None:
        _ANONYMIZER = make_anonymizer(set(), load_private_config())
    return _ANONYMIZER


def raw_row(data: bytes, msg_id: str, source: str = "app", label: str = "") -> dict:
    parsed = parse_message(message_from_bytes(data))
    return {"id": f"{source}/{msg_id}", "source": source, "label": label,
            "is_phishing": int(label == "phishing"),
            "language": detect_language(parsed["subject"] + "\n" + parsed["body"]), **parsed}


def prepare_emails(emails, params: dict | None = None, source: str = "app", ids=None) -> pd.DataFrame:
    """Krótkie maile nie są pomijane - każdy mail dostaje decyzję."""
    rows = []
    for i, data in enumerate(emails):
        r = raw_row(data, str(ids[i]) if ids is not None else str(i), source)
        cleaned = clean_row(r, _anonymizer(), source, min_body_chars=0)
        rows.append({k: cleaned.get(k, "") for k in OUTPUT_FIELDS})
    max_chars = (params or {}).get("max_body_chars", MAX_BODY_CHARS)
    return prepare_frame(pd.DataFrame(rows, columns=OUTPUT_FIELDS).astype(str), max_chars)
