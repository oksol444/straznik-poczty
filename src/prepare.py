# Surowe maile (.eml) -> wiersze dla modelu, tą samą drogą co dane treningowe.

import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clean_dataset  # noqa: E402
from clean_dataset import OUTPUT_FIELDS, clean_row, load_private_config, make_anonymizer, split_address  # noqa: E402
from email_features import detect_language, message_from_bytes, parse_message  # noqa: E402
from train_baseline import MAX_BODY_CHARS, prepare_frame  # noqa: E402

# Domeny bez anonimizacji, tylko do reguł: po anonimizacji "jan.zly.top" to "<NAME>.zly.top",
# więc Lista CERT i sprawdzanie podróbek by go nie widziały. Model ich nie dostaje.
EXTRA_FIELDS = ["link_hosts", "from_host"]

_ANON = {"key": None, "fn": None}


def _config_key():
    p = Path(clean_dataset.PRIVATE_CONFIG)
    try:
        return (str(p), p.stat().st_mtime_ns)
    except OSError:
        return (str(p), None)


def _anonymizer():
    # Przeładowanie po zmianie data/private/anonymize.json (nowe konto bez restartu).
    key = _config_key()
    if _ANON["fn"] is None or _ANON["key"] != key:
        _ANON.update(key=key, fn=make_anonymizer(set(), load_private_config()))
    return _ANON["fn"]


def raw_row(data: bytes, msg_id: str, source: str = "app", label: str = "") -> dict:
    parsed = parse_message(message_from_bytes(data))
    return {"id": f"{source}/{msg_id}", "source": source, "label": label,
            "is_phishing": int(label == "phishing"),
            "language": detect_language(parsed["subject"] + "\n" + parsed["body"]), **parsed}


def prepare_emails(emails, params: dict | None = None, source: str = "app", ids=None,
                   skip_unreadable: bool = False) -> pd.DataFrame:
    # Krótkie maile nie są pomijane - każdy mail dostaje decyzję.
    # skip_unreadable: do nauki na wielu mailach naraz, żeby jeden uszkodzony nie przerwał całości.
    rows = []
    anon = _anonymizer()
    for i, data in enumerate(emails):
        try:
            r = raw_row(data, str(ids[i]) if ids is not None else str(i), source)
        except Exception:
            if not skip_unreadable:
                raise
            continue
        cleaned = clean_row(r, anon, source, min_body_chars=0)
        row = {k: cleaned.get(k, "") for k in OUTPUT_FIELDS}
        row["link_hosts"] = r["link_hosts"]
        row["from_host"] = split_address(r["from"]).rpartition("@")[2]
        rows.append(row)
    max_chars = (params or {}).get("max_body_chars", MAX_BODY_CHARS)
    return prepare_frame(pd.DataFrame(rows, columns=OUTPUT_FIELDS + EXTRA_FIELDS).astype(str), max_chars)
