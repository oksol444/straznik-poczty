"""Maile zapisane w JSONL (cert_pl, cert_pl_2025, synth_pl) -> CSV.

Linia JSONL: {"id", "label", "from", "reply_to", "subject", "body", "attachments": [...]}

Użycie:  python -I src/jsonl_to_csv.py
"""

import csv
import json
import re
import sys
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I nie dodaje katalogu skryptu
from email_features import detect_language, message_from_bytes, parse_message  # noqa: E402
from phishplens_to_csv import OUTPUT_FIELDS  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW = PROJECT_ROOT / "data" / "raw"
PROCESSED = PROJECT_ROOT / "data" / "processed"

JOBS = [
    ("cert_pl", sorted((RAW / "cert_pl").glob("*.jsonl")), PROCESSED / "cert_pl.csv"),
    # CERT 2025 do treningu, 2026 do testu
    ("cert_pl_2025", sorted((RAW / "cert_pl_2025").glob("*.jsonl")), PROCESSED / "cert_pl_2025.csv"),
    ("synth_pl", sorted((RAW / "synth_pl").glob("*.jsonl")), PROCESSED / "synth_pl.csv"),
]

# Znaczniki -> wartości zastępcze (clean_dataset.py zamienia je z powrotem), żeby nagłówki były poprawnymi adresami.
PLACEHOLDERS = [("<ORG_DOMAIN>", "monkey.org"), ("<FREEMAIL>", "gmail.com"), ("<NAME>", "jose"), ("<ORG>", "monkey")]


def fill(text: str) -> str:
    for token, value in PLACEHOLDERS:
        text = text.replace(token, value)
    return text


def address_header(value: str) -> str:
    """'Nazwa <adres>' -> zakodowany nagłówek (nazwa wyglądająca jak adres idzie w cudzysłów)."""
    m = re.fullmatch(r"\s*(.*?)\s*<([^<>]+@[^<>]+)>\s*", value)
    if not m:
        return value
    name, addr = m.groups()
    return formataddr((name, addr)) if name else addr


def to_message(rec: dict):
    msg = EmailMessage()
    if rec.get("from"):
        msg["From"] = address_header(fill(rec["from"]))
    if rec.get("reply_to"):
        msg["Reply-To"] = address_header(fill(rec["reply_to"]))
    msg["Subject"] = fill(rec.get("subject", ""))
    msg.set_content(fill(rec["body"]))
    for name in rec.get("attachments", []):
        msg.add_attachment(b"", maintype="application", subtype="octet-stream", filename=name)
    # przez bajty, jak prawdziwe maile
    return message_from_bytes(msg.as_bytes())


def convert(source: str, files, output: Path) -> None:
    rows = []
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            rec = json.loads(line)
            parsed = parse_message(to_message(rec))
            rows.append({
                "id": f"{source}/{rec['id']}",
                "source": source,
                "file": f"{f.name}:{n}",
                "label": rec["label"],
                "is_phishing": int(rec["label"] == "phishing"),
                "language": detect_language(parsed["subject"] + "\n" + parsed["body"]),
                **parsed,
            })
    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=OUTPUT_FIELDS, restval="")
        w.writeheader()
        w.writerows(rows)
    labels, langs = {}, {}
    for r in rows:
        labels[r["label"]] = labels.get(r["label"], 0) + 1
        langs[r["language"]] = langs.get(r["language"], 0) + 1
    print(f"[{source}] zapisano {len(rows)} maili do {output}  etykiety={labels}  języki={langs}")


def main() -> int:
    for source, files, output in JOBS:
        if not files:
            print(f"[{source}] brak plików .jsonl, pomijam")
            continue
        convert(source, files, output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
