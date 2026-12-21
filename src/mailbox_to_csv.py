"""Pliki mbox albo katalogi z mailami -> CSV. Wszystkie maile z wejścia dostają etykietę --label.

Bez argumentów konwertuje domyślne źródła (Nazario, easy_ham, własna skrzynka).
Przykład:
    python -I src/mailbox_to_csv.py --source nazario --label phishing --output data/processed/nazario.csv PLIK.mbox
"""

import argparse
import csv
import mailbox
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I nie dodaje katalogu skryptu
from email_features import MESSAGE_FIELDS, detect_language, message_from_bytes, parse_message  # noqa: E402
from phishplens_to_csv import OUTPUT_FIELDS  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW = PROJECT_ROOT / "data" / "raw"
PROCESSED = PROJECT_ROOT / "data" / "processed"

DEFAULT_JOBS = [
    ("nazario", "phishing", PROCESSED / "nazario.csv", sorted((RAW / "nazario").glob("*.mbox"))),
    ("spamassassin", "ham", PROCESSED / "spamassassin.csv",
     [RAW / "spamassassin" / "easy_ham", RAW / "spamassassin" / "easy_ham_2"]),
    # własna skrzynka (Google Takeout)
    ("moje", "ham", PROCESSED / "moje.csv", [RAW / "moje_ham" / "export-ham.mbox"]),
    ("moje", "phishing", PROCESSED / "moje_phishing.csv", [RAW / "moje_phishing"]),
]

SKIP_FILES = {"cmds"}
# Pomijamy maile wysłane przez właściciela - filtr ocenia tylko pocztę przychodzącą.
SENT_LABELS = {"wysłano", "sent"}


def is_internal_folder_message(msg) -> bool:
    """Wpis techniczny IMAP na początku mbox."""
    return "FOLDER INTERNAL DATA" in str(msg.get("Subject", "")) or msg.get("X-IMAP") is not None


def is_sent_by_owner(msg) -> bool:
    labels = {l.strip().lower() for l in str(msg.get("X-Gmail-Labels", "") or "").split(",")}
    return bool(labels & SENT_LABELS)


def iter_messages(path: Path):
    """Zwraca (id, bajty maila) z pliku mbox albo katalogu."""
    if path.is_dir():
        for f in sorted(path.iterdir()):
            if not f.is_file() or f.name in SKIP_FILES or f.name.startswith(("_", ".")):
                continue
            if f.suffix.lower() == ".mbox":
                yield from iter_messages(f)
            else:
                yield f"{path.name}/{f.name}", f.read_bytes()
    else:
        box = mailbox.mbox(str(path), create=False)
        try:
            for i, key in enumerate(box.iterkeys()):
                yield f"{path.stem}#{i}", box.get_bytes(key)
        finally:
            box.close()


def convert(source: str, label: str, inputs, output: Path) -> int:
    rows, errors, skipped, sent = [], [], 0, 0
    for path in inputs:
        for msg_id, data in iter_messages(Path(path)):
            try:
                msg = message_from_bytes(data)
                if is_internal_folder_message(msg):
                    skipped += 1
                    continue
                if is_sent_by_owner(msg):
                    sent += 1
                    continue
                parsed = parse_message(msg)
            except Exception as exc:
                errors.append(f"{msg_id}: {exc}")
                continue
            rows.append({
                "id": f"{source}/{msg_id}",
                "source": source,
                "file": msg_id,
                "label": label,
                "is_phishing": int(label == "phishing"),
                "language": detect_language(parsed["subject"] + "\n" + parsed["body"]),
                **parsed,
            })

    output.parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=OUTPUT_FIELDS, restval="")
        writer.writeheader()
        writer.writerows(rows)

    langs = {}
    for r in rows:
        langs[r["language"]] = langs.get(r["language"], 0) + 1
    print(f"[{source}] zapisano {len(rows)} maili ({label}) do {output}")
    print(f"[{source}] języki:", ", ".join(f"{k}={v}" for k, v in sorted(langs.items(), key=lambda x: -x[1])))
    if skipped:
        print(f"[{source}] pominięto {skipped} wpisów technicznych mbox")
    if sent:
        print(f"[{source}] pominięto {sent} maili wysłanych przez właściciela skrzynki")
    if errors:
        print(f"[{source}] błędy ({len(errors)}):", *errors[:20], sep="\n  ", file=sys.stderr)
    return len(rows)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="*", type=Path, help="pliki mbox lub katalogi z mailami")
    ap.add_argument("--source", help="nazwa źródła, np. nazario")
    ap.add_argument("--label", choices=["phishing", "ham", "spam"])
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()

    if not args.inputs:
        for source, label, output, inputs in DEFAULT_JOBS:
            missing = [str(p) for p in inputs if not Path(p).exists()]
            if not inputs or missing:
                print(f"[{source}/{label}] brak danych wejściowych, pomijam: {missing or 'brak plików'}")
                continue
            convert(source, label, inputs, output)
        return 0

    if not (args.source and args.label and args.output):
        ap.error("przy podaniu plików wymagane są --source, --label i --output")
    convert(args.source, args.label, args.inputs, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
