"""PhishPLENS (.eml + labels_*.csv) -> CSV.

Użycie:  python -I src/phishplens_to_csv.py [--input KATALOG] [--output PLIK.csv]
"""

import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I nie dodaje katalogu skryptu
from email_features import MESSAGE_FIELDS, message_from_bytes, parse_message  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "data" / "raw" / "phishplens" / "extracted"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "processed" / "phishplens.csv"

LANG_FIX = {"jp": "ja"}  # etykiety mają "ja" i "jp"

LABEL_FIELDS = [
    "style", "sender_suspicion_level", "link_suspicion_level",
    "attachments_suspicion_level", "impersonation_likelihood",
    "interaction_required", "num_attachments", "attachment_list",
]

OUTPUT_FIELDS = ["id", "source", "file", "label", "is_phishing", "language", *MESSAGE_FIELDS, *LABEL_FIELDS]


def parse_eml(path: Path) -> dict:
    return parse_message(message_from_bytes(path.read_bytes()))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="rozpakowany katalog PhishPLENS")
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="docelowy plik CSV")
    args = ap.parse_args()

    label_files = sorted(args.input.glob("*/labels_*.csv"))
    if not label_files:
        print(f"Brak plików labels_*.csv w {args.input}", file=sys.stderr)
        return 1

    rows, errors = [], []
    for label_file in label_files:
        source_dir = label_file.parent
        source = source_dir.name
        eml_index = {p.name: p for p in source_dir.rglob("*.eml")}
        with open(label_file, newline="", encoding="utf-8-sig") as fh:
            for lab in csv.DictReader(fh):
                name = lab["file"].strip()
                path = eml_index.get(name)
                if path is None:
                    errors.append(f"{source}/{name}: brak pliku .eml")
                    continue
                try:
                    parsed = parse_eml(path)
                except Exception as exc:  # pomijamy uszkodzone maile
                    errors.append(f"{source}/{name}: {exc}")
                    continue
                label = lab["classification"].strip().lower()
                lang = lab["language"].strip().lower()
                rows.append({
                    "id": f"phishplens/{source}/{name}",
                    "source": f"phishplens-{source}",
                    "file": str(path.relative_to(args.input)).replace("\\", "/"),
                    "label": label,
                    "is_phishing": int(label == "phishing"),
                    "language": LANG_FIX.get(lang, lang),
                    **parsed,
                    **{f: (lab.get(f) or "").strip() for f in LABEL_FIELDS},
                })

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    counts = {}
    for r in rows:
        counts[r["label"]] = counts.get(r["label"], 0) + 1
    print(f"Zapisano {len(rows)} maili do {args.output}")
    print("Etykiety:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if errors:
        print(f"Pominięto {len(errors)}:", *errors, sep="\n  ", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
