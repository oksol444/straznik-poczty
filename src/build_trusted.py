"""Buduje listę zaufanych nadawców z bezpiecznych maili użytkownika.

Użycie:  python -I src/build_trusted.py --source moje
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from trusted_senders import TrustedSenders  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "processed" / "dataset_clean.csv"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", default="moje", help="przedrostek id maili użytkownika w dataset_clean.csv")
    args = ap.parse_args()
    df = pd.read_csv(DATA, keep_default_na=False, dtype=str)
    mine = df[df["id"].str.startswith(args.source + "/")]
    ham, phish = mine[mine.label == "ham"], mine[mine.label == "phishing"]
    if ham.empty:
        print(f"Brak bezpiecznych maili ze źródła '{args.source}'", file=sys.stderr)
        return 1
    t = TrustedSenders.from_history(ham, phish)
    out = ROOT / "data" / "private" / f"trusted_{args.source}.json"
    t.save(out)
    n_trusted = sum(t.is_trusted(r) for _, r in ham.iterrows())
    print(f"Zapisano {out}: {len(t.addresses)} adresów, {len(t.domains)} domen, {len(t.blocked)} zablokowanych; "
          f"zaufane byłoby {n_trusted}/{len(ham)} ({100 * n_trusted / len(ham):.0f}%) dotychczasowych maili")
    return 0


if __name__ == "__main__":
    sys.exit(main())
