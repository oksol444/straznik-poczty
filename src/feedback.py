"""Oznaczenia użytkowników (data/feedback/<U>/) jako dane treningowe.

  add    --user U --label ham|phishing PLIKI.eml   zapisz oznaczenie
  queue  --user U KATALOG                          maile do oznaczenia (ostrzeżenia, bliskie progów)
  build                                            oznaczenia -> data/processed/fb_<U>_*.csv
  stats                                            podsumowanie
"""

import argparse
import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parent.parent
import paths  # noqa: E402
FEEDBACK = paths.FEEDBACK
PROCESSED = ROOT / "data" / "processed"
LABELS = ("ham", "phishing")


def _user_dir(user: str) -> Path:
    if not user.replace("_", "").isalnum():
        raise SystemExit("Nazwa użytkownika: tylko litery, cyfry i _")
    return FEEDBACK / user


def add_bytes(user: str, label: str, data: bytes, decision: str = "", score: str = "", kind: str = "") -> str:
    """Zapisuje oznaczenie, zwraca nazwę pliku."""
    if label not in LABELS:
        raise ValueError(f"Etykieta musi być jedną z {LABELS}")
    d = _user_dir(user)
    (d / label).mkdir(parents=True, exist_ok=True)
    name = hashlib.sha1(data).hexdigest()[:16] + ".eml"
    for other in LABELS:  # mail ma tylko jedną etykietę
        (d / other / name).unlink(missing_ok=True)
    (d / label / name).write_bytes(data)
    with open(d / "log.jsonl", "a", encoding="utf-8") as log:
        log.write(json.dumps({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "file": name, "label": label,
                              "model_decision": decision, "model_score": score, "kind": kind},
                             ensure_ascii=False) + "\n")
    return name


def add(user: str, label: str, files, decision: str = "", score: str = "") -> int:
    for f in files:
        add_bytes(user, label, Path(f).read_bytes(), decision, score, kind="ręcznie")
    print(f"Zapisano {len(files)} oznaczeń '{label}' dla użytkownika {user} w {_user_dir(user) / label}")
    return 0


def queue(user: str, folder: str, top: int) -> int:
    from decision import WARNING, load_bundle, classify
    from prepare import prepare_emails
    from trusted_senders import TrustedSenders
    bundle = load_bundle()
    files = sorted(p for p in Path(folder).iterdir() if p.is_file())
    if not files:
        print("Brak plików"); return 1
    rows = prepare_emails([p.read_bytes() for p in files], bundle["params"], source=f"fb_{user}",
                          ids=[p.name for p in files])
    tfile = paths.PRIVATE / f"trusted_{user}.json"
    trusted = TrustedSenders.load(tfile) if tfile.exists() else None
    decs = classify(bundle, rows, trusted=trusted)
    t = bundle["thresholds"]
    # najpierw ostrzeżenia najbliższe progów
    cand = [(min(abs(d.score - t["spam"]), abs(d.score - t["warning"])), p, d) for p, d in zip(files, decs)
            if d.action == WARNING or abs(d.score - t["spam"]) < 0.05]
    cand.sort(key=lambda x: x[0])
    print(f"Do oznaczenia ({len(cand)} z {len(files)}; pokazuję {min(top, len(cand))}):")
    for _, p, d in cand[:top]:
        print(f"  {d.action:8s} wynik={d.score:.2f}  {p.name}  {'; '.join(d.reasons)}")
    print(f"\nOznacz np.: python src/feedback.py add --user {user} --label ham <plik>")
    return 0


def build() -> int:
    from mailbox_to_csv import convert
    if not FEEDBACK.exists():
        print("Brak oznaczeń"); return 0
    for udir in sorted(p for p in FEEDBACK.iterdir() if p.is_dir()):
        for label in LABELS:
            if (udir / label).exists() and any((udir / label).iterdir()):
                convert(f"fb_{udir.name}", label, [udir / label], PROCESSED / f"fb_{udir.name}_{label}.csv")
    print("Dalej: python -I src/clean_dataset.py, potem tune.py --threshold-only i train_baseline.py")
    return 0


def stats() -> int:
    if not FEEDBACK.exists():
        print("Brak oznaczeń"); return 0
    for udir in sorted(p for p in FEEDBACK.iterdir() if p.is_dir()):
        counts = {l: len(list((udir / l).glob("*.eml"))) if (udir / l).exists() else 0 for l in LABELS}
        corrections = 0
        if (udir / "log.jsonl").exists():
            for line in (udir / "log.jsonl").read_text(encoding="utf-8").splitlines():
                e = json.loads(line)
                corrections += (e["label"] == "ham" and e["model_decision"] in ("spam", "warning")) or \
                               (e["label"] == "phishing" and e["model_decision"] == "ok")
        print(f"{udir.name}: bezpieczne={counts['ham']}, phishing={counts['phishing']}, poprawki decyzji modelu={corrections}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add"); a.add_argument("--user", required=True); a.add_argument("--label", choices=LABELS, required=True)
    a.add_argument("--decision", default="", help="decyzja modelu, którą użytkownik poprawia (spam/warning/ok)")
    a.add_argument("files", nargs="+")
    q = sub.add_parser("queue"); q.add_argument("--user", required=True); q.add_argument("folder")
    q.add_argument("--top", type=int, default=20)
    sub.add_parser("build"); sub.add_parser("stats")
    args = ap.parse_args()
    if args.cmd == "add":
        return add(args.user, args.label, args.files, args.decision)
    if args.cmd == "queue":
        return queue(args.user, args.folder, args.top)
    return build() if args.cmd == "build" else stats()


if __name__ == "__main__":
    sys.exit(main())
