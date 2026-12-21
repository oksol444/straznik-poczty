"""Wynik końcowy = model + reguły (załączniki, lista CERT), łączone jako noisy-OR.

Używany przy treningu, strojeniu progów i w aplikacji, żeby progi dotyczyły tej samej wielkości.
"""

from pathlib import Path

import settings
from attachment_rules import apply_rules, attachment_risk

import paths  # noqa: E402
BLOCKLIST_FILE = paths.BLOCKLISTS / "cert_domains.txt"


_BL = {"key": None, "data": frozenset()}


def load_blocklist(path: str = str(BLOCKLIST_FILE)) -> frozenset:
    """Lista CERT, przeładowywana po zmianie pliku."""
    p = Path(path)
    key = (str(p), p.stat().st_mtime) if p.exists() else None
    if key != _BL["key"]:
        _BL["key"] = key
        _BL["data"] = frozenset(line.strip() for line in p.read_text(encoding="utf-8").splitlines()
                                if line.strip()) if key else frozenset()
    return _BL["data"]


def blocklisted(domains, blocklist=None) -> list:
    """Domeny (lub domeny nadrzędne) z listy CERT."""
    bl = load_blocklist() if blocklist is None else blocklist
    hits = []
    for d in domains:
        d = (d or "").lower().strip(".")
        if not d or d.startswith("<"):
            continue
        parts = d.split(".")
        if any(".".join(parts[i:]) in bl for i in range(len(parts) - 1)):
            hits.append(d)
    return hits


def final_scores(model_scores, rows, use_blocklist: bool = True, trusted=None) -> list:
    """trusted obniża wynik modelu przed nałożeniem reguł."""
    if trusted is not None and settings.get("trust", "enabled"):
        trust_weight = settings.get("trust", "weight")
        flags = [trusted.is_trusted(r) for _, r in rows.iterrows()]
        model_scores = [s * (1 - trust_weight) if f else s for s, f in zip(model_scores, flags)]
    scores = apply_rules(model_scores, rows["attachment_names"])
    if not use_blocklist or not settings.get("blocklist", "enabled"):
        return scores
    bl = load_blocklist()
    if not bl:
        return scores
    out = []
    for s, urls, frm in zip(scores, rows["url_domains"], rows["from_domain"]):
        if blocklisted((urls or "").split() + [frm], bl):
            s = 1 - (1 - s) * (1 - settings.get("blocklist", "weight"))
        out.append(float(s))
    return out


def reasons(row) -> list:
    """Powody podniesienia wyniku przez reguły."""
    out = list(attachment_risk(row["attachment_names"])[1])
    hits = blocklisted((row["url_domains"] or "").split() + [row["from_domain"]])
    out += [f"domena na Liście ostrzeżeń CERT Polska: {h}" for h in hits]
    return out
