"""Ryzyko załączników. Zwykłe PDF-y, obrazy, dokumenty Office i .zip nie są oznaczane.

Łączenie z modelem: wynik = 1 - (1 - p_model) * (1 - waga), wagi HIGH/MEDIUM w ustawieniach.
"""

import re

import settings  # noqa: E402

SPLIT_ARCHIVE_RE = re.compile(r"^r\d{2}$")  # części RAR: .r00, .r01...
DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip)\.(?!pdf$|jpe?g$|png$)[a-z0-9]{1,5}$")


def _ext(name: str) -> str:
    name = name.strip().lower().rstrip(". ")
    return name.rsplit(".", 1)[-1] if "." in name else ""


def attachment_risk(attachment_names: str):
    """Nazwy oddzielone '; '. Zwraca (poziom, powody)."""
    level, reasons = "none", []
    high, medium = set(settings.get("attachments", "high_ext")), set(settings.get("attachments", "medium_ext"))
    for name in [a for a in (attachment_names or "").split("; ") if a.strip()]:
        lower, ext = name.strip().lower(), _ext(name)
        if ext in high or SPLIT_ARCHIVE_RE.match(ext):
            level = "high"
            reasons.append(f"niebezpieczny typ pliku: {name}")
        elif DOUBLE_EXT_RE.search(lower):
            level = "high"
            reasons.append(f"podwójne rozszerzenie: {name}")
        elif ext in medium:
            if level == "none":
                level = "medium"
            reasons.append(f"ryzykowny typ pliku: {name}")
    return level, reasons


def apply_rules(probabilities, attachment_names):
    """Łączy wynik modelu z regułami (noisy-OR)."""
    weights = {"high": settings.get("attachments", "high_weight"),
               "medium": settings.get("attachments", "medium_weight"), "none": 0.0}
    out = []
    for p, names in zip(probabilities, attachment_names):
        level, _ = attachment_risk(names)
        out.append(float(1 - (1 - p) * (1 - weights[level])))
    return out
