# Wynik końcowy = model + reguły (załączniki, lista CERT), noisy-OR.
# Ten sam przy treningu, strojeniu progów i w aplikacji.

from pathlib import Path

import settings
from attachment_rules import apply_rules, attachment_risk

import paths  # noqa: E402
BLOCKLIST_FILE = paths.BLOCKLISTS / "cert_domains.txt"


_BL = {"key": None, "data": frozenset()}


def load_blocklist(path: str = str(BLOCKLIST_FILE)) -> frozenset:
    # Lista CERT, przeładowywana po zmianie pliku.
    p = Path(path)
    key = (str(p), p.stat().st_mtime) if p.exists() else None
    if key != _BL["key"]:
        _BL["key"] = key
        _BL["data"] = frozenset(line.strip() for line in p.read_text(encoding="utf-8").splitlines()
                                if line.strip()) if key else frozenset()
    return _BL["data"]


def blocklisted(domains, blocklist=None) -> list:
    # Domeny (lub domeny nadrzędne) z listy CERT.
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


def _domain(address: str) -> str:
    a = (address or "").lower()
    return a.rsplit("@", 1)[-1] if "@" in a else ""


def _lookalike(hosts) -> bool:
    # Marka jako osobny człon domeny spoza jej oficjalnych domen (pko-weryfikacja.top, ale nie googleapis.com).
    from features import BRANDS, _official
    for h in hosts:
        tokens = set(h.replace("-", ".").split("."))
        for _, frag, officials in BRANDS.values():
            core = frag.strip("-")
            hit = core in h if "-" in core else core in tokens
            if hit and not _official(h, officials):
                return True
    return False


def strong_signals(row) -> list:
    # Sygnały, przy których zaufanie do nadawcy nie obniża wyniku.
    from features import engineered_row
    from trusted_senders import same_or_parent
    g = lambda k: str(row.get(k, "") or "")
    frm = g("from_domain").lower()
    hosts = [h.lower() for h in g("url_domains").split() if h and not h.startswith("<")]
    out = []
    if settings.get("blocklist", "enabled") and blocklisted(hosts + [frm]):
        out.append("domena z Listy CERT")
    if attachment_risk(g("attachment_names"))[0] == "high":
        out.append("niebezpieczny załącznik")
    if engineered_row(g("from_name"), frm, g("subject"), g("urls"), g("url_domains"))[0]:
        out.append("marka w nazwie nadawcy z obcej domeny")
    if _lookalike(hosts + ([frm] if frm and not frm.startswith("<") else [])):
        out.append("domena udaje markę")
    reply = _domain(g("reply_to_address"))
    if reply and frm and not same_or_parent(reply, frm):
        out.append("Reply-To w innej domenie niż nadawca")
    return out


IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "bmp", "webp", "heic", "tif", "tiff"}


def image_only(row) -> bool:
    # Sam obrazek i prawie zero tekstu - typowy phishing z kodem QR.
    names = [a.strip().lower() for a in str(row.get("attachment_names", "") or "").split("; ") if a.strip()]
    if not names or not all(n.rsplit(".", 1)[-1] in IMAGE_EXT for n in names if "." in n):
        return False
    text = str(row.get("body", "") or "").strip()
    return len(text) <= settings.get("attachments", "image_only_max_chars")


def final_scores(model_scores, rows, use_blocklist: bool = True, trusted=None) -> list:
    # trusted obniża wynik modelu przed nałożeniem reguł; is_trusted pomija maile z silnymi sygnałami.
    if trusted is not None and settings.get("trust", "enabled"):
        trust_weight = settings.get("trust", "weight")
        flags = [trusted.is_trusted(r) for _, r in rows.iterrows()]
        model_scores = [s * (1 - trust_weight) if f else s for s, f in zip(model_scores, flags)]
    scores = apply_rules(model_scores, rows["attachment_names"])
    w_img = settings.get("attachments", "image_only_weight")
    if w_img > 0:
        is_known = getattr(trusted, "is_known", None) or getattr(trusted, "is_trusted", None)
        scores = [1 - (1 - s) * (1 - w_img) if image_only(r) and not (is_known and is_known(r)) else s
                  for s, (_, r) in zip(scores, rows.iterrows())]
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
    # Powody podniesienia wyniku przez reguły.
    out = list(attachment_risk(row["attachment_names"])[1])
    if settings.get("attachments", "image_only_weight") > 0 and image_only(row):
        out.append("sam obrazek bez treści (możliwy kod QR)")
    hits = blocklisted((row["url_domains"] or "").split() + [row["from_domain"]])
    out += [f"domena na Liście ostrzeżeń CERT Polska: {h}" for h in hits]
    return out
