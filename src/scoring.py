# Wynik końcowy = model + reguły (załączniki, lista CERT), noisy-OR.
# Ten sam przy treningu, strojeniu progów i w aplikacji.

import re
import unicodedata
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
        data = frozenset(line.strip() for line in p.read_text(encoding="utf-8").splitlines()
                         if line.strip()) if key else frozenset()
        _BL.update(key=key, data=data)  # po udanym odczycie, inaczej błąd zostawiałby starą albo pustą listę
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


def _raw(row, raw_key: str, key: str) -> str:
    # Wartość sprzed anonimizacji (dodaje ją prepare.py). W zbiorach danych jej nie ma - wtedy zanonimizowana.
    v = row.get(raw_key)
    return (v if isinstance(v, str) else str(row.get(key, "") or "")).lower()


def link_hosts(row) -> list:
    return [h for h in _raw(row, "link_hosts", "url_domains").split() if not h.startswith("<")]


def sender_host(row) -> str:
    h = _raw(row, "from_host", "from_domain").strip(".")
    return "" if h.startswith("<") else h


def _domain(address: str) -> str:
    a = (address or "").lower()
    return a.rsplit("@", 1)[-1] if "@" in a else ""


# Prawdziwe domeny marek i urzędów spoza features.BRANDS. Osobno, bo tamta tabela to cechy modelu.
BRAND_TLDS = {"google", "dhl", "apple", "microsoft", "amazon", "orange", "netflix", "ups", "fedex", "booking"}
WORLDWIDE = BRAND_TLDS | {"paypal", "santander", "vinted", "dpd", "inpost"}  # mają strony w domenach krajowych
COUNTRIES = set("ae ar at au be bg br ca ch cl cz de dk ee eg es fi fr gr hk hr hu id ie il in it jp kr lt lu lv mx "
                "my nl no nz ph pl pt ro rs sa se sg si sk th tr tw ua uk us vn za".split())
KNOWN_HOSTS = {"wetransfer.zendesk.com", "enea.ezamawiajacy.pl"}  # prawdziwe strony marek u innych dostawców


def genuine_host(host: str) -> bool:
    # Domena należy do marki albo urzędu, choć nie ma jej w features.BRANDS (google.fr, logistics.dhl, sec.gov).
    from features import BRANDS, _official, base_domain
    parts = host.split(".")
    if host in KNOWN_HOSTS or parts[-1] in BRAND_TLDS | {"gov"}:
        return True
    if parts[-1] in COUNTRIES and len(parts) > 1:
        base = base_domain(host).split(".")
        if parts[-2] == "gov" or (base[0] in WORLDWIDE and base[1:-1] in ([], ["co"], ["com"])):
            return True
    return any(_official(host, officials) for _, _, officials in BRANDS.values())


def _readable_host(host: str) -> str:
    # xn--mbnk-63d.pl -> mbank.pl: domena wyglądająca jak marka dzięki obcym literom
    from features import plain_letters
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = plain_letters(label[4:].encode().decode("punycode"))
                label = re.sub(r"[\u0300-\u036f]", "", unicodedata.normalize("NFD", label))
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def _lookalike(hosts) -> bool:
    # Marka jako osobny człon domeny spoza jej oficjalnych domen (pko-weryfikacja.top, ale nie googleapis.com).
    from features import BRANDS
    for h in hosts:
        if "." not in h or genuine_host(h):
            continue
        h = _readable_host(h)
        tokens = set(h.replace("-", ".").split("."))
        for _, frag, _ in BRANDS.values():
            core = frag.strip("-")
            if core in h if "-" in core else core in tokens:
                return True
    return False


def strong_signals(row) -> list:
    # Sygnały, przy których zaufanie do nadawcy nie obniża wyniku.
    from features import engineered_row
    from trusted_senders import same_or_parent
    g = lambda k: str(row.get(k, "") or "")
    frm, hosts = sender_host(row), link_hosts(row)
    out = []
    if settings.get("blocklist", "enabled") and blocklisted(hosts + [frm]):
        out.append("domena z Listy CERT")
    if attachment_risk(g("attachment_names"))[0] == "high":
        out.append("niebezpieczny załącznik")
    if engineered_row(g("from_name"), frm or g("from_domain"), g("subject"), g("urls"), g("url_domains"))[0]:
        out.append("marka w nazwie nadawcy z obcej domeny")
    if _lookalike(hosts + ([frm] if frm else [])):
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
    for s, (_, r) in zip(scores, rows.iterrows()):
        if blocklisted(link_hosts(r) + [sender_host(r)], bl):
            s = 1 - (1 - s) * (1 - settings.get("blocklist", "weight"))
        out.append(float(s))
    return out


def reasons(row) -> list:
    # Powody podniesienia wyniku przez reguły.
    out = list(attachment_risk(row["attachment_names"])[1])
    if settings.get("attachments", "image_only_weight") > 0 and image_only(row):
        out.append("sam obrazek bez treści (możliwy kod QR)")
    hits = blocklisted(link_hosts(row) + [sender_host(row)])
    out += [f"domena na Liście ostrzeżeń CERT Polska: {h}" for h in hits]
    return out
