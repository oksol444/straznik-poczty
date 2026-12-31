# Łączy i czyści zbiory do data/processed/dataset_clean.csv.
# Usuwa to, po czym model rozpoznawałby źródło danych zamiast phishingu.

import argparse
import csv
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROCESSED = PROJECT_ROOT / "data" / "processed"
# Maile wygenerowane (synth_pl) są wyłączone - pogarszały wyniki na prawdziwych danych.
USE_SYNTHETIC = False
DEFAULT_INPUTS = [PROCESSED / "phishplens.csv", PROCESSED / "nazario.csv", PROCESSED / "spamassassin.csv",
                  PROCESSED / "moje.csv", PROCESSED / "moje_phishing.csv", PROCESSED / "cert_pl.csv",
                  PROCESSED / "cert_pl_2025.csv"]
if USE_SYNTHETIC:
    DEFAULT_INPUTS.append(PROCESSED / "synth_pl.csv")
# oznaczenia użytkowników (feedback.py build)
DEFAULT_INPUTS += sorted(PROCESSED.glob("fb_*.csv"))
# źródła tylko do testu
TEST_ONLY_SOURCES = {"cert_pl"}
DEFAULT_OUTPUT = PROCESSED / "dataset_clean.csv"
# dane właściciela skrzynki do anonimizacji
sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I nie dodaje katalogu skryptu
import paths  # noqa: E402
PRIVATE_CONFIG = paths.PRIVATE / "anonymize.json"

KEEP_LABELS = {"phishing", "ham"}
KEEP_LANGS = {"pl", "en", "unknown"}
MIN_BODY_CHARS = 20
SEED = 42
# SpamAssassin przycinany tak, żeby bezpiecznych było tyle co phishingu
FILLER_HAM_SOURCE = "spamassassin"

OUTPUT_FIELDS = [
    "id", "label", "is_phishing", "language",
    "from_address", "from_domain", "reply_to_address", "reply_to_differs",
    "subject", "body", "num_urls", "urls", "url_domains", "attachment_names",
    # kolumny pomocnicze, nie cechy modelu:
    "from_name",  # features.py
    # zaufani nadawcy
    "auth_spf", "auth_dkim", "auth_dmarc", "auth_dkim_domain", "auth_dmarc_domain", "received_ts",
]
# Model czyta najwyżej 5000 znaków treści; dalsze tylko spowalniałyby wyrażenia regularne.
MAX_BODY_CHARS = 20_000
MAX_FIELD_CHARS = 2_000

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

# powtórzenia z górną granicą: bez niej długi tekst bez spacji był sprawdzany w czasie kwadratowym
EMAIL_RE = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+")
QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
ANGLE_ADDR_RE = re.compile(r"<\s*([^<>\s]{1,320}@[^<>\s@]{1,255})\s*>")

# Domeny organizacji odbiorcy w korpusach (po HTML bywają sklejone ze słowem).
ORG_DOMAINS = ["ano.edu.pl", "monkey.org"]
ORG_DOMAIN_RE = re.compile(
    r"(?:[A-Za-z0-9-]{1,63}\.){0,10}(?:" + "|".join(map(re.escape, ORG_DOMAINS)) + r")", re.IGNORECASE)
# nazwa organizacji odbiorcy: "Ano" (PhishPLENS), "monkey" (Nazario)
ORG_NAME_RE = {
    "phishplens": re.compile(r"\b(?:Ano|ANO)\b"),
    "nazario": re.compile(r"(?<![a-z])monkey(?![a-z])", re.IGNORECASE),
}
# te same wartości zastępcze co w jsonl_to_csv.py
ORG_NAME_RE["cert_pl"] = ORG_NAME_RE["cert_pl_2025"] = ORG_NAME_RE["synth_pl"] = ORG_NAME_RE["nazario"]
# Lata i godziny zdradzałyby źródło (korpusy z 2002 i 2023-2025).
YEAR_RE = re.compile(r"\b(?:19[89]\d|20[0-4]\d)\b")
TIME_RE = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AaPp][Mm])?(?:\s*[+-]\d{4})?(?:\s*\([A-Z]{2,5}\))?")
TZ_RE = re.compile(r"(?<=\s)[+-](?:0\d|1[0-4])[03]0\b")
# adresy list dyskusyjnych
LIST_LINE_RE = re.compile(r"^.*(?:listinfo|/mailman/|mailing list).*$\n?", re.IGNORECASE | re.MULTILINE)
# odbiorcy w korpusach: jose (Nazario), zzzz/yyyy (SpamAssassin)
RECIPIENT_RE = re.compile(r"\bjose\b|\b(?:zzzz|yyyy)[\w-]*", re.IGNORECASE)

# pseudonimy PhishPLENS w treści (np. "Whiteano")
CAP_ANO_RE = re.compile(r"\b[A-ZĄĆĘŁŃÓŚŹŻ][a-ząćęłńóśźż]+ano\b")
POLISH_ANO_WORDS = {  # polskie formy na -ano to nie pseudonimy
    "wysłano", "wydano", "zalogowano", "zablokowano", "dodano", "zarejestrowano", "otrzymano",
    "przesłano", "zaktualizowano", "zrealizowano", "zaplanowano", "wstrzymano", "anulowano",
    "nadano", "zamówiono", "rano", "nano", "piano", "stefano",
}

# znaczniki dodawane przez filtry i listy, nie przez nadawcę
SUBJECT_TAGS = {
    "ext", "spam", "ilug", "ilug-social", "razor-users", "satalk", "sadev", "sacvs", "spambayes",
    "use perl", "iiu", "baseline", "webdev", "void", "nyt", "vulnwatch", "ximian updates", "vox",
    "irr", "scoop", "gst-devel", "wm", "bebergflame", "dgc.chat", "meta-forkage", "python-dev",
}
SUBJECT_TAG_RE = re.compile(r"\[([^\]]{1,25})\]\s*")

# stopka: linia z kresek, po niej krótki blok
FOOTER_SEP_RE = re.compile(r"^(?:[_\-=]{20,}|-- )\s*$", re.MULTILINE)
FOOTER_WORDS_RE = re.compile(
    r"mailing list|listinfo|unsubscri|subscription|sponsored by|yahoo! groups|do you yahoo|"
    r"hotmail|msn |you have received this", re.IGNORECASE)
FOOTER_MAX_CHARS = 700

FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "interia.pl", "interia.eu", "wp.pl", "o2.pl", "onet.pl",
    "onet.eu", "op.pl", "vp.pl", "poczta.fm", "tlen.pl", "gazeta.pl", "int.pl", "outlook.com",
    "hotmail.com", "live.com", "msn.com", "yahoo.com", "yahoo.co.uk", "yahoo.fr", "icloud.com",
    "aol.com", "protonmail.com", "proton.me", "gmx.com", "gmx.net", "mail.ru", "yandex.ru",
}
# Dalsze darmowe skrzynki, tylko do zaufania i eksportu. Dopisanie ich wyżej zmienia dane wejściowe modelu,
# więc wymagałoby nowego treningu i progów.
OTHER_FREEMAIL = {
    "pm.me", "me.com", "mac.com", "go2.pl", "poczta.onet.pl", "poczta.onet.eu", "vip.onet.pl", "interia.com",
    "poczta.wp.pl", "autograf.pl", "buziaczek.pl", "amorki.pl", "spoko.pl", "ymail.com", "rocketmail.com",
    "yahoo.pl", "yahoo.de", "yahoo.it", "yahoo.es", "hotmail.co.uk", "hotmail.fr", "hotmail.de", "live.co.uk",
    "outlook.de", "outlook.fr", "gmx.de", "gmx.at", "web.de", "tuta.com", "tutanota.com", "tuta.io", "mail.com",
    "zoho.com", "seznam.cz", "bk.ru", "inbox.ru", "list.ru", "yandex.com",
}
# Skrzynki firmowe: to nie dane osoby. Zamaskowanie "biuro" ukrywałoby to słowo w każdym mailu.
GENERIC_LOCALS = {
    "biuro", "kontakt", "info", "sklep", "office", "contact", "admin", "administracja", "administrator", "poczta",
    "mail", "email", "sekretariat", "recepcja", "firma", "ksiegowosc", "faktury", "faktura", "finanse", "platnosci",
    "zamowienia", "zamowienie", "sprzedaz", "handlowy", "marketing", "reklama", "kadry", "praca", "rekrutacja",
    "pomoc", "serwis", "wsparcie", "obsluga", "klient", "zarzad", "support", "help", "helpdesk", "sales", "billing",
    "accounts", "accounting", "service", "team", "hello", "webmaster", "postmaster", "noreply", "reply", "news",
    "newsletter", "konto", "logistyka", "transport", "magazyn", "zakupy", "szkola", "test",
}


def collect_pseudonyms(rows) -> set:
    # Pseudonimy PhishPLENS z adresów kończących się na 'ano'.
    names = set()
    for r in rows:
        text = " ".join(r[k] for k in ("from", "reply_to", "to", "body"))
        for addr in EMAIL_RE.findall(text):
            for part in re.split(r"[._+-]", addr.split("@")[0].lower()):
                if part.endswith("ano") and len(part) > 5:
                    names.update({part, part[1:]})
    return {n for n in names if len(n) > 4}


def load_private_config() -> dict:
    # Dane właściciela skrzynki z data/private/anonymize.json.
    if not PRIVATE_CONFIG.exists():
        return {"addresses": [], "names": [], "org_domains": [], "org_names": []}
    import json
    cfg = json.loads(PRIVATE_CONFIG.read_text(encoding="utf-8"))
    return {k: [v for v in cfg.get(k, []) if v] for k in ("addresses", "names", "org_domains", "org_names")}


def _words_re(words):
    if not words:
        return None
    alt = "|".join(sorted(map(re.escape, words), key=len, reverse=True))
    return re.compile(r"(?<![\w])(?:" + alt + r")(?![\w])", re.IGNORECASE)


def make_anonymizer(pseudonyms: set, private: dict):
    name_re = re.compile(r"\b(" + "|".join(sorted(map(re.escape, pseudonyms), key=len, reverse=True)) + r")\b",
                         re.IGNORECASE) if pseudonyms else None
    own_addresses = {a.lower() for a in private["addresses"]}
    own_locals = {a.split("@")[0] for a in own_addresses} - GENERIC_LOCALS
    own_names_re = _words_re([n for n in private["names"] if n.lower() not in GENERIC_LOCALS] + sorted(own_locals))
    own_org_domain_re = _words_re(private["org_domains"])
    own_org_re = _words_re(private["org_names"])

    def anon_email(m):
        local, domain = m.group(0).split("@", 1)
        if m.group(0).lower() in own_addresses or local.lower() in own_locals:
            local = "<NAME>"
        domain = ORG_DOMAIN_RE.sub("<ORG_DOMAIN>", domain)
        if own_org_domain_re:
            domain = own_org_domain_re.sub("<ORG_DOMAIN>", domain)
        if (local.lower().endswith("ano") and "<ORG_DOMAIN>" in domain) or RECIPIENT_RE.fullmatch(local):
            local = "<NAME>"
        return f"{local}@{domain}"

    def anonymize(text: str, source: str) -> str:
        text = EMAIL_RE.sub(anon_email, text)
        text = ORG_DOMAIN_RE.sub("<ORG_DOMAIN>", text)
        text = RECIPIENT_RE.sub("<NAME>", text)
        # dane właściciela - we wszystkich źródłach
        if own_org_domain_re:
            text = own_org_domain_re.sub("<ORG_DOMAIN>", text)
        if own_names_re:
            text = own_names_re.sub("<NAME>", text)
        if own_org_re:
            text = own_org_re.sub("<ORG>", text)
        if source == "phishplens":
            if name_re:
                text = name_re.sub("<NAME>", text)
            text = CAP_ANO_RE.sub(lambda m: m.group(0) if m.group(0).lower() in POLISH_ANO_WORDS else "<NAME>", text)
        if source in ORG_NAME_RE:
            text = ORG_NAME_RE[source].sub("<ORG>", text)
        return text

    return anonymize


def strip_subject_tags(subject: str) -> str:
    out = SUBJECT_TAG_RE.sub(lambda m: "" if m.group(1).strip().lower() in SUBJECT_TAGS else m.group(0), subject)
    return " ".join(out.split())


def strip_footers(body: str) -> str:
    for _ in range(3):
        seps = list(FOOTER_SEP_RE.finditer(body))
        if not seps:
            break
        tail = body[seps[-1].start():]
        if len(tail) > FOOTER_MAX_CHARS or not FOOTER_WORDS_RE.search(tail):
            break
        body = body[: seps[-1].start()].rstrip()
    return LIST_LINE_RE.sub("", body)


def normalize_dates(text: str) -> str:
    text = TIME_RE.sub("<TIME>", text)
    text = TZ_RE.sub("", text)
    return YEAR_RE.sub("<YEAR>", text)


def split_address(header: str) -> str:
    # Prawdziwy adres nadawcy. Nazwa wyświetlana ("biuro@bank.pl" <x@zly.top>) jest dowolnym tekstem nadawcy,
    # więc adres w cudzysłowie albo przed nawiasem < > się nie liczy.
    text = QUOTED_RE.sub(" ", (header or "")[:MAX_FIELD_CHARS * 5])
    for part in text.split(","):  # kilku nadawców: pierwszy
        found = ANGLE_ADDR_RE.findall(part)
        if found:
            return found[-1].lower()
        if "<" not in part and (m := EMAIL_RE.search(part)):
            return m.group(0).lower()
    return ""


def display_name(header: str) -> str:
    # 'PKO Bank Polski <powiadomienia@kalmat.ba>' -> 'PKO Bank Polski'; sam adres -> ''.
    header = (header or "")[:MAX_FIELD_CHARS * 5]
    if "<" not in header:
        return ""
    return " ".join(header[: header.index("<")].strip().strip('"').split())


def mask_freemail(addr: str) -> str:
    if "@" not in addr:
        return addr
    local, domain = addr.rsplit("@", 1)
    return f"{local}@<FREEMAIL>" if domain.lower() in FREEMAIL_DOMAINS else addr


def dedup_key(r):
    return (r["subject"].lower().strip(), re.sub(r"\s+", " ", r["body"].lower())[:500])


def clean_row(r: dict, anonymize, source: str, min_body_chars: int = MIN_BODY_CHARS):
    # Czyści jeden mail - tak samo przy treningu i w aplikacji.
    body = normalize_dates(anonymize(strip_footers(r["body"][:MAX_BODY_CHARS]), source)).strip()
    if len(body) < min_body_chars:
        return None
    from_raw, reply_raw = split_address(r["from"]), split_address(r["reply_to"])
    from_addr = mask_freemail(anonymize(from_raw, source))
    reply_addr = mask_freemail(anonymize(reply_raw, source))
    return {
        "_source": source,
        "id": r["id"],
        "label": r.get("label", ""),
        "is_phishing": int(r.get("label") == "phishing"),
        "language": r.get("language", ""),
        "from_address": from_addr,
        "from_domain": from_addr.split("@")[-1] if "@" in from_addr else "",
        "reply_to_address": reply_addr,
        "reply_to_differs": int(bool(reply_raw) and reply_raw != from_raw),
        "subject": normalize_dates(anonymize(strip_subject_tags(r["subject"][:MAX_FIELD_CHARS]), source)),
        "body": body,
        "num_urls": r["num_urls"],
        "urls": anonymize(r["urls"], source),
        "url_domains": anonymize(r["url_domains"], source),
        "attachment_names": r["attachment_names"],
        "from_name": anonymize(display_name(r["from"])[:MAX_FIELD_CHARS], source),
        "auth_spf": r.get("spf", ""), "auth_dkim": r.get("dkim", ""), "auth_dmarc": r.get("dmarc", ""),
        "auth_dkim_domain": anonymize(r.get("dkim_domain") or "", source),
        "auth_dmarc_domain": anonymize(r.get("dmarc_domain") or "", source),
        "received_ts": r.get("received_ts") or "",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Łączy i czyści zbiory do data/processed/dataset_clean.csv (phishing vs bezpieczne).", formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, nargs="+", default=DEFAULT_INPUTS)
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = ap.parse_args()

    rows = []
    for path in args.input:
        if not path.exists():
            print(f"Pomijam brakujący plik: {path}", file=sys.stderr)
            continue
        with open(path, newline="", encoding="utf-8") as fh:
            rows.extend(csv.DictReader(fh))
    total = len(rows)
    removed = Counter()
    src = lambda r: r["source"].split("-")[0]

    # etykiety i języki
    kept = []
    for r in rows:
        if r["label"] not in KEEP_LABELS:
            removed[f"etykieta '{r['label']}'"] += 1
        elif r["language"] not in KEEP_LANGS:
            removed["język inny niż pl/en"] += 1
        else:
            kept.append(r)

    # czyszczenie i anonimizacja
    private = load_private_config()
    if private["addresses"] or private["names"]:
        print(f"Anonimizacja własnej skrzynki: {len(private['addresses'])} adres(ów), "
              f"{len(private['names'])} wariant(ów) imienia/nazwiska (z {PRIVATE_CONFIG.relative_to(PROJECT_ROOT)})")
    anonymize = make_anonymizer(collect_pseudonyms(r for r in rows if src(r) == "phishplens"), private)
    cleaned = []
    for r in kept:
        row = clean_row(r, anonymize, src(r))
        if row is None:
            removed["pusta / zbyt krótka treść"] += 1
            continue
        cleaned.append(row)

    # duplikaty; przy sprzecznych etykietach usuwamy całą grupę
    groups = defaultdict(list)
    for r in cleaned:
        groups[dedup_key(r)].append(r)
    deduped = []
    for grp in groups.values():
        if len({r["label"] for r in grp}) > 1:
            removed["duplikat ze sprzeczną etykietą"] += len(grp)
            continue
        deduped.append(grp[0])
        removed["duplikat"] += len(grp) - 1

    # równoważenie klas
    rng = random.Random(SEED)
    by_source = defaultdict(list)
    for r in deduped:
        by_source[r["_source"]].append(r)
    filler = [r for r in deduped if r["_source"] == FILLER_HAM_SOURCE and r["label"] == "ham"]
    if filler:
        trainable = [r for r in deduped if r["_source"] not in TEST_ONLY_SOURCES]
        n_phish = sum(r["label"] == "phishing" for r in trainable)
        n_other_ham = sum(r["label"] == "ham" for r in trainable) - len(filler)
        n_keep = max(0, min(len(filler), n_phish - n_other_ham))
        if n_keep < len(filler):
            removed[f"{FILLER_HAM_SOURCE}: losowo przycięte (równowaga ham/phishing)"] += len(filler) - n_keep
            keep_ids = {r["id"] for r in rng.sample(filler, n_keep)}
            by_source[FILLER_HAM_SOURCE] = [r for r in by_source[FILLER_HAM_SOURCE]
                                            if r["label"] != "ham" or r["id"] in keep_ids]
    out = [r for rows_ in by_source.values() for r in rows_]
    rng.shuffle(out)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=OUTPUT_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(out)

    print(f"Wejście: {total}  ->  wyjście: {len(out)}  ({args.output})")
    for reason, n in removed.most_common():
        if n:
            print(f"  usunięto {n:5d}: {reason}")
    c = Counter((r["_source"], r["language"], r["label"]) for r in out)
    print("Wynik (źródło / język / etykieta):")
    for k, n in sorted(c.items()):
        print(f"  {'/'.join(k):35s} {n}")
    lab = Counter(r["label"] for r in out)
    print("Razem:", ", ".join(f"{k}={v}" for k, v in sorted(lab.items())))
    print("UWAGA: 'id' służy tylko do odszukania oryginału (i podziału per źródło) - nie używaj go jako cechy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
