# Wskaźniki zagrożeń (IOC) z maila uznanego za phishing.
# Moduł nie ocenia, czy mail jest phishingiem - to robi decision.py.
# Link w phishingu nie musi być złośliwy (stopka, prawdziwa strona banku), dlatego każdy wskaźnik ma pewność i powody.

import base64
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email.utils import getaddresses
from urllib.parse import quote, unquote, urlsplit

import idna

from attachment_rules import attachment_risk
from clean_dataset import FREEMAIL_DOMAINS, OTHER_FREEMAIL
from features import BRANDS, SHORTENERS, _brands_in, _official, base_domain, plain_letters
from scoring import _lookalike, blocklisted, genuine_host
from trusted_senders import is_relay_sender

# Pewność 0-100: ustalona ręcznie, nie wyliczona z danych.
CERT_LISTED, IMPERSONATION, DANGEROUS_FILE, IP_HOST = 90, 70, 70, 60
IN_PHISHING = 50   # konkretny adres użyty w phishingu, bez innych dowodów
MIN_FILE_BYTES = 32  # mniejsze to zaślepki po usuniętym załączniku (np. w PhishPLENS), wspólne dla obcych maili
CONTEXT = 30       # może należeć do niewinnej firmy (np. przejęta strona)

# Hosty z treścią wielu użytkowników: zły może być konkretny adres, nigdy cała domena.
SHARED_HOSTS = SHORTENERS | {
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "share.google",
    "storage.googleapis.com", "script.google.com", "forms.office.com", "forms.cloud.microsoft", "1drv.ms",
    "onedrive.live.com", "dropbox.com", "wetransfer.com", "we.tl", "github.com", "raw.githubusercontent.com",
    "amazonaws.com", "mediafire.com", "surveymonkey.com", "ipfs.io", "t.me", "telegra.ph", "canva.com", "notion.site", "linktr.ee",
}
FREEMAIL = FREEMAIL_DOMAINS | OTHER_FREEMAIL | {"tutamail.com"}
# Wysyłka dla wielu klientów: adres nadawcy jest wspólny.
SHARED_SENDERS = {"netsuite.com", "sendgrid.net", "mailchimpapp.net", "amazonses.com", "mailgun.org",
                  "salesforce.com", "hubspotemail.net", "sendinblue.com", "brevosend.com", "ispgateway.de",
                  "livemail.co.uk"}

# Prawdziwe serwisy spoza tabeli marek. Phishing często ma wklejony cudzy newsletter albo obrazki z takich stron.
# Lista ręczna i niepełna: domena spoza niej nie jest przez to podejrzana.
KNOWN_LEGIT = {
    "o2online.de", "spectrum.net", "spectrum.com", "hsi.org", "wikipedia.org", "wikimedia.org", "eset.com", "eset.pl",
    "avast.com", "bing.com", "duckduckgo.com", "indeed.com", "doubleclick.net", "adnxs.com", "adform.net",
    "twitter.com", "x.com", "bnpparibas.pl", "centrum24.pl", "paynow.pl", "medscape.com", "iras.gov.sg", "example.com",
    # filtry poczty przepisujące linki: właściwy adres jest w usuniętych parametrach
    "secure-web.cisco.com", "linkprotect.cudasvc.com", "safelinks.protection.outlook.com", "urldefense.com",
    "urldefense.proofpoint.com",
}
# Marki tylko do opisu kampanii. Osobno od features.BRANDS: tamta tabela to cechy modelu,
# więc jej zmiana wymaga treningu i nowych progów.
EXTRA_BRANDS = {"ing": re.compile(r"\bINGBANK\b"), "bnp_paribas": re.compile(r"(?i)\bbnp\s*paribas\b")}

ADDRESS_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
HOST_RE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})")
TOKEN_RE = re.compile(r"(?=.*\d)(?=.*[a-z])[a-z0-9_\-=.~]{24,}", re.IGNORECASE)


DOCUMENT_RE = re.compile(r"(?=.*\d)(?=.*[a-zA-Z])[\w.=~-]{8,}")


@dataclass
class IOC:
    kind: str  # url, domain, ip, email, file
    value: str
    confidence: int
    reasons: list = field(default_factory=list)
    prefix: bool = False  # adres przycięty: dopasowuj po początku


@dataclass
class Extraction:
    iocs: list
    skipped: list  # (wartość, powód)
    brands: list
    has_links: bool
    has_attachments: bool


def _in(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def official_domain(host: str) -> bool:
    return any(_official(host, officials) for _, _, officials in BRANDS.values())


def brands_in(text: str) -> set:
    # Marki także po podmianie liter: „lNG” z małym L, „Nеtflix” z cyrylicą.
    plain = re.sub(r"\bl(?=[A-Z]{2})", "I", plain_letters(text))
    return set(_brands_in(plain)) | {b for b, rx in EXTRA_BRANDS.items() if rx.search(plain)}


def defang(value: str) -> str:
    # Zapis, którego nie da się przypadkiem kliknąć.
    return re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE).replace(".", "[.]").replace("@", "[@]")


def normalize_host(host: str) -> str:
    # Małe litery i punycode; "" gdy to nie jest poprawna domena ani IP.
    host = (host or "").strip().strip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        if not host.isascii():
            host = idna.encode(host, uts46=True).decode()
        elif "xn--" in host:
            idna.decode(host)
    except UnicodeError:  # także idna.IDNAError
        return ""
    return host if HOST_RE.fullmatch(host) else ""


def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _victim_forms(addresses) -> set:
    # Postacie, w jakich adres ofiary bywa zaszyty w linku.
    out = set()
    for a in addresses:
        raw = a.encode()
        out |= {a, a.replace("@", "="), raw.hex(),
                base64.b64encode(raw).decode().rstrip("=").lower(),
                base64.urlsafe_b64encode(raw).decode().rstrip("=").lower()}
    return out


def _victim_domains(addresses) -> set:
    # Phishing wpisuje też domenę firmy ofiary w ścieżkę; darmowa skrzynka nikogo nie wskazuje.
    return {base_domain(a.rsplit("@", 1)[1]) for a in addresses if "@" in a} - FREEMAIL


def _names_document(url: str, host: str) -> bool:
    # Czy przycięty adres we wspólnej usłudze wskazuje jeszcze konkretny dokument.
    # Sam ".../drawings/d/" albo ".../uc" pasowałby do plików wszystkich użytkowników.
    segments = [s for s in urlsplit(url).path.split("/") if s]
    if _in(host, SHORTENERS):
        return bool(segments)
    return any(DOCUMENT_RE.fullmatch(s) for s in segments)


def clean_url(url: str, victims=frozenset()):
    # -> (adres, host, czy_przycięty) albo None. Usuwa login, parametry, kotwicę
    # i ścieżkę od miejsca, w którym zaczyna się adres e-mail, domena odbiorcy lub długi token.
    try:
        parts = urlsplit(url.strip().rstrip("<>\"'"))  # resztki HTML-a wokół linku
        host, port = normalize_host(parts.hostname or ""), parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    forms = _victim_forms(victims) | _victim_domains(victims)
    trimmed = bool(parts.query or parts.fragment)
    shared = _in(host, SHARED_HOSTS)
    kept = []
    for seg in (parts.path or "/").split("/")[1:]:
        plain = unquote(seg).lower()
        # we wspólnej usłudze długi ciąg to identyfikator dokumentu, bez niego wskaźnik blokowałby całą usługę
        token = TOKEN_RE.fullmatch(plain) and not shared
        if ADDRESS_RE.search(plain) or token or any(f in plain for f in forms):
            trimmed = True
            kept.append("")
            break
        kept.append(quote(seg, safe="%:@!$&'()*+,;=~"))  # polskie znaki itp. w postaci dozwolonej w URI
    netloc = f"[{host}]" if ":" in host else host
    if port and port != {"http": 80, "https": 443}[scheme]:
        netloc += f":{port}"
    return f"{scheme}://{netloc}/" + "/".join(kept), host, trimmed


def _evidence(host: str, blocklist):
    if blocklisted([host], blocklist):
        return CERT_LISTED, "domena na Liście ostrzeżeń CERT Polska"
    if _lookalike([host]):
        return IMPERSONATION, "domena udaje markę"
    return None


def _addresses(value: str) -> list:
    return [a.lower() for _, a in getaddresses([value or ""]) if ADDRESS_RE.fullmatch(a)]


def extract(parsed: dict, files=(), own_addresses=(), own_domains=(), blocklist=None) -> Extraction:
    # parsed: wynik email_features.parse_message; files: wynik attachment_files.
    own = {a.lower() for a in own_addresses}
    own_domains = {d.lower() for d in own_domains}
    victims = own | set(_addresses(parsed.get("to", "")))
    # firma odbiorcy też nie może trafić do eksportu (np. nadawca podszywa się pod jej kadry)
    own_domains |= {d for d in _victim_domains(victims) if not blocklisted([d], blocklist)}
    found, skipped = {}, []

    def add(kind, value, confidence, reason, prefix=False):
        ioc = found.setdefault((kind, value), IOC(kind, value, confidence, [], prefix))
        ioc.confidence = max(ioc.confidence, confidence)
        ioc.prefix = ioc.prefix or prefix
        if reason not in ioc.reasons:
            ioc.reasons.append(reason)

    def skip(value, reason):
        if (value, reason) not in skipped:
            skipped.append((value, reason))

    for raw in str(parsed.get("urls", "") or "").split():
        cleaned = clean_url(raw, victims)
        if cleaned is None:
            skip("(link)", "niepoprawny adres")
            continue
        url, host, trimmed = cleaned
        if _in(host, own_domains):
            skip(host, "domena własnej organizacji")
            continue
        ip = _ip(host)
        if ip is not None:
            if not ip.is_global:
                skip(host, "adres IP spoza internetu")
                continue
            add("ip", host, IP_HOST, "link prowadzi wprost na adres IP")
            add("url", url, IP_HOST, "link prowadzi wprost na adres IP", trimmed)
            continue
        shared = _in(host, SHARED_HOSTS)
        evidence = None if shared else _evidence(host, blocklist)
        if evidence:
            add("domain", host, *evidence)
            add("url", url, *evidence, trimmed)
        elif shared:
            # sam host po przycięciu nic nie mówi, a blokowałby całą usługę
            if urlsplit(url).path == "/" or (trimmed and not _names_document(url, host)):
                skip(host, "wspólna usługa bez konkretnej ścieżki")
            else:
                add("url", url, IN_PHISHING, "konkretny adres we wspólnej usłudze", trimmed)
        elif official_domain(host) or genuine_host(host):
            skip(host, "oficjalna domena marki")
        elif _in(host, KNOWN_LEGIT):
            skip(host, "znany legalny serwis")
        else:
            # sama strona główna to tyle co domena: blokada uderzyłaby w całą, być może przejętą witrynę
            # (także po odcięciu parametrów, bo wzorzec obejmuje wtedy wszystko w tej domenie)
            home = urlsplit(url).path == "/"
            add("url", url, CONTEXT if home else IN_PHISHING,
                "strona główna linkowana w phishingu" if home else "link w phishingu", trimmed)
            add("domain", host, CONTEXT, "host linku, może być przejętą stroną")

    for name, label in (("from", "nadawca"), ("reply_to", "adres odpowiedzi")):
        for address in _addresses(parsed.get(name, "")):
            local, domain = address.rsplit("@", 1)
            domain = normalize_host(domain)
            if not domain:
                continue
            address = f"{local}@{domain}"
            if address in victims or _in(domain, own_domains):
                skip("(adres odbiorcy)", f"{label}: adres lub domena odbiorcy")
            # alias przekazujący pocztę (np. duck.com): nadawca_at_domena_ODBIORCA@duck.com
            elif any(f in local for f in _victim_forms(victims)) or any(
                    v.endswith("@" + domain) and local.endswith("_" + v.split("@")[0]) for v in victims):
                skip(domain, f"{label}: adres odbiorcy zaszyty w adresie")
            elif domain in FREEMAIL:
                add("email", address, IN_PHISHING, f"{label} phishingu (darmowa skrzynka)")
            elif _in(domain, SHARED_SENDERS) or is_relay_sender(address):
                skip(domain, f"{label}: wspólna usługa wysyłkowa")
            elif official_domain(domain) or genuine_host(domain):
                skip(domain, f"{label}: oficjalna domena marki, adres prawdopodobnie podrobiony")
            else:
                evidence = _evidence(domain, blocklist)
                add("email", address, *(evidence or (IN_PHISHING, f"{label} phishingu")))
                add("domain", domain, *(evidence or (CONTEXT, f"{label}: domena, może być przejęta")))

    for filename, sha256 in files:
        level, _ = attachment_risk(filename)
        if level == "high":
            add("file", sha256, DANGEROUS_FILE, "niebezpieczny typ załącznika")
        elif level == "medium":
            add("file", sha256, IN_PHISHING, "ryzykowny typ załącznika")
        else:
            add("file", sha256, CONTEXT, "załącznik zwykłego typu")

    display = " ".join(n for n, _ in getaddresses([parsed.get("from", "") or ""]))
    return Extraction(list(found.values()), skipped,
                      sorted(brands_in(display) | brands_in(parsed.get("subject", ""))),
                      bool(parsed.get("urls")), bool(parsed.get("attachment_names")))


def attachment_files(msg) -> list:
    # (nazwa, SHA-256) załączników. Nazwa służy tylko do oceny typu: może zawierać dane odbiorcy.
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        try:
            name = part.get_filename()
            if not (name or part.get_content_disposition() == "attachment"):
                continue
            payload = part.get_payload(decode=True)
        except Exception:  # uszkodzona część MIME
            continue
        if payload and len(payload) >= MIN_FILE_BYTES:
            out.append((name or "(bez nazwy)", hashlib.sha256(payload).hexdigest()))
    return out
