# Pola maila: nagłówki, treść, linki, załączniki.

import email
import re
from email import policy
from html.parser import HTMLParser

URL_RE = re.compile(r"""https?://[^\s<>"'()\]]+""", re.IGNORECASE)
_COMMENT_RE = re.compile(r"\([^()]*\)")
_RESINFO_RE = re.compile(r"\s*([a-z0-9-]+)\s*=\s*([a-z0-9-]+)(.*)", re.IGNORECASE | re.DOTALL)
_PROP_RE = re.compile(r"\b([a-z]+\.[a-z0-9-]+)\s*=\s*(\"[^\"]*\"|[^\s;]+)", re.IGNORECASE)

MESSAGE_FIELDS = [
    "from", "reply_to", "return_path", "to", "subject", "date",
    "spf", "dkim", "dmarc", "dkim_domain", "received_ts", "spam_score",
    "has_html", "num_urls", "urls", "url_domains",
    "attachment_names", "body",
]

# Detektor pl/en po częstych słowach; bez krótkich typu "i", "to" (fałszywe trafienia).
_STOPWORDS = {
    "pl": "że się nie jest jak lub oraz dla przez jeśli twoje twoja twój państwa prosimy konto"
          " został została zostało może będzie które który aby tym tego są pan pani bardzo",
    "en": "the and you your for this that with are have please account will from our can not",
    "de": "der die und das ist nicht sie ich mit sich auf für ein eine ihr ihre wir bitte konto",
    "es": "que los del las por una para con cuenta usted",
    "fr": "les des est une pour vous votre qui dans sur pas compte",
    "it": "che per una sono non con del della suo vostro conto",
    "pt": "que uma para não sua seu conta você prezado",  # bez "com" (łapało ".com")
    "nl": "het een van niet dat zijn met uw voor",
}
_STOPWORDS = {lang: set(words.split()) for lang, words in _STOPWORDS.items()}
_WORD_RE = re.compile(r"[a-ząćęłńóśźżäöüßéèêàâçñíóúãõ]+")


def detect_language(text: str) -> str:
    words = _WORD_RE.findall(text.lower()[:5000])
    if len(words) < 5:
        return "unknown"
    scores = {lang: sum(w in sw for w in words) for lang, sw in _STOPWORDS.items()}
    if re.search(r"[ąćęłńśźż]", text[:5000].lower()):
        scores["pl"] += 5
    best = max(scores, key=scores.get)
    return best if scores[best] >= 3 else "unknown"


class _HTMLToText(HTMLParser):
    # Wyciąga widoczny tekst i adresy z href z HTML-a.

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.hrefs, self._skip = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in ("br", "p", "div", "tr", "li"):
            self.parts.append("\n")
        if tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.hrefs.append(value)

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(html: str):
    parser = _HTMLToText()
    try:
        parser.feed(html)
    except Exception:
        pass
    return "".join(parser.parts), parser.hrefs


def safe_content(part) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        charset = (part.get_content_charset() or "utf-8").replace("cp-", "cp")
        try:
            return payload.decode(charset, errors="replace")
        except Exception:  # nieznane kodowanie
            return payload.decode("utf-8", errors="replace")


def header(msg, name: str) -> str:
    try:
        value = msg.get(name, "")
    except Exception:
        try:
            value = msg.get_all(name, [""])[0]
        except Exception:
            value = ""
    return " ".join(str(value or "").split())


def _all_headers(msg, name: str) -> list:
    try:
        return [" ".join(str(v or "").split()) for v in (msg.get_all(name) or [])]
    except Exception:
        return []


def _authserv_ids() -> set:
    # Zaufane serwery odbiorcy (trust.authserv_ids); pusta lista = tylko najwyższy nagłówek.
    try:
        import settings
        return {str(i).strip().lower() for i in settings.get("trust", "authserv_ids") if str(i).strip()}
    except Exception:
        return set()


def auth_results(msg) -> dict:
    # Wyniki SPF/DKIM/DMARC tylko z Authentication-Results serwera odbiorcy.
    # X-Spam-Status i niższe nagłówki może dopisać nadawca, więc ich nie czytamy.
    headers = _all_headers(msg, "Authentication-Results")
    ids = _authserv_ids()
    if ids:
        headers = [h for h in headers if (h.split(";", 1)[0].split() or [""])[0].lower() in ids]
    else:
        headers = headers[:1]
    out, dkim_results, dkim_domains = {}, [], []
    for h in headers:
        while _COMMENT_RE.search(h):
            h = _COMMENT_RE.sub(" ", h)
        for part in h.split(";")[1:]:
            m = _RESINFO_RE.match(part)
            if not m:
                continue
            method, result = m.group(1).lower(), m.group(2).lower()
            props = {k.lower(): v.strip('"').lower() for k, v in _PROP_RE.findall(m.group(3))}
            if method == "dkim":
                dkim_results.append(result)
                d = props.get("header.d") or props.get("header.i", "").split("@")[-1]
                if result == "pass" and d and d not in dkim_domains:
                    dkim_domains.append(d.strip("."))
            elif method in ("spf", "dmarc"):
                out.setdefault(method, result)
    if dkim_results:
        out["dkim"] = "pass" if "pass" in dkim_results else dkim_results[0]
    out["dkim_domain"] = " ".join(dkim_domains)
    return out


def received_ts(msg) -> str:
    # Czas z najwyższego Received (dopisał go serwer odbiorcy, nie nadawca).
    from email.utils import parsedate_to_datetime
    rec = _all_headers(msg, "Received")
    if not rec or ";" not in rec[0]:
        return ""
    try:
        return str(int(parsedate_to_datetime(rec[0].rsplit(";", 1)[1].strip()).timestamp()))
    except Exception:
        return ""


def message_from_bytes(data: bytes):
    return email.message_from_bytes(data, policy=policy.default)


def parse_message(msg) -> dict:
    plain, html, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        try:
            filename = part.get_filename()
            disposition = (part.get_content_disposition() or "").lower()
        except Exception:
            filename, disposition = None, ""
        if filename or disposition == "attachment":
            attachments.append(filename or "(bez nazwy)")
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain.append(safe_content(part))
        elif ctype == "text/html":
            html.append(safe_content(part))

    html_text, hrefs = html_to_text("\n".join(html)) if html else ("", [])
    body = "\n".join(plain).strip() or html_text.strip()
    body = re.sub(r"\n\s*\n+", "\n\n", body)

    urls = []
    for u in hrefs + URL_RE.findall(body) + URL_RE.findall(html_text):
        u = u.strip().rstrip(".,;")
        if u.lower().startswith(("http://", "https://")) and u not in urls:
            urls.append(u)
    domains = []
    for u in urls:
        d = u.split("/")[2].split("@")[-1].split(":")[0].lower()
        if d and d not in domains:
            domains.append(d)

    auth = auth_results(msg)
    score = re.search(r"score=(-?[\d.]+)", header(msg, "X-Spam-Status"))

    return {
        "from": header(msg, "From"),
        "reply_to": header(msg, "Reply-To"),
        "return_path": header(msg, "Return-Path"),
        "to": header(msg, "To"),
        "subject": header(msg, "Subject"),
        "date": header(msg, "Date"),
        "spf": auth.get("spf", ""),
        "dkim": auth.get("dkim", ""),
        "dmarc": auth.get("dmarc", ""),
        "dkim_domain": auth.get("dkim_domain", ""),
        "received_ts": received_ts(msg),
        "spam_score": score.group(1) if score else header(msg, "X-Spam-Score"),
        "has_html": int(bool(html)),
        "num_urls": len(urls),
        "urls": " ".join(urls),
        "url_domains": " ".join(domains),
        "attachment_names": "; ".join(attachments),
        "body": body,
    }
