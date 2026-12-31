# Pola maila: nagłówki, treść, linki, załączniki.

import email
import re
import socket
from email.policy import EmailPolicy
from html.parser import HTMLParser
from urllib.parse import unquote

# Granice pracy nad jednym mailem. Bez nich spreparowany mail zatrzymywał ocenę całej skrzynki na minuty.
MAX_HEADER_CHARS = 10_000    # jeden nagłówek
MAX_HEAD_BYTES = 1_000_000   # wszystkie nagłówki
MAX_HTML_CHARS = 2_000_000
MAX_MIME_PARTS = 20_000
MAX_URLS = 3_000
MAX_URL_CHARS = 2_000

URL_RE = re.compile(r"""https?://[^\s<>"'()\]]+""", re.IGNORECASE)
WWW_RE = re.compile(r"(?<![\w@/.-])www\.[\w-]{1,63}(?:\.[\w-]{1,63})+", re.IGNORECASE)  # programy pocztowe robią z tego link
_DATA_URI_RE = re.compile(r"data:[\w/+.-]{1,80};base64,[A-Za-z0-9+/=\s]{500,}")  # obrazki wklejone w HTML
_EDGE = "".join(map(chr, range(33)))  # przeglądarka pomija je na początku i końcu adresu
# elementy HTML, które prowadzą pod adres po kliknięciu (base zmienia cel linków względnych)
LINK_ATTRS = {"a": "href", "area": "href", "base": "href", "form": "action", "button": "formaction",
              "input": "formaction"}
_COMMENT_RE = re.compile(r"\([^()]*\)")
_RESINFO_RE = re.compile(r"\s*([a-z0-9-]+)\s*=\s*([a-z0-9-]+)(.*)", re.IGNORECASE | re.DOTALL)
_PROP_RE = re.compile(r"\b([a-z]+\.[a-z0-9-]+)\s*=\s*(\"[^\"]*\"|[^\s;]+)", re.IGNORECASE)

MESSAGE_FIELDS = [
    "from", "reply_to", "return_path", "to", "subject", "date",
    "spf", "dkim", "dmarc", "dkim_domain", "dmarc_domain", "received_ts", "spam_score",
    "has_html", "num_urls", "urls", "url_domains", "link_hosts",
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
        if tag in LINK_ATTRS:
            self.hrefs += [value for name, value in attrs if name == LINK_ATTRS[tag] and value]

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
        parser.close()  # inaczej ginie tekst po ostatnim znaczniku, gdy kończy się np. "&x"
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


def web_url(url: str) -> str:
    # Adres w postaci, w jakiej otworzy go przeglądarka: "https:\\zly.top", "//zly.top" i "https:zly.top"
    # to dla niej ten sam adres. "" - to nie jest link WWW.
    url = re.sub(r"[\t\r\n]", "", url).strip(_EDGE)
    if url[:4].lower() == "www.":
        url = "http://" + url
    m = re.match(r"(?i)(?:(https?):[\\/]*|[\\/]{2,})", url)
    if not m:
        return ""
    end = re.search(r"[?#]", url)
    end = end.start() if end else len(url)
    authority, slash, path = url[m.end():end].replace("\\", "/").partition("/")
    user, at, host = authority.rpartition("@")
    authority = user[:64] + at + host[:300]  # długi login nie może wypchnąć hosta poza limit
    return f"{(m.group(1) or 'https').lower()}://{authority}{slash}{path}{url[end:]}".replace(" ", "%20")[:MAX_URL_CHARS]


def url_host(url: str) -> str:
    # Host z wyniku web_url: bez loginu i portu, ASCII (IDNA), jak w przeglądarce.
    host = unquote(re.split(r"[/?#]", url.split("//", 1)[1], maxsplit=1)[0].rsplit("@", 1)[-1])
    if host.startswith("["):  # IPv6
        return host[1:].split("]")[0].lower()
    host = host.split(":", 1)[0].lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode()  # także pełna szerokość i kropka U+3002
        except UnicodeError:
            pass
    if re.fullmatch(r"[0-9a-fx.]*\d[0-9a-fx.]*", host):  # IP zapisane jako jedna liczba, szesnastkowo itp.
        try:
            host = socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            pass
    return host.strip(".")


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
    out, dkim_results, dkim_domains, dmarc_domain = {}, [], [], ""
    for h in headers[:1]:  # niższe mógł dopisać nadawca, także z nazwą serwera odbiorcy
        for _ in range(10):  # komentarze bywają zagnieżdżone
            h, n = _COMMENT_RE.subn(" ", h)
            if not n:
                break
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
                if method == "dmarc" and method not in out:
                    dmarc_domain = props.get("header.from", "").split("@")[-1].strip(".")
                out.setdefault(method, result)
    if dkim_results:
        out["dkim"] = "pass" if "pass" in dkim_results else dkim_results[0]
    out["dkim_domain"], out["dmarc_domain"] = " ".join(dkim_domains), dmarc_domain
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


class _Policy(EmailPolicy):
    def header_fetch_parse(self, name, value):
        return super().header_fetch_parse(name, value if hasattr(value, "name") else value[:MAX_HEADER_CHARS])


POLICY = _Policy()


def message_from_bytes(data: bytes):
    if data.count(b"\n--") > MAX_MIME_PARTS:
        raise ValueError("za dużo części w mailu")
    return email.message_from_bytes(data, policy=POLICY)


def headers_from_bytes(data: bytes):
    # Same nagłówki: szybko i także wtedy, gdy treści maila nie da się odczytać.
    head = re.split(rb"\r?\n\r?\n", data[:MAX_HEAD_BYTES], maxsplit=1)[0]
    return email.message_from_bytes(head, policy=POLICY)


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
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            attachments.append(filename or "(bez nazwy)")
            # tekst z samą nazwą program pocztowy i tak pokazuje w treści maila
            if disposition == "attachment" or ctype not in ("text/plain", "text/html"):
                continue
        if ctype == "text/plain":
            plain.append(safe_content(part))
        elif ctype == "text/html":
            html.append(safe_content(part))

    html_text, hrefs = html_to_text(_DATA_URI_RE.sub("", "\n".join(html))[:MAX_HTML_CHARS]) if html else ("", [])
    body = "\n".join(plain).strip() or html_text.strip()
    body = re.sub(r"\n\s*\n+", "\n\n", body)

    urls = {}  # adres -> host
    for u in hrefs + URL_RE.findall(body) + URL_RE.findall(html_text):
        u = web_url(u.strip().rstrip(".,;"))
        if u and u not in urls:
            urls[u] = url_host(u)
            if len(urls) > MAX_URLS:  # nie ucinamy listy: zły link mógłby być za setkami zwykłych
                raise ValueError("za dużo linków w mailu")
    domains = list(dict.fromkeys(h for h in urls.values() if h))
    mentions = [url_host("http://" + w) for w in WWW_RE.findall(body[:MAX_HTML_CHARS] + "\n" + html_text)[:MAX_URLS]]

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
        "dmarc_domain": auth.get("dmarc_domain", ""),
        "received_ts": received_ts(msg),
        "spam_score": score.group(1) if score else header(msg, "X-Spam-Score"),
        "has_html": int(bool(html)),
        "num_urls": len(urls),
        "urls": " ".join(urls),
        "url_domains": " ".join(domains),
        "link_hosts": " ".join(dict.fromkeys(domains + mentions)),
        "attachment_names": "; ".join(attachments),
        "body": body,
    }
