# Łączenie maili phishingowych w kampanie po wspólnej infrastrukturze, treści i marce.
# Kampania = maile z tymi samymi śladami. To hipoteza do sprawdzenia, nie wskazanie sprawcy.
#
# Dwa maile łączy jedna cecha mocna (ten sam adres linku, nadawca, plik albo prawie ta sama treść)
# lub dwie różne cechy słabsze (domena linku, domena nadawcy, podobna treść, marka).

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import combinations
from urllib.parse import urlsplit

from features import base_domain
from ioc import FREEMAIL, SHARED_HOSTS, SHARED_SENDERS, _in, defang

# Progi podobieństwa treści dobrane ręcznie przez przegląd par ze zbioru PhishPLENS.
SAME_TEXT, SIMILAR_TEXT = 0.7, 0.4
MIN_TEXT = 100      # krótsza treść (np. sama stopka) nic nie mówi
WINDOW_DAYS = 90    # maile bardziej odległe w czasie nie łączą się bezpośrednio (mail bez daty: bez limitu)
MAX_SHARED = 50     # cecha wspólna dla większej liczby maili to raczej popularna usługa

STRONG = {"url": "ten sam adres linku", "sender": "ten sam adres nadawcy lub odpowiedzi", "file": "ten sam załącznik",
          "same_text": "prawie ta sama treść"}
WEAK = {"link_domain": "ta sama domena linku", "sender_domain": "ta sama domena nadawcy lub odpowiedzi",
        "similar_text": "podobna treść", "brand": "ta sama marka"}
REASONS = STRONG | WEAK


@dataclass
class Campaign:
    mails: list
    links: Counter = field(default_factory=Counter)  # powód -> liczba połączonych par

    @property
    def key(self) -> str:
        return self.mails[0].key  # najwcześniejszy mail: dołożenie nowszych nie zmienia identyfikatora

    @property
    def first(self):
        return self.mails[0].when

    @property
    def last(self):
        return max(m.when for m in self.mails if m.dated == self.dated)

    @property
    def dated(self) -> bool:
        return self.mails[0].dated  # maile z prawdziwą datą są na początku

    @property
    def period(self) -> str:
        if not self.dated:
            return "nieznany (maile bez daty)"
        missing = sum(not m.dated for m in self.mails)
        return f"{self.first:%Y-%m-%d} do {self.last:%Y-%m-%d}" + (f" (bez daty: {missing})" if missing else "")

    @property
    def brands(self) -> list:
        return [b for b, _ in Counter(b for m in self.mails for b in m.result.brands).most_common()]

    @property
    def name(self) -> str:
        month = f"{self.first:%Y-%m}" if self.dated else "bez daty"
        return f"Phishing {month} {self.brands[0] if self.brands else 'bez marki'} ({self.key[:8]})"

    def shared(self) -> list:
        # Wskaźniki obecne w co najmniej dwóch mailach: [(ioc, liczba maili)].
        seen, count = {}, Counter()
        for m in self.mails:
            for i in m.result.iocs:
                seen[(i.kind, i.value)] = i
                count[(i.kind, i.value)] += 1
        return [(seen[k], n) for k, n in count.most_common() if n > 1]


def normalize_text(body: str) -> str:
    # Same słowa: bez linków, adresów i liczb, które różnią kopie tego samego szablonu.
    text = re.sub(r"https?://\S+|\S+@\S+|\S*\.\S*\.\S*|[\d_]+", " ", (body or "").lower())
    return " ".join(re.findall(r"[^\W\d_]{2,}", text))


def features(mail, victim_domains=frozenset()) -> set:
    # Cechy infrastruktury i marki. Domeny odbiorców odpadają: podrobiony nadawca „z mojej firmy”
    # połączyłby każdy phishing wysłany do tej firmy.
    out = {("brand", b) for b in mail.result.brands}
    for i in mail.result.iocs:
        if i.kind == "file":
            out.add(("file", i.value))
        elif i.kind == "url":
            host = urlsplit(i.value).hostname or ""
            if base_domain(host) in victim_domains:
                continue
            shared = _in(host, SHARED_HOSTS)
            # przycięty adres mógł różnić się parametrami, a sama strona główna to tyle co domena
            if not i.prefix and urlsplit(i.value).path not in ("", "/"):
                out.add(("url", i.value))
            if not shared:
                out.add(("link_domain", host))
        elif i.kind == "email":
            domain = i.value.rsplit("@", 1)[1]
            if base_domain(domain) in victim_domains:
                continue
            out.add(("sender", i.value))
            if domain not in FREEMAIL and not _in(domain, SHARED_SENDERS):
                out.add(("sender_domain", domain))
    return out


def similar_texts(texts):
    # (i, j, podobieństwo) dla par o podobnej treści; miara nie zależy od reszty zbioru.
    idx = [n for n, t in enumerate(texts) if len(t) >= MIN_TEXT]
    if len(idx) < 2:
        return
    from scipy.sparse import triu
    from sklearn.feature_extraction.text import HashingVectorizer
    x = HashingVectorizer(ngram_range=(1, 2), alternate_sign=False, binary=True).transform([texts[n] for n in idx])
    pairs = triu(x @ x.T, k=1).tocoo()
    for a, b, v in zip(pairs.row, pairs.col, pairs.data):
        if v >= SIMILAR_TEXT:
            yield idx[a], idx[b], float(v)


def find_links(mails, window_days: int = WINDOW_DAYS) -> dict:
    # {(i, j): zbiór powodów} tylko dla par, które spełniają regułę łączenia.
    victims = {d for m in mails for d in m.victim_domains}
    index = defaultdict(list)
    for n, m in enumerate(mails):
        for f in features(m, victims):
            index[f].append(n)
    reasons = defaultdict(set)
    for (kind, _), members in index.items():
        # popularna marka nie jest powodem do pominięcia: i tak wymaga drugiej cechy
        if len(members) <= MAX_SHARED or kind == "brand":
            for pair in combinations(members, 2):
                reasons[pair].add(kind)
    for a, b, v in similar_texts([m.text for m in mails]):
        reasons[(a, b)].add("same_text" if v >= SAME_TEXT else "similar_text")
    window = timedelta(days=window_days)
    return {(a, b): r for (a, b), r in reasons.items()
            if (r & STRONG.keys() or len(r) >= 2)
            and (not (mails[a].dated and mails[b].dated) or abs(mails[a].when - mails[b].when) <= window)}


def group(mails, window_days: int = WINDOW_DAYS) -> list:
    # Kampanie z co najmniej dwóch maili, od największej.
    parent = list(range(len(mails)))

    def root(n):
        while parent[n] != n:
            parent[n] = parent[parent[n]]
            n = parent[n]
        return n

    links = find_links(mails, window_days)
    for a, b in links:
        parent[root(a)] = root(b)
    members, why = defaultdict(list), defaultdict(Counter)
    for n, m in enumerate(mails):
        members[root(n)].append(m)
    for (a, _), r in links.items():
        why[root(a)].update(r)
    found = [Campaign(sorted(ms, key=lambda m: (not m.dated, m.when, m.key)), why[r]) for r, ms in members.items() if len(ms) > 1]
    return sorted(found, key=lambda c: (-len(c.mails), c.first, c.key))


def why_text(campaign) -> str:
    return ", ".join(f"{REASONS[k]} ({n})" for k, n in campaign.links.most_common())


def markdown(campaigns, total: int, tlp: str) -> str:
    # Szkic raportu. Bez tematów, treści i odbiorców; adresy w postaci nieklikalnej.
    from stix_export import TECHNIQUES, techniques
    grouped = sum(len(c.mails) for c in campaigns)
    out = ["# Kampanie phishingowe: szkic raportu", "",
           f"TLP:{tlp.upper()}. Maile: {total}, w kampaniach: {grouped}, kampanie: {len(campaigns)}.", "",
           "Kampania to maile ze wspólnymi śladami. Grupowanie jest automatyczne i nie wskazuje sprawcy.", "",
           "## Najważniejsze wnioski", "", "_Do uzupełnienia przez analityka: co się dzieje, kogo dotyczy, co zrobić._", ""]
    for c in campaigns:
        tech = sorted({t for m in c.mails for t in techniques(m.result)})
        out += [f"## {c.name}", "", f"- **Maile:** {len(c.mails)}",
                f"- **Okres:** {c.period}",
                f"- **Marki:** {', '.join(c.brands) or 'nie rozpoznano'}",
                f"- **ATT&CK:** {', '.join(f'{t} {TECHNIQUES[t]}' for t in tech)}",
                f"- **Co łączy maile (liczba par):** {why_text(c)}"]
        shared = c.shared()
        if shared:
            out += ["", "| typ | wspólny ślad | pewność | maile |", "|---|---|---|---|"]
            out += [f"| {i.kind} | `{defang(i.value).replace('|', '%7C').replace('`', '%60')}` | {i.confidence} | {n} |"
                    for i, n in shared[:10]]
            if len(shared) > 10:
                out.append(f"\nPozostałe wspólne ślady ({len(shared) - 10}) są w paczce STIX.")
        out += ["", "**Ocena analityka:** _do uzupełnienia (hipoteza, dowody za i przeciw, poziom pewności)._", ""]
    return "\n".join(out)
