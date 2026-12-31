# Zaufani nadawcy: znani z historii, DMARC=pass albo DKIM=pass z domeny nadawcy, bez zgłoszeń i usług-przekaźników.

import json
import os
import time
from collections import Counter
from pathlib import Path

import settings  # noqa: E402
from clean_dataset import OTHER_FREEMAIL

AUTH_PASS = {"pass"}
# znaczniki anonimizacji i darmowe skrzynki: domena należy do wielu obcych osób
UNTRUSTABLE_DOMAINS = {"", "<freemail>", "<org_domain>"} | OTHER_FREEMAIL
MAX_LINKS = 40  # domen linków zapamiętanych na nadawcę
DAY = 86400
# Usługi-przekaźniki (Google Drive, DocuSign...) wysyłają treść od dowolnych osób, więc nigdy nie są zaufane.


def _setting(key: str, default):
    try:
        return settings.get("trust", key)
    except KeyError:
        return default


def min_address_count() -> int:
    return settings.get("trust", "min_address_count")


def min_domain_count() -> int:
    return settings.get("trust", "min_domain_count")


def min_days() -> float:
    return float(_setting("min_days", 7))


def is_relay_sender(address: str) -> bool:
    a = (address or "").lower()
    return any(p.lower() in a for p in settings.get("trust", "relay_patterns"))


def same_or_parent(domain: str, other: str) -> bool:
    # domain to other albo jego domena nadrzędna (lub odwrotnie)
    a, b = (domain or "").lower().strip("."), (other or "").lower().strip(".")
    if not a or not b or "." not in a or "." not in b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _auth_ok(row) -> bool:
    # SPF nie wystarcza: potrzebny DMARC albo podpis DKIM domeny z pola From.
    # Wynik DMARC musi dotyczyć tej samej domeny, którą odczytaliśmy jako nadawcę.
    g = lambda k: str(row.get(k, "") or "").lower()
    if g("auth_dmarc") in AUTH_PASS and (not g("auth_dmarc_domain")
                                         or same_or_parent(g("auth_dmarc_domain"), g("from_domain"))):
        return True
    if g("auth_dkim") not in AUTH_PASS:
        return False
    return any(same_or_parent(d, g("from_domain")) for d in g("auth_dkim_domain").split())


def _ts(value):
    try:
        v = float(value)
        return v if v > 0 else None
    except (TypeError, ValueError):
        return None


class TrustedSenders:
    def __init__(self, addresses: Counter, domains: Counter, blocked: set = frozenset(),
                 seen: dict = None, links: dict = None, allowed: set = frozenset()):
        self.addresses, self.domains, self.blocked = Counter(addresses), Counter(domains), set(blocked)
        self.seen = {k: list(v) for k, v in (seen or {}).items()}  # adres/domena -> [pierwszy, ostatni] (unix)
        self.links = {k: list(v) for k, v in (links or {}).items()}  # adres/domena -> domeny linków
        self.allowed = set(allowed)  # oznaczeni przez użytkownika jako bezpieczni

    @classmethod
    def from_history(cls, rows, phishing_rows=None, scores=None, warning=None):
        # rows - bezpieczne maile użytkownika, phishing_rows - maile zgłoszone jako phishing.
        # scores - wyniki final_scores (bez trusted) dla rows; maile z wynikiem >= warning są pomijane.
        # warning bierzemy z progów modelu: bundle["thresholds"]["warning"].
        if scores is not None:
            if warning is None:
                raise ValueError("from_history: podaj warning razem ze scores")
            rows = rows[[float(s) < float(warning) for s in scores]]
        t = cls(Counter(), Counter())
        if phishing_rows is not None and len(phishing_rows):
            t.blocked = {a.lower() for a in phishing_rows["from_address"] if a}
        from scoring import link_hosts
        has_ts = "received_ts" in rows.columns
        has_links = "url_domains" in rows.columns
        for _, r in rows.iterrows():
            t.observe(r.get("from_address", ""), r.get("from_domain", ""),
                      link_hosts(r) if has_links else None,
                      _ts(r.get("received_ts")) if has_ts else None, track_time=has_ts)
        return t

    def merge(self, other: "TrustedSenders"):
        # Dołącza historię z innej listy (np. z init konta).
        # max zamiast sumy: ponowne init nie dubluje liczników
        for a, c in other.addresses.items():
            if a not in self.blocked:
                self.addresses[a] = max(self.addresses.get(a, 0), c)
        for d, c in other.domains.items():
            self.domains[d] = max(self.domains.get(d, 0), c)
        self.blocked |= other.blocked
        for a in other.blocked:
            self.addresses.pop(a, None)
        for k, (first, last) in other.seen.items():
            cur = self.seen.get(k)
            self.seen[k] = [min(cur[0], first), max(cur[1], last)] if cur else [first, last]
        for k, hosts in other.links.items():
            self._add_links(k, hosts)
        return self

    def _span_ok(self, key: str) -> bool:
        # pierwszy i ostatni mail muszą być odległe o trust.min_days
        if min_days() <= 0:
            return True
        s = self.seen.get(key)
        return bool(s) and s[1] - s[0] >= min_days() * DAY

    def is_known(self, row) -> bool:
        # Historia i uwierzytelnienie, bez sprawdzania treści maila.
        if not _auth_ok(row):
            return False
        a = str(row.get("from_address", "")).lower()
        d = str(row.get("from_domain", "")).lower()
        if not a or a in self.blocked or "<" in a or is_relay_sender(a):
            return False
        if a in self.allowed:
            return True
        if self.addresses[a] >= min_address_count() and self._span_ok(a):
            return True
        return d not in UNTRUSTABLE_DOMAINS and self.domains[d] >= min_domain_count() and self._span_ok(d)

    def new_link_domains(self, row) -> list:
        # Domeny linków, których ten nadawca (lub jego domena) wcześniej nie wysyłał.
        if not _setting("check_link_domains", True):
            return []
        from scoring import link_hosts
        a = str(row.get("from_address", "")).lower()
        d = str(row.get("from_domain", "")).lower()
        known = self.links.get(a, self.links.get(d))
        if known is None:  # brak danych (starszy plik) - nie oceniamy
            return []
        return [h for h in link_hosts(row)
                if not same_or_parent(h, d) and not any(same_or_parent(h, k) for k in known)]

    def is_trusted(self, row) -> bool:
        # Zaufanie nie obowiązuje, gdy mail ma silny sygnał phishingu.
        if not self.is_known(row):
            return False
        from scoring import strong_signals
        return not strong_signals(row) and not self.new_link_domains(row)

    # oznaczenia użytkownika
    def allow(self, address: str):
        # Mail oznaczony jako bezpieczny - nadawca zaufany.
        a = (address or "").lower()
        if a and "<" not in a:
            self.blocked.discard(a)
            self.allowed.add(a)
            self.addresses[a] = max(self.addresses[a], min_address_count())

    def block(self, address: str):
        # Zgłoszony phishing - nadawca nigdy nie będzie zaufany.
        a = (address or "").lower()
        if a:
            self.blocked.add(a)
            self.allowed.discard(a)
            self.addresses.pop(a, None)

    def _add_links(self, key: str, hosts):
        cur = self.links.setdefault(key, [])
        for h in hosts:
            if h in cur:
                cur.remove(h)
            cur.append(h)
        del cur[:-MAX_LINKS]

    def observe(self, address: str, domain: str, link_domains=None, when=None, track_time: bool = True):
        # link_domains - domeny linków z maila (lista); when - czas maila, domyślnie teraz.
        a, d = (address or "").lower(), (domain or "").lower()
        now = when if when is not None else (time.time() if track_time else None)
        for key, counter in ((a, self.addresses), (d, self.domains)):
            if not key or key in self.blocked:
                continue
            counter[key] += 1
            if now is not None:
                s = self.seen.get(key)
                self.seen[key] = [min(s[0], now), max(s[1], now)] if s else [now, now]
            if link_domains is not None:
                self._add_links(key, link_domains)

    # zapis i odczyt
    def save(self, path: Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {"addresses": self.addresses, "domains": self.domains, "blocked": sorted(self.blocked),
                "allowed": sorted(self.allowed), "seen": self.seen, "links": self.links}
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path):
        path = Path(path)
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            t = cls(Counter(d["addresses"]), Counter(d["domains"]), set(d.get("blocked", [])),
                    d.get("seen"), d.get("links"), set(d.get("allowed", [])))
        except FileNotFoundError:
            return cls(Counter(), Counter())
        except (ValueError, KeyError, TypeError, AttributeError):
            # uszkodzony plik: kopia obok i pusta lista
            try:
                path.replace(path.with_name(f"{path.name}.corrupt-{int(time.time())}"))
            except OSError:
                pass
            return cls(Counter(), Counter())
        if "seen" not in d:
            # plik sprzed zapisu dat: dotychczasowi nadawcy zachowują zaufanie
            now = time.time()
            t.seen = {k: [0, now] for k in list(t.addresses) + list(t.domains)}
        return t
