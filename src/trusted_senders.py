"""Zaufani nadawcy: niższy wynik modelu dla nadawców znanych z historii skrzynki.

Warunki: wystarczająca historia (adres lub domena firmowa), brak zgłoszeń phishingu,
DKIM/SPF/DMARC=pass i nadawca nie jest usługą-przekaźnikiem. Reguły działają nadal.
"""

import json
from collections import Counter
from pathlib import Path

import settings  # noqa: E402

AUTH_PASS = {"pass"}
UNTRUSTABLE_DOMAINS = {"", "<freemail>", "<org_domain>"}  # znaczniki anonimizacji / darmowe skrzynki
# Usługi-przekaźniki (Google Drive, DocuSign...) wysyłają treść od dowolnych osób, więc nigdy nie są zaufane.


def min_address_count() -> int:
    return settings.get("trust", "min_address_count")


def min_domain_count() -> int:
    return settings.get("trust", "min_domain_count")


def is_relay_sender(address: str) -> bool:
    a = (address or "").lower()
    return any(p.lower() in a for p in settings.get("trust", "relay_patterns"))


def _auth_ok(row) -> bool:
    return any(str(row.get(k, "")).lower() in AUTH_PASS for k in ("auth_dkim", "auth_spf", "auth_dmarc"))


class TrustedSenders:
    def __init__(self, addresses: Counter, domains: Counter, blocked: set = frozenset()):
        self.addresses, self.domains, self.blocked = Counter(addresses), Counter(domains), set(blocked)

    @classmethod
    def from_history(cls, rows, phishing_rows=None):
        """rows - bezpieczne maile użytkownika, phishing_rows - maile zgłoszone jako phishing."""
        addr = Counter(a.lower() for a in rows["from_address"] if a)
        dom = Counter(d.lower() for d in rows["from_domain"] if d)
        blocked = set()
        if phishing_rows is not None and len(phishing_rows):
            blocked = {a.lower() for a in phishing_rows["from_address"] if a}
        return cls(addr, dom, blocked)

    def is_trusted(self, row) -> bool:
        if not _auth_ok(row):
            return False
        a = str(row.get("from_address", "")).lower()
        d = str(row.get("from_domain", "")).lower()
        if not a or a in self.blocked or "<" in a or is_relay_sender(a):
            return False
        if self.addresses[a] >= min_address_count():
            return True
        return d not in UNTRUSTABLE_DOMAINS and self.domains[d] >= min_domain_count()

    # oznaczenia użytkownika
    def allow(self, address: str):
        """Mail oznaczony jako bezpieczny - nadawca zaufany."""
        a = (address or "").lower()
        if a and "<" not in a:
            self.blocked.discard(a)
            self.addresses[a] = max(self.addresses[a], min_address_count())

    def block(self, address: str):
        """Zgłoszony phishing - nadawca nigdy nie będzie zaufany."""
        a = (address or "").lower()
        if a:
            self.blocked.add(a)
            self.addresses.pop(a, None)

    def observe(self, address: str, domain: str):
        """Kolejny zwykły mail od nadawcy."""
        a, d = (address or "").lower(), (domain or "").lower()
        if a and a not in self.blocked:
            self.addresses[a] += 1
        if d:
            self.domains[d] += 1

    # zapis i odczyt
    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"addresses": self.addresses, "domains": self.domains,
                                    "blocked": sorted(self.blocked)}, ensure_ascii=False, indent=1), encoding="utf-8")

    @classmethod
    def load(cls, path: Path):
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(Counter(d["addresses"]), Counter(d["domains"]), set(d.get("blocked", [])))
