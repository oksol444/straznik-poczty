# Lista ostrzeżeń CERT Polska: pobieranie, kopia startowa z instalatora i wiek listy.

import json
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

URL = "https://hole.cert.pl/domains/v2/domains.txt"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402
OUT = paths.BLOCKLISTS / "cert_domains.txt"
META = paths.BLOCKLISTS / "cert_domains.meta.json"  # ETag, Last-Modified, czas sprawdzenia
SEED = paths.PROJECT / "data" / "blocklists" / "cert_domains.txt"  # kopia dołączona do instalatora
MIN_DOMAINS = 1000
STALE_HOURS = 48
_lock = threading.Lock()
_count = {"key": None, "n": 0}


def _meta() -> dict:
    try:
        return json.loads(META.read_text(encoding="utf-8"))
    except Exception:
        return {}


def seed() -> bool:
    # Pierwsze uruchomienie: kopia listy z instalatora, żeby ochrona działała od razu.
    if OUT.exists() or not SEED.exists() or SEED.resolve() == OUT.resolve():
        return False
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".seed.tmp")
    shutil.copy2(SEED, tmp)  # copy2 zachowuje datę - wiek listy jest prawdziwy
    tmp.replace(OUT)
    META.unlink(missing_ok=True)  # stary ETag nie pasuje do kopii z instalatora
    return True


def update(user_agent: str = "StraznikPoczty", timeout: int = 60) -> str:
    # Pobiera listę; przy braku zmian (304) tylko zapisuje czas sprawdzenia.
    with _lock:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        meta = _meta() if OUT.exists() else {}
        headers = {"User-Agent": user_agent}
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]
        req = urllib.request.Request(URL, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = resp.read().decode("utf-8", errors="replace")
                etag, lastmod = resp.headers.get("ETag"), resp.headers.get("Last-Modified")
        except urllib.error.HTTPError as e:
            if e.code == 304:
                meta["checked"] = time.time()
                paths.write_atomic(META, json.dumps(meta))
                return f"Lista CERT jest aktualna ({count()} domen)"
            raise
        domains = sorted({line.strip().lower() for line in text.splitlines()
                          if line.strip() and not line.startswith("#")})
        if len(domains) < MIN_DOMAINS:  # nie nadpisuj listy pustą odpowiedzią
            raise RuntimeError(f"Podejrzanie mało domen ({len(domains)}) - zostawiam poprzednią listę")
        if len(domains) < count() / 2:
            raise RuntimeError(f"Lista skurczyła się z {count()} do {len(domains)} domen - zostawiam poprzednią")
        paths.write_atomic(OUT, "\n".join(domains) + "\n")
        paths.write_atomic(META, json.dumps({"etag": etag, "last_modified": lastmod, "checked": time.time()}))
        return f"Zapisano {len(domains)} domen z Listy ostrzeżeń CERT"


def count() -> int:
    if not OUT.exists():
        return 0
    key = OUT.stat().st_mtime
    if _count["key"] != key:
        _count.update(key=key, n=OUT.read_bytes().count(b"\n"))
    return _count["n"]


def info() -> dict:
    # Dla interfejsu: liczba domen, czas ostatniej aktualizacji, czy lista jest stara.
    if not OUT.exists():
        return {"domains": 0, "updated": None, "stale": True}
    updated = max(OUT.stat().st_mtime, float(_meta().get("checked") or 0))
    return {"domains": count(), "updated": updated, "stale": time.time() - updated > STALE_HOURS * 3600}


def main() -> int:
    try:
        print(update("phishing-detector-blocklist/1.0"))
        return 0
    except Exception as e:
        print(f"Aktualizacja nie powiodła się: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
