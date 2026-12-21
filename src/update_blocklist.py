"""Pobiera Listę ostrzeżeń CERT Polska (https://hole.cert.pl/domains/v2/domains.txt).

Użycie:  python -I src/update_blocklist.py
"""

import sys
import urllib.request
from pathlib import Path

URL = "https://hole.cert.pl/domains/v2/domains.txt"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402
OUT = paths.BLOCKLISTS / "cert_domains.txt"


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(URL, headers={"User-Agent": "phishing-detector-blocklist/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    domains = sorted({line.strip().lower() for line in text.splitlines()
                      if line.strip() and not line.startswith("#")})
    if len(domains) < 1000:  # nie nadpisuj listy pustą odpowiedzią
        print(f"Podejrzanie mało domen ({len(domains)}) - nie nadpisuję {OUT}", file=sys.stderr)
        return 1
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text("\n".join(domains) + "\n", encoding="utf-8")
    tmp.replace(OUT)
    print(f"Zapisano {len(domains)} domen do {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
