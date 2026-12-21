"""Ustawienia reguł i uczenia. Zmiany trafiają do config/settings.json i działają od razu.

Progi decyzji są w pliku modelu, nie tutaj.
"""

import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import paths  # noqa: E402
SETTINGS_FILE = paths.CONFIG / "settings.json"

DEFAULTS = {
    "attachments": {
        "high_weight": 0.8,
        "medium_weight": 0.25,
        "high_ext": ["exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
                     "msi", "msix", "jar", "ps1", "lnk", "cpl", "reg", "dll", "appx", "application",
                     "iso", "img", "vhd", "vhdx", "uu", "uue", "xxe", "ace", "arj", "lz", "lzh", "z",
                     "html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg"],
        "medium_ext": ["rar", "7z", "docm", "xlsm", "pptm", "dotm", "xltm", "xlsb", "xls", "doc", "one"],
    },
    "blocklist": {"enabled": True, "weight": 0.9},
    "trust": {
        "enabled": True,
        "weight": 0.7,
        "min_address_count": 2,
        "min_domain_count": 3,
        "relay_patterns": ["drive-shares", "docs.google.com", "calendar-notification@google.com",
                           "calendar-server.bounces.google.com", "groups.google.com", "googlegroups.com",
                           "forms-receipts", "sites.google.com", "sharepointonline.com", "sharepoint.com",
                           "onedrive.com", "microsoftonline.com", "@email.teams.microsoft.com", "docusign.net",
                           "docusign.com", "dropbox.com", "dropboxmail.com", "wetransfer.com", "box.com", "paypal",
                           "intuit.com", "quickbooks", "zoom.us", "calendly.com", "canva.com", "notion.so",
                           "github.com"],
    },
    "feedback": {"repeat": 3, "client_repeat": 5},
    "retrain_gate": {"ham_spam_max_increase": 0.5, "phish_spam_max_decrease": 2.0, "cert_ok_max_increase": 3.4},
}

DESCRIPTIONS = {
    "attachments.high_weight": "Siła reguły dla niebezpiecznych załączników (0-1). 0,8 = wynik co najmniej 0,8.",
    "attachments.medium_weight": "Siła reguły dla ryzykownych załączników (0-1).",
    "attachments.high_ext": "Rozszerzenia wysokiego ryzyka (pliki wykonywalne, skrypty, HTML...).",
    "attachments.medium_ext": "Rozszerzenia średniego ryzyka (archiwa, dokumenty z makrami).",
    "blocklist.enabled": "Sprawdzaj linki i nadawcę na Liście ostrzeżeń CERT Polska.",
    "blocklist.weight": "Siła reguły Listy CERT (0-1).",
    "trust.enabled": "Obniżaj wynik dla zaufanych nadawców (znanych z historii, z DKIM/SPF/DMARC).",
    "trust.weight": "O ile obniżyć wynik modelu dla zaufanego nadawcy (0,7 = do 30% wartości).",
    "trust.min_address_count": "Po ilu mailach z tego samego adresu nadawca staje się zaufany.",
    "trust.min_domain_count": "Po ilu mailach z tej samej domeny firmowej domena staje się zaufana.",
    "trust.relay_patterns": "Usługi przekazujące treść od dowolnych osób - nigdy nie są zaufane.",
    "feedback.repeat": "Waga oznaczeń użytkowników w treningu (powtórzenia).",
    "feedback.client_repeat": "Waga oznaczeń klienta przy douczaniu jego modelu.",
    "retrain_gate.ham_spam_max_increase": "Douczony model odrzucany, gdy bezpieczne→spam wzrośnie o więcej (pp).",
    "retrain_gate.phish_spam_max_decrease": "Douczony model odrzucany, gdy phishing→spam spadnie o więcej (pp).",
    "retrain_gate.cert_ok_max_increase": "Douczony model odrzucany, gdy CERT bez reakcji wzrośnie o więcej (pp).",
}

_cache = {"mtime": None, "data": None}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif k in out or not isinstance(base, dict):
            out[k] = v
    return out


def load() -> dict:
    mtime = SETTINGS_FILE.stat().st_mtime if SETTINGS_FILE.exists() else None
    if _cache["mtime"] != mtime or _cache["data"] is None:
        over = json.loads(SETTINGS_FILE.read_text(encoding="utf-8")) if mtime else {}
        _cache.update(mtime=mtime, data=_merge(DEFAULTS, over))
    return _cache["data"]


def get(section: str, key: str):
    return load()[section][key]


def validate(data: dict) -> dict:
    """Sprawdza typy i zakresy, uzupełnia brakujące wartości."""
    full = _merge(DEFAULTS, data)
    for sec, vals in full.items():
        for k, v in vals.items():
            d = DEFAULTS[sec][k]
            if isinstance(d, bool):
                if not isinstance(v, bool):
                    raise ValueError(f"{sec}.{k}: oczekiwano tak/nie")
            elif isinstance(d, (int, float)):
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError(f"{sec}.{k}: oczekiwano liczby")
                if k.endswith("weight") and not 0 <= v <= 1:
                    raise ValueError(f"{sec}.{k}: waga musi być w zakresie 0-1")
                if v < 0:
                    raise ValueError(f"{sec}.{k}: wartość nie może być ujemna")
                if isinstance(d, int) and not isinstance(d, bool):
                    full[sec][k] = int(v)
            elif isinstance(d, list):
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    raise ValueError(f"{sec}.{k}: oczekiwano listy tekstów")
                full[sec][k] = [x.strip().lower().lstrip(".") if sec == "attachments" else x.strip()
                                for x in v if x.strip()]
    return full


def save(data: dict):
    """Zapisuje różnice względem domyślnych."""
    full = validate(data)
    diff = {s: {k: v for k, v in vals.items() if v != DEFAULTS[s][k]} for s, vals in full.items()}
    diff = {s: v for s, v in diff.items() if v}
    SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(diff, indent=2, ensure_ascii=False), encoding="utf-8")
    _cache["mtime"] = None
