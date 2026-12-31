# Konfiguracja kont pocztowych (app/config.toml, wzór w config.example.toml).

import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import sys  # noqa: E402
sys.path.insert(0, str(ROOT / "src"))
import paths  # noqa: E402
CONFIG_FILE = paths.ACCOUNTS_FILE
MIN_INTERVAL = 30  # s; częstsze sprawdzanie grozi blokadą konta przez serwer poczty
KEYRING_SERVICE = "phishing-detector"

# serwery IMAP popularnych poczt
PROVIDERS = {
    "gmail":   {"host": "imap.gmail.com", "gmail": True},
    "wp":      {"host": "imap.wp.pl"},
    "onet":    {"host": "imap.poczta.onet.pl"},
    "interia": {"host": "poczta.interia.pl"},
    "o2":      {"host": "poczta.o2.pl"},
    "yahoo":   {"host": "imap.mail.yahoo.com"},
    "icloud":  {"host": "imap.mail.me.com"},
    "outlook": {"host": "outlook.office365.com"},  # Microsoft wymaga OAuth
    "custom":  {},
    "local":   {},  # folder z .eml
}


@dataclass
class Account:
    name: str
    provider: str
    user: str = ""
    owner: str = ""  # imię i nazwisko, tylko do ukrycia w treści maili
    host: str = ""
    port: int = 993
    password_env: str = ""
    local_path: str = ""
    inbox: str = "INBOX"
    spam_folder: str = ""  # puste = wykryj
    warning_label: str = "Możliwy phishing"
    report_folder: str = "Phishing - zgłoś"
    safe_folder: str = "Phishing - to bezpieczne"
    gmail: bool = False

    def password(self) -> str:
        if self.password_env and os.environ.get(self.password_env):
            return os.environ[self.password_env]
        try:
            import keyring
            pw = keyring.get_password(KEYRING_SERVICE, self.name)
            if pw:
                return pw
        except Exception:
            pass
        raise RuntimeError(f"Brak hasła dla konta '{self.name}'. Ustaw: python -m app set-password {self.name} "
                           f"(Menedżer poświadczeń Windows) albo zmienną środowiskową {self.password_env or '...'}")


@dataclass
class AppConfig:
    accounts: list = field(default_factory=list)
    check_interval_seconds: int = 60
    retrain_min_feedback: int = 15  # douczanie po tylu oznaczeniach
    retrain_min_hours: float = 24  # i nie częściej niż co tyle godzin
    initial_history: int = 300  # maile do listy zaufanych przy init

    def account(self, name: str) -> Account:
        for a in self.accounts:
            if a.name == name:
                return a
        raise KeyError(f"Brak konta '{name}' w {CONFIG_FILE}")


def load_config(path: Path = CONFIG_FILE) -> AppConfig:
    if not path.exists():
        raise SystemExit(f"Brak {path}. Skopiuj app/config.example.toml do app/config.toml i uzupełnij.")
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    app = raw.get("app", {})
    accounts = []
    for a in raw.get("accounts", []):
        prov = a.get("provider", "custom")
        if prov not in PROVIDERS:
            raise SystemExit(f"Nieznany provider '{prov}'. Dostępne: {', '.join(PROVIDERS)}")
        preset = PROVIDERS[prov]
        acc = Account(**{**{"host": preset.get("host", ""), "gmail": preset.get("gmail", False)}, **a})
        if not acc.name.replace("_", "").isalnum():
            raise SystemExit(f"Nazwa konta '{acc.name}': tylko litery, cyfry i _")
        accounts.append(acc)
    cfg = AppConfig(accounts=accounts, **{k: v for k, v in app.items() if k in AppConfig.__dataclass_fields__})
    cfg.check_interval_seconds = max(MIN_INTERVAL, cfg.check_interval_seconds)
    return cfg


# zapis
APP_KEYS = ("check_interval_seconds", "retrain_min_feedback", "retrain_min_hours", "initial_history")
ACCOUNT_KEYS = ("name", "provider", "user", "owner", "host", "port", "password_env", "local_path", "inbox", "spam_folder",
                "warning_label", "report_folder", "safe_folder")


def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    return json.dumps(str(v), ensure_ascii=False).replace("\x7f", "\\u007f")  # zapis zgodny z TOML, także znaki sterujące


def save_config(app: dict, accounts: list, path: Path = CONFIG_FILE):
    # Hasła nie trafiają do pliku.
    lines = ["# Plik zapisany przez interfejs graficzny (python -m app gui). Hasła są w Menedżerze poświadczeń.", "",
             "[app]"]
    lines += [f"{k} = {_toml_value(app[k])}" for k in APP_KEYS if k in app]
    for a in accounts:
        lines += ["", "[[accounts]]"]
        lines += [f"{k} = {_toml_value(a[k])}" for k in ACCOUNT_KEYS if k in a and a[k] not in (None, "")]
    text = "\n".join(lines) + "\n"
    tomllib.loads(text)  # zapisujemy tylko poprawny TOML
    load_config_text_check(text)
    paths.write_atomic(path, text)


def load_config_text_check(text: str):
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "c.toml"
        p.write_text(text, encoding="utf-8")
        try:
            cfg = load_config(p)
        except SystemExit as e:  # SystemExit z load_config zamieniamy na błąd
            raise ValueError(str(e)) from None
        names = [a.name for a in cfg.accounts]
        if len(names) != len(set(names)):
            raise ValueError("Nazwy kont muszą być unikalne")
        for a in cfg.accounts:
            folders = [f.strip().casefold() for f in (a.inbox, a.spam_folder, a.report_folder, a.safe_folder) if f.strip()]
            if len(folders) != len(set(folders)):
                raise ValueError("Foldery: odbiorczy, spam, zgłoszenia i \"to bezpieczne\" muszą być różne")


def config_as_dict(path: Path = CONFIG_FILE) -> dict:
    if not path.exists():
        return {"app": {k: getattr(AppConfig(), k) for k in APP_KEYS}, "accounts": []}
    cfg = load_config(path)
    return {"app": {k: getattr(cfg, k) for k in APP_KEYS},
            "accounts": [{k: getattr(a, k) for k in ACCOUNT_KEYS} | {"gmail": a.gmail} for a in cfg.accounts]}
