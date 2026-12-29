# Ścieżki danych.

import os
import sys
from pathlib import Path

# w .exe (PyInstaller) zasoby są w sys._MEIPASS
FROZEN = getattr(sys, "frozen", False)
PROJECT = Path(getattr(sys, "_MEIPASS", "")) if FROZEN else Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("PHISHING_HOME") or PROJECT)

DATA = HOME / "data"
PRIVATE = DATA / "private"
FEEDBACK = DATA / "feedback"
BLOCKLISTS = DATA / "blocklists"
CACHE = DATA / "cache"
MODELS = HOME / "models"
CONFIG = HOME / "config"
ACCOUNTS_FILE = HOME / "app" / "config.toml"


def write_atomic(path, text: str, encoding: str = "utf-8"):
    # Zapis przez plik tymczasowy: przerwany zapis nie psuje starego pliku.
    import tempfile
    import time
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        for i in range(10):  # Windows: plik chwilowo otwarty przez innego czytelnika
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if i == 9:
                    raise
                time.sleep(0.05 * (i + 1))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
