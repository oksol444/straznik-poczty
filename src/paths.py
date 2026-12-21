"""Ścieżki danych. Domyślnie folder projektu, a przy ustawionym PHISHING_HOME - ten folder."""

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
