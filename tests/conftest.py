"""Testy działają bez modelu i bez danych: sprawdzają reguły, progi i przygotowanie maila dla LLM."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
