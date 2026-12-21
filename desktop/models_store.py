"""Katalog modeli (folder albo URL z catalog.json). Pliki są sprawdzane sumą SHA-256."""

import hashlib
import importlib.util
import json
import shutil
import urllib.request
from pathlib import Path

import paths

STORE = paths.MODELS
DATA_DIR = paths.MODELS / "data"
APP_SETTINGS = paths.CONFIG / "desktop.json"
DEFAULT_SOURCE = str(paths.PROJECT / "dist_models")


def app_settings() -> dict:
    d = {"model_source": DEFAULT_SOURCE}
    if APP_SETTINGS.exists():
        d.update(json.loads(APP_SETTINGS.read_text(encoding="utf-8")))
    return d


def save_app_settings(**kw):
    d = app_settings()
    d.update(kw)
    APP_SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    APP_SETTINGS.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")


def _is_url(s: str) -> bool:
    return s.startswith(("http://", "https://"))


def _read(source: str, name: str) -> bytes:
    if _is_url(source):
        req = urllib.request.Request(source.rstrip("/") + "/" + name, headers={"User-Agent": "StraznikPoczty/1.0"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read()
    return (Path(source) / name).read_bytes()


def catalog() -> dict:
    src = app_settings()["model_source"]
    try:
        cat = json.loads(_read(src, "catalog.json"))
    except Exception as e:
        return {"source": src, "error": f"Nie można odczytać katalogu: {e}", "models": []}
    import extras
    extras_ok = extras.status()["available"]  # torch musi się wczytywać
    for m in cat.get("models", []):
        m["installed"] = (STORE / m["file"]).exists()
        m["missing_requirements"] = [r for r in m.get("requires", []) if importlib.util.find_spec(r) is None
                                     or (r in extras.REQUIRED and not extras_ok)]
    cat["source"] = src
    return cat


def _download(src, item, dest: Path, progress=None):
    if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == item["sha256"]:
        return dest
    if progress:
        progress(f"Pobieranie {item['file']} ({item['size'] / 1e6:.1f} MB)...")
    data = _read(src, item["file"])
    if hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise RuntimeError(f"Suma kontrolna {item['file']} się nie zgadza - plik uszkodzony lub podmieniony")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    tmp.write_bytes(data)
    tmp.replace(dest)
    return dest


def download_model(model_id: str, progress=None) -> Path:
    cat = catalog()
    if cat.get("error"):
        raise RuntimeError(cat["error"])
    m = next((x for x in cat["models"] if x["id"] == model_id), None)
    if not m:
        raise RuntimeError(f"Brak modelu {model_id} w katalogu")
    if m["missing_requirements"]:
        raise RuntimeError("Ten model wymaga dodatkowych komponentów: " + ", ".join(m["missing_requirements"]))
    f = _download(cat["source"], m, STORE / m["file"], progress)
    for key, item in cat.get("data", {}).items():
        _download(cat["source"], item, DATA_DIR / item["file"], progress)
    if cat.get("licenses"):
        try:
            (DATA_DIR / cat["licenses"]).write_bytes(_read(cat["source"], cat["licenses"]))
        except Exception:
            pass
    if progress:
        progress(f"Model {m['name']} gotowy")
    return f


def installed_models() -> list:
    return sorted(p.name for p in STORE.glob("*.joblib"))


def data_file(key: str) -> Path:
    names = {"calibration_set": "calibration_set.jsonl", "train_public": "train_public.csv.gz",
             "test_cert2026": "test_cert2026.csv"}
    p = DATA_DIR / names[key]
    if not p.exists():
        raise RuntimeError("Brak danych publicznych - pobierz najpierw dowolny model z katalogu "
                           "(dane do kalibracji i douczania pobierają się razem z nim).")
    return p


def remove_model(name: str):
    p = STORE / name
    if p.exists() and p.suffix == ".joblib":
        p.unlink()


def copy_into_store(src: Path) -> Path:
    dest = STORE / Path(src).name
    shutil.copy2(src, dest)
    return dest
