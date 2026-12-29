# Katalog modeli (folder albo URL z catalog.json).

import hashlib
import importlib.util
import json
import re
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
    paths.write_atomic(APP_SETTINGS, json.dumps(d, indent=2, ensure_ascii=False))


def _is_url(s: str) -> bool:
    return s.lower().startswith(("http://", "https://"))


def check_source(source: str) -> str:
    # Dozwolone: adres https albo istniejący folder.
    s = (source or "").strip()
    if s.lower().startswith("https://"):
        return s
    if _is_url(s) or "://" in s:
        raise ValueError("Adres katalogu modeli musi zaczynać się od https://")
    if not Path(s).is_dir():
        raise ValueError(f"Nie ma takiego folderu: {s}")
    return s


SAFE_NAME = re.compile(r"^[\w][\w.-]{0,120}$", re.ASCII)


def safe_name(name, suffixes) -> str:
    # Sama nazwa pliku z katalogu - bez ścieżek (ochrona przed zapisem poza folderem).
    if not isinstance(name, str) or Path(name).name != name or not SAFE_NAME.match(name) or ".." in name:
        raise RuntimeError(f"Niedozwolona nazwa pliku w katalogu modeli: {name!r}")
    if not name.lower().endswith(tuple(suffixes)):
        raise RuntimeError(f"Nieoczekiwany typ pliku w katalogu modeli: {name}")
    return name


def _check_catalog(cat: dict) -> dict:
    if not isinstance(cat, dict) or not isinstance(cat.get("models", []), list):
        raise RuntimeError("Niepoprawny format katalogu")
    for m in cat.get("models", []):
        safe_name(m.get("file"), (".joblib",))
        if m["file"].startswith("client_"):  # nazwy zarezerwowane dla modeli klienta
            raise RuntimeError(f"Niedozwolona nazwa pliku w katalogu modeli: {m['file']}")
        if not re.fullmatch(r"[0-9a-f]{64}", str(m.get("sha256", ""))):
            raise RuntimeError(f"Brak poprawnej sumy kontrolnej dla {m.get('file')}")
    for item in (cat.get("data") or {}).values():
        safe_name(item.get("file"), DATA_SUFFIXES)
        if not re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256", ""))):
            raise RuntimeError(f"Brak poprawnej sumy kontrolnej dla {item.get('file')}")
    if cat.get("licenses"):
        safe_name(cat["licenses"], (".txt", ".md"))
    return cat


DATA_SUFFIXES = (".jsonl", ".csv", ".csv.gz", ".json", ".txt")


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    # Przekierowanie z https na http byłoby obejściem zasady "tylko https".
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise RuntimeError("Serwer katalogu przekierował na adres bez https - przerwano")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read(source: str, name: str) -> bytes:
    if _is_url(source):
        if not source.lower().startswith("https://"):
            raise RuntimeError("Adres katalogu modeli musi zaczynać się od https://")
        from desktop import USER_AGENT
        req = urllib.request.Request(source.rstrip("/") + "/" + name, headers={"User-Agent": USER_AGENT})
        with urllib.request.build_opener(_HttpsOnlyRedirect).open(req, timeout=120) as r:
            return r.read()
    return (Path(source) / name).read_bytes()


def catalog() -> dict:
    src = app_settings()["model_source"]
    try:
        cat = _check_catalog(json.loads(_read(src, "catalog.json")))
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
    safe_name(dest.name, (".joblib",) + DATA_SUFFIXES)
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
            lic = safe_name(cat["licenses"], (".txt", ".md"))
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            (DATA_DIR / lic).write_bytes(_read(cat["source"], lic))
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
    p = STORE / safe_name(name, (".joblib",))
    if p.exists() and p.suffix == ".joblib":
        p.unlink()


def copy_into_store(src: Path) -> Path:
    dest = STORE / Path(src).name
    shutil.copy2(src, dest)
    return dest
