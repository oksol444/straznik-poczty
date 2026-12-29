# PyTorch z zewnętrznego środowiska Pythona (ta sama wersja) dla pełnego modelu.

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import paths

REQUIRED = ("torch", "sentence_transformers")
_active = {"dir": None, "error": ""}


def _venv_version(site_dir: Path):
    # Wersja Pythona środowiska (z pyvenv.cfg albo ze ścieżki).
    for cfg in (site_dir.parent.parent / "pyvenv.cfg", site_dir.parent / "pyvenv.cfg"):
        if cfg.exists():
            m = re.search(r"^version(?:_info)?\s*=\s*(\d+)\.(\d+)", cfg.read_text(encoding="utf-8", errors="replace"), re.M)
            if m:
                return int(m.group(1)), int(m.group(2))
    m = re.search(r"python(\d)\.?(\d+)", str(site_dir).lower())
    return (int(m.group(1)), int(m.group(2))) if m else None


class _SubmoduleFallback:
    # Dociąga z zewnątrz podmoduły, których brakuje w spakowanych pakietach (np.

    def __init__(self, site_dir: Path):
        self.site = site_dir

    def find_spec(self, fullname, path=None, target=None):
        if "." not in fullname:
            return None
        import importlib.machinery
        parent_dir = self.site.joinpath(*fullname.split(".")[:-1])
        if not parent_dir.is_dir():
            return None
        return importlib.machinery.PathFinder.find_spec(fullname, [str(parent_dir)])


def candidates() -> list:
    out = []
    try:
        cfg = paths.CONFIG / "desktop.json"
        if cfg.exists():
            p = json.loads(cfg.read_text(encoding="utf-8")).get("extras_site_packages")
            if p:
                out.append(Path(p))
    except Exception:
        pass
    if os.environ.get("PHISHING_EXTRAS"):
        out.append(Path(os.environ["PHISHING_EXTRAS"]))
    info = paths.PROJECT / "build_info.json"
    if info.exists():
        try:
            p = json.loads(info.read_text(encoding="utf-8")).get("dev_site_packages")
            if p:
                out.append(Path(p))
        except Exception:
            pass
    return out


def check(site_dir: Path) -> str:
    # Pusty napis, gdy folder się nadaje, inaczej opis problemu.
    site_dir = Path(site_dir)
    if not site_dir.is_dir():
        return f"folder nie istnieje: {site_dir}"
    missing = [m for m in REQUIRED if not (site_dir / m).is_dir()]
    if missing:
        return f"w folderze brakuje: {', '.join(missing)}"
    ver = _venv_version(site_dir)
    if ver and ver != sys.version_info[:2]:
        return (f"inna wersja Pythona (folder: {ver[0]}.{ver[1]}, aplikacja: "
                f"{sys.version_info[0]}.{sys.version_info[1]}) - biblioteki się nie wczytają")
    return ""


def activate() -> dict:
    # Włącza pierwszy pasujący folder.
    if all(importlib.util.find_spec(m) for m in REQUIRED):
        return status()
    errors = []
    for d in candidates():
        problem = check(d)
        if problem:
            errors.append(problem)
            continue
        if str(d) not in sys.path:
            sys.path.append(str(d))  # na końcu, żeby spakowane biblioteki miały pierwszeństwo
        if getattr(sys, "frozen", False) and not any(isinstance(f, _SubmoduleFallback) for f in sys.meta_path):
            sys.meta_path.append(_SubmoduleFallback(d))
        for dll in (d / "torch" / "lib",):
            if dll.is_dir() and hasattr(os, "add_dll_directory"):
                os.add_dll_directory(str(dll))
        importlib.invalidate_caches()
        problem = probe()
        if problem:  # torch wczytuje się raz na proces, więc sprawdzamy od razu
            _active.update(dir=None, error=f"PyTorch z {d} nie wczytuje się: {problem}", failed=True)
            return status()
        _active.update(dir=str(d), error="")
        return status()
    _active["error"] = "; ".join(errors) if errors else "nie znaleziono środowiska z PyTorchem"
    return status()


def probe() -> str:
    # Próbny import torch i sentence_transformers.
    import traceback
    try:
        import torch  # noqa: F401
        import sentence_transformers  # noqa: F401
        return ""
    except BaseException:
        lines = traceback.format_exc().strip().splitlines()
        logging_ = __import__("logging").getLogger("phishing")
        logging_.error("Wczytywanie PyTorcha nie powiodło się:\n" + "\n".join(lines[-25:]))
        return lines[-1][:300]


def status() -> dict:
    if _active.get("failed"):
        return {"available": False, "dir": None, "error": _active["error"], "configured": True, "dev": dev_build(),
                "python": f"{sys.version_info[0]}.{sys.version_info[1]}"}
    available = all(importlib.util.find_spec(m) for m in REQUIRED)
    found = bool(candidates())
    # bez wskazanego środowiska (zwykła instalacja klienta) nie ma czego zgłaszać
    return {"available": available, "dir": _active["dir"],
            "error": "" if available or not found else _active["error"],
            "configured": available or found, "dev": dev_build(),
            "python": f"{sys.version_info[0]}.{sys.version_info[1]}"}


def dev_build() -> bool:
    # build_info.json trafia tylko do wersji deweloperskiej (python installer/build.py --dev)
    return getattr(sys, "frozen", False) and (paths.PROJECT / "build_info.json").exists()
