"""Buduje instalator: grafiki -> PyInstaller -> Inno Setup.

Użycie:  .venv/Scripts/python installer/build.py
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INST = ROOT / "installer"
ISCC = [Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Inno Setup 6/ISCC.exe",
        Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"), Path("C:/Program Files/Inno Setup 6/ISCC.exe")]


def run(args, **kw):
    print("$", " ".join(map(str, args)), flush=True)
    subprocess.run(args, check=True, **kw)


def main():
    if not (ROOT / "dist_models" / "catalog.json").exists():
        sys.exit("Brak dist_models/catalog.json - uruchom najpierw src/export_public_model.py")
    run([sys.executable, str(INST / "make_icon.py")])
    run([sys.executable, str(INST / "make_wizard_images.py")])
    # ścieżka do PyTorcha na tym komputerze (src/extras.py)
    import json, site
    sp = next((p for p in site.getsitepackages() if p.endswith("site-packages")), "")
    (INST / "build_info.json").write_text(json.dumps({"dev_site_packages": sp, "python": sys.version.split()[0]},
                                                     ensure_ascii=False), encoding="utf-8")
    shutil.rmtree(ROOT / "build" / "dist", ignore_errors=True)
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", str(ROOT / "build" / "dist"),
         "--workpath", str(ROOT / "build" / "work"), str(INST / "straznik.spec")], cwd=ROOT)
    iscc = next((p for p in ISCC if p.exists()), None)
    if not iscc:
        sys.exit("Brak Inno Setup 6 (ISCC.exe) - zainstaluj: winget install JRSoftware.InnoSetup")
    run([str(iscc), "/Q", str(INST / "straznik.iss")])
    out = sorted((ROOT / "build" / "installer").glob("*.exe"))[-1]
    print(f"\nInstalator: {out} ({out.stat().st_size / 1e6:.0f} MB)")


if __name__ == "__main__":
    main()
