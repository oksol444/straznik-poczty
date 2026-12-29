# Buduje instalator: grafiki -> PyInstaller -> Inno Setup.
# python installer/build.py        wersja dla klienta
# python installer/build.py --dev  dodatkowo ścieżka do PyTorcha z tego komputera i pełna biblioteka standardowa

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INST = ROOT / "installer"
ISCC = [Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Inno Setup 6/ISCC.exe",
        Path("C:/Program Files (x86)/Inno Setup 6/ISCC.exe"), Path("C:/Program Files/Inno Setup 6/ISCC.exe")]

VERSION_INFO = """VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('041504B0', [
      StringStruct('CompanyName', 'Strażnik Poczty'),
      StringStruct('FileDescription', 'Strażnik Poczty - ochrona przed phishingiem'),
      StringStruct('FileVersion', '{v}'),
      StringStruct('InternalName', 'StraznikPoczty'),
      StringStruct('OriginalFilename', 'StraznikPoczty.exe'),
      StringStruct('ProductName', 'Strażnik Poczty'),
      StringStruct('ProductVersion', '{v}')])]),
    VarFileInfo([VarStruct('Translation', [0x0415, 1200])])
  ]
)
"""


def run(args, **kw):
    print("$", " ".join(map(str, args)), flush=True)
    subprocess.run(args, check=True, **kw)


def app_version() -> str:
    # jedyne źródło wersji: desktop/__init__.py
    m = re.search(r'^VERSION = "(\d+)\.(\d+)\.(\d+)"', (ROOT / "desktop" / "__init__.py").read_text(encoding="utf-8"), re.M)
    if not m:
        sys.exit("Brak VERSION w desktop/__init__.py")
    return ".".join(m.groups())


def write_version_info(v: str):
    t = tuple(int(x) for x in v.split(".")) + (0,)
    (INST / "version_info.txt").write_text(VERSION_INFO.format(t=t, v=v), encoding="utf-8")


def refresh_blocklist():
    # świeża kopia Listy CERT do instalatora; bez sieci zostaje poprzednia
    try:
        os.environ.pop("PHISHING_HOME", None)  # lista do data/ projektu
        sys.path.insert(0, str(ROOT / "src"))
        import update_blocklist
        print(update_blocklist.update(f"StraznikPoczty-build/{app_version()}"))
    except Exception as e:
        print(f"Lista CERT nie została odświeżona: {e}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", action="store_true", help="wersja deweloperska (PyTorch z tego komputera)")
    args = ap.parse_args()
    if not (ROOT / "dist_models" / "catalog.json").exists():
        sys.exit("Brak dist_models/catalog.json - uruchom najpierw src/export_public_model.py")
    version = app_version()
    write_version_info(version)
    run([sys.executable, str(INST / "make_icon.py")])
    run([sys.executable, str(INST / "make_wizard_images.py")])
    refresh_blocklist()
    info = INST / "build_info.json"
    if args.dev:
        import site
        sp = next((p for p in site.getsitepackages() if p.endswith("site-packages")), "")
        info.write_text(json.dumps({"dev_site_packages": sp, "python": sys.version.split()[0]}, ensure_ascii=False),
                        encoding="utf-8")
    else:
        info.unlink(missing_ok=True)  # ścieżka do venv dewelopera nie trafia do klienta
    env = {**os.environ, "STRAZNIK_DEV": "1" if args.dev else "0"}
    shutil.rmtree(ROOT / "build" / "dist", ignore_errors=True)
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", str(ROOT / "build" / "dist"),
         "--workpath", str(ROOT / "build" / "work"), str(INST / "straznik.spec")], cwd=ROOT, env=env)
    iscc = next((p for p in ISCC if p.exists()), None)
    if not iscc:
        sys.exit("Brak Inno Setup 6 (ISCC.exe) - zainstaluj: winget install JRSoftware.InnoSetup")
    run([str(iscc), "/Q", f"/DAppVersion={version}", str(INST / "straznik.iss")])
    out = INST.parent / "build" / "installer" / f"StraznikPoczty-Setup-{version}.exe"
    print(f"\nInstalator{' (dev)' if args.dev else ''}: {out} ({out.stat().st_size / 1e6:.0f} MB)")


if __name__ == "__main__":
    main()
