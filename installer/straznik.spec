# PyInstaller (bez PyTorcha). Budowanie: python installer/build.py
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).parent
SRC = ROOT / "src"

src_modules = [p.stem for p in SRC.glob("*.py")]
hidden = src_modules + collect_submodules("desktop") + collect_submodules("app") + [
    "keyring.backends.Windows", "win32ctypes.core", "PIL.Image", "PIL.PngImagePlugin", "pystray._win32", "sklearn.utils._typedefs", "sklearn.utils._heap",
    "sklearn.utils._sorting", "sklearn.utils._vector_sentinel", "sklearn.neighbors._partition_nodes",
]
datas = [(str(ROOT / "desktop" / "static"), "desktop/static"), (str(ROOT / "app" / "static"), "app/static"),
         (str(ROOT / "dist_models"), "dist_models"), (str(ROOT / "installer" / "build_info.json"), ".")]
binaries = []
# cała biblioteka standardowa - potrzebuje jej PyTorch wczytywany z zewnątrz (src/extras.py)
import importlib.util
STDLIB_SKIP = {"tkinter", "turtle", "turtledemo", "idlelib", "test", "lib2to3", "ensurepip", "venv", "pydoc_data",
               "this", "antigravity", "__phello__", "_tkinter", "msilib", "nis", "spwd", "crypt", "ossaudiodev"}
for mod in sorted(sys.stdlib_module_names):
    if mod in STDLIB_SKIP or mod.startswith("_test") or importlib.util.find_spec(mod) is None:
        continue
    hidden.append(mod)
    spec = importlib.util.find_spec(mod)
    if spec.submodule_search_locations:
        hidden += [m for m in collect_submodules(mod, filter=lambda n: ".test" not in n and ".idle" not in n)]
for pkg in ("webview", "google.genai", "sklearn", "keyring", "pystray"):
    d, b, h = collect_all(pkg)
    datas += d; binaries += b; hidden += h

a = Analysis([str(ROOT / "straznik.py")], pathex=[str(SRC), str(ROOT)], binaries=binaries, datas=datas,
             hiddenimports=hidden, excludes=["torch", "torchvision", "torchaudio", "transformers",
                                             "sentence_transformers", "tensorflow", "matplotlib", "IPython",
                                             "jupyter", "notebook", "pytest", "PyInstaller"],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="StraznikPoczty", console=False,
          icon=str(ROOT / "installer" / "straznik.ico"), version=str(ROOT / "installer" / "version_info.txt"))
coll = COLLECT(exe, a.binaries, a.datas, name="StraznikPoczty")
