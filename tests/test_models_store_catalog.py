# Katalog modeli: tylko https albo folder, nazwy plików bez ścieżek, sumy SHA-256.

import hashlib
import json
import sys
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parent.parent


def _ours(m) -> bool:
    f = getattr(m, "__file__", None)
    if not f:
        return False
    try:
        rel = Path(f).resolve().relative_to(PROJECT)
    except ValueError:
        return False
    return bool(rel.parts) and rel.parts[0] in ("src", "app", "desktop")


@pytest.fixture
def ms(tmp_path, monkeypatch):
    saved = {n: m for n, m in sys.modules.items() if m is not None and _ours(m)}
    for n in saved:
        del sys.modules[n]
    home = tmp_path / "home"
    monkeypatch.setenv("PHISHING_HOME", str(home))
    import paths
    assert paths.HOME == home
    from desktop import models_store
    yield models_store, tmp_path / "source"
    for n in [n for n, m in sys.modules.items() if m is not None and _ours(m)]:
        del sys.modules[n]
    sys.modules.update(saved)


def make_source(src: Path, model_name="m.joblib", data_name="calibration_set.jsonl", licenses="LICENSES.txt",
                content=b"model"):
    src.mkdir(parents=True, exist_ok=True)
    (src / "m.joblib").write_bytes(content)
    (src / "calibration_set.jsonl").write_bytes(b"{}\n")
    (src / "LICENSES.txt").write_bytes(b"MIT")
    cat = {"models": [{"id": "m", "name": "M", "file": model_name, "sha256": hashlib.sha256(b"model").hexdigest(),
                       "size": 5, "requires": []}],
           "data": {"calibration_set": {"file": data_name, "sha256": hashlib.sha256(b"{}\n").hexdigest(), "size": 3}},
           "licenses": licenses}
    (src / "catalog.json").write_text(json.dumps(cat), encoding="utf-8")


def test_download_from_folder(ms):
    store, src = ms
    make_source(src)
    store.save_app_settings(model_source=store.check_source(str(src)))
    f = store.download_model("m")
    assert f == store.STORE / "m.joblib" and f.read_bytes() == b"model"
    assert (store.DATA_DIR / "LICENSES.txt").read_bytes() == b"MIT"


@pytest.mark.parametrize("field, bad", [
    ("model", "../../evil.joblib"), ("model", "..\\evil.joblib"), ("model", "sub/evil.joblib"),
    ("model", "C:evil.joblib"), ("model", "evil.exe"), ("model", "client_jan.joblib"),
    ("data", "../engine.json"), ("data", "/abs.csv"), ("licenses", "../../LICENSES.txt"),
])
def test_catalog_rejects_unsafe_names(ms, field, bad):
    store, src = ms
    kw = {"model": "model_name", "data": "data_name", "licenses": "licenses"}[field]
    make_source(src, **{kw: bad})
    store.save_app_settings(model_source=str(src))
    cat = store.catalog()
    assert cat["error"] and cat["models"] == []
    with pytest.raises(RuntimeError):
        store.download_model("m")
    assert not any((store.STORE.parent).rglob("evil*"))


def test_checksum_mismatch_writes_nothing(ms):
    store, src = ms
    make_source(src, content=b"podmieniony")
    store.save_app_settings(model_source=str(src))
    with pytest.raises(RuntimeError, match="Suma kontrolna"):
        store.download_model("m")
    assert not (store.STORE / "m.joblib").exists()


@pytest.mark.parametrize("bad", ["http://example.com/models", "ftp://example.com/x", "file:///C:/x"])
def test_source_must_be_https_or_folder(ms, bad):
    store, _ = ms
    with pytest.raises(ValueError):
        store.check_source(bad)
    if bad.startswith("http://"):
        with pytest.raises(RuntimeError):
            store._read(bad, "catalog.json")  # bez połączenia z siecią


def test_source_https_and_missing_folder(ms, tmp_path):
    store, _ = ms
    assert store.check_source("https://example.com/models") == "https://example.com/models"
    with pytest.raises(ValueError):
        store.check_source(str(tmp_path / "nie_ma"))


def test_redirect_to_http_is_refused(ms):
    store, _ = ms
    import urllib.request
    h = store._HttpsOnlyRedirect()
    req = urllib.request.Request("https://example.com/catalog.json")
    with pytest.raises(RuntimeError):
        h.redirect_request(req, None, 302, "Found", {}, "http://example.com/catalog.json")
