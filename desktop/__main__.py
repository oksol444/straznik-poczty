# Start aplikacji: python -m desktop [--minimized] [--browser] [--home FOLDER]

import argparse
import json
import logging
import logging.handlers
import os
import socket
import sys
import threading
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
_MUTEX = None  # uchwyt trzymany do końca procesu


def default_home() -> Path:
    from desktop import APP_ID
    return Path(os.environ.get("APPDATA", Path.home())) / APP_ID


def mutex_name(home: Path) -> str:
    # Ta sama nazwa co AppMutex w installer/straznik.iss (dla domyślnego folderu danych).
    import hashlib
    base = "StraznikPocztyMutex"
    if os.path.normcase(str(home.resolve())) == os.path.normcase(str(default_home().resolve())):
        return base
    return base + "-" + hashlib.sha1(os.path.normcase(str(home.resolve())).encode()).hexdigest()[:10]


def acquire_single_instance(home: Path) -> bool:
    # False, gdy program już działa (named mutex Windows).
    global _MUTEX
    if sys.platform != "win32":
        return True
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    ctypes.set_last_error(0)
    _MUTEX = k32.CreateMutexW(None, False, mutex_name(home))
    return ctypes.get_last_error() != 183  # ERROR_ALREADY_EXISTS


def instance_file(home: Path) -> Path:
    return home / "data" / "private" / "instance.json"


def show_running_instance(home: Path) -> bool:
    # Prosi działającą kopię o pokazanie okna (port i token z pliku w folderze użytkownika).
    import urllib.request
    try:
        info = json.loads(instance_file(home).read_text(encoding="utf-8"))
        req = urllib.request.Request(f"http://127.0.0.1:{int(info['port'])}/api/show", data=b"{}", method="POST",
                                     headers={"X-Token": info["token"], "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5):
            return True
    except Exception:
        return False


def purge_secrets(home: Path):
    # Dla deinstalatora: usuwa hasła kont i klucze API z Menedżera poświadczeń Windows.
    try:
        import keyring
        from app.config import KEYRING_SERVICE, config_as_dict
        from llm_providers import KEYRING_SERVICE as LLM_SERVICE, PROVIDERS
    except Exception:
        return
    try:
        names = [a["name"] for a in config_as_dict()["accounts"]]
    except Exception:
        names = []
    for service, users in ((KEYRING_SERVICE, names), (LLM_SERVICE, list(PROVIDERS))):
        for u in users:
            try:
                keyring.delete_password(service, u)
            except Exception:
                pass


def setup_logging(home: Path):
    f = home / "data" / "private" / "app.log"
    handlers = [logging.handlers.RotatingFileHandler(f, maxBytes=1_000_000, backupCount=3, encoding="utf-8")]
    if sys.stdout is not None:  # .exe bez konsoli nie ma stdout
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S",
                        handlers=handlers, force=True)
    for noisy in ("werkzeug", "sentence_transformers", "transformers", "httpx", "huggingface_hub", "anthropic", "openai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    log = logging.getLogger("phishing")

    def thread_error(a):  # błąd w wątku w tle też trafia do logu
        log.error(f"Błąd w wątku {a.thread.name if a.thread else '?'}",
                  exc_info=(a.exc_type, a.exc_value, a.exc_traceback))
    threading.excepthook = thread_error
    return log


def main():
    ap = argparse.ArgumentParser(prog="python -m desktop")
    ap.add_argument("--home", help="folder danych aplikacji (domyślnie %%APPDATA%%\\StraznikPoczty)")
    ap.add_argument("--minimized", action="store_true", help="start w zasobniku, bez okna")
    ap.add_argument("--browser", action="store_true", help="otwórz w przeglądarce zamiast w oknie aplikacji")
    ap.add_argument("--no-window", action="store_true", help="tylko serwer (testy)")
    ap.add_argument("--purge-secrets", action="store_true", help=argparse.SUPPRESS)  # wywołuje deinstalator
    args = ap.parse_args()

    from desktop import APP_NAME, VERSION
    home = Path(args.home or os.environ.get("PHISHING_HOME") or default_home())
    os.environ["PHISHING_HOME"] = str(home)  # przed importem modułów projektu
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    if not getattr(sys, "frozen", False):
        sys.path[:0] = [str(PROJECT / "src"), str(PROJECT)]
    if args.purge_secrets:
        purge_secrets(home)
        return
    if not acquire_single_instance(home):
        # program już działa - pokazujemy jego okno i kończymy
        if not args.minimized:
            show_running_instance(home)
        return
    for d in ("data/private", "data/feedback", "data/blocklists", "models", "config", "app"):
        (home / d).mkdir(parents=True, exist_ok=True)

    log = setup_logging(home)
    log.info(f"{APP_NAME} {VERSION}")

    import extras  # PyTorch dla pełnego modelu
    st = extras.activate()
    log.info(f"Komponenty dodatkowe (PyTorch): {'dostępne' + (' z ' + st['dir'] if st['dir'] else '') if st['available'] else 'brak – ' + st['error']}")

    from desktop import server
    from desktop.server import app, RUNNER, warm_up
    from desktop.models_store import app_settings
    threading.Thread(target=warm_up, daemon=True).start()
    server.start_blocklist_updater()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False),
                     daemon=True).start()
    url = f"http://127.0.0.1:{port}/"
    log.info(f"{APP_NAME}: {url} (dane: {home})")
    import paths
    paths.write_atomic(instance_file(home), json.dumps({"port": port, "token": server.TOKEN, "pid": os.getpid()}))

    def resume_protection():
        # Włącza ochronę, jeśli była włączona przy zamknięciu.
        cfg = app_settings()
        if not cfg.get("protection"):
            return
        server.WARM.wait(180)
        try:
            RUNNER.start(bool(cfg.get("protection_dry")))
            log.info("Ochrona przywrócona po uruchomieniu")
            if server.TRAY:
                server.TRAY.refresh()
                server.TRAY.notify("Ochrona poczty działa w tle")
        except Exception as e:
            log.error(f"Nie udało się przywrócić ochrony: {e}")
            if server.TRAY:
                server.TRAY.notify(f"Ochrona NIE działa: {e}")
    threading.Thread(target=resume_protection, daemon=True).start()

    if args.no_window:
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        RUNNER.stop()
        instance_file(home).unlink(missing_ok=True)
        return

    from desktop.tray import Tray
    quitting = threading.Event()
    window = {"w": None}

    def open_ui():
        if window["w"] is not None:
            window["w"].show()
            try:
                window["w"].restore()
            except Exception:
                pass
        else:
            import webbrowser
            webbrowser.open(server.login_url(url))

    def quit_app():
        quitting.set()
        RUNNER.stop()
        if server.TRAY:
            server.TRAY.stop()
        if window["w"] is not None:
            window["w"].destroy()

    server.SHOW_UI = open_ui
    tray = Tray(RUNNER, open_ui, quit_app)
    if tray.start():
        server.TRAY = tray

    use_window = not args.browser
    if use_window:
        try:
            import webview
            # jednorazowy klucz w adresie zamieniany na ciasteczko - token nie trafia do strony
            w = webview.create_window(APP_NAME, server.login_url(url, ttl=None), width=1180, height=820,
                                      min_size=(760, 560), background_color="#0a101c", hidden=args.minimized)
            window["w"] = w
            told = {"done": False}

            def on_closing():
                if quitting.is_set() or server.TRAY is None:
                    return True
                w.hide()  # chowamy do zasobnika
                if not told["done"]:
                    told["done"] = True
                    server.TRAY.notify("Strażnik Poczty działa dalej w zasobniku. Zakończysz go z menu ikony.")
                return False
            w.events.closing += on_closing
            webview.start()
        except Exception as e:  # np. brak WebView2
            log.warning(f"Okno aplikacji niedostępne ({e}) - otwieram w przeglądarce")
            window["w"] = None
            use_window = False
    if not use_window:
        if not args.minimized:
            import webbrowser
            webbrowser.open(server.login_url(url))
        while not quitting.is_set():
            time.sleep(1)
    RUNNER.stop()
    if server.TRAY:
        server.TRAY.stop()
    instance_file(home).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
