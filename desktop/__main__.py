"""Start aplikacji: python -m desktop [--minimized] [--browser] [--home FOLDER]

Dane są w %APPDATA%\\StraznikPoczty. Zamknięcie okna chowa aplikację do zasobnika.
"""

import argparse
import logging
import os
import socket
import sys
import threading
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser(prog="python -m desktop")
    ap.add_argument("--home", help="folder danych aplikacji (domyślnie %%APPDATA%%\\StraznikPoczty)")
    ap.add_argument("--minimized", action="store_true", help="start w zasobniku, bez okna")
    ap.add_argument("--browser", action="store_true", help="otwórz w przeglądarce zamiast w oknie aplikacji")
    ap.add_argument("--no-window", action="store_true", help="tylko serwer (testy)")
    args = ap.parse_args()

    from desktop import APP_ID, APP_NAME
    home = Path(args.home or os.environ.get("PHISHING_HOME") or Path(os.environ.get("APPDATA", Path.home())) / APP_ID)
    os.environ["PHISHING_HOME"] = str(home)  # przed importem modułów projektu
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    if not getattr(sys, "frozen", False):
        sys.path[:0] = [str(PROJECT / "src"), str(PROJECT)]
    for d in ("data/private", "data/feedback", "data/blocklists", "models", "config", "app"):
        (home / d).mkdir(parents=True, exist_ok=True)

    handlers = [logging.FileHandler(home / "data" / "private" / "app.log", encoding="utf-8")]
    if sys.stdout is not None:  # .exe bez konsoli nie ma stdout
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S",
                        handlers=handlers)
    for noisy in ("werkzeug", "sentence_transformers", "transformers", "httpx", "huggingface_hub", "anthropic", "openai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    log = logging.getLogger("phishing")

    import extras  # PyTorch dla pełnego modelu
    st = extras.activate()
    log.info(f"Komponenty dodatkowe (PyTorch): {'dostępne' + (' z ' + st['dir'] if st['dir'] else '') if st['available'] else 'brak – ' + st['error']}")

    from desktop import server
    from desktop.server import app, RUNNER, warm_up
    from desktop.models_store import app_settings
    threading.Thread(target=warm_up, daemon=True).start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    threading.Thread(target=lambda: app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False),
                     daemon=True).start()
    url = f"http://127.0.0.1:{port}/"
    log.info(f"{APP_NAME}: {url} (dane: {home})")

    def resume_protection():
        """Włącza ochronę, jeśli była włączona przy zamknięciu."""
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
            webbrowser.open(url)

    def quit_app():
        quitting.set()
        RUNNER.stop()
        if server.TRAY:
            server.TRAY.stop()
        if window["w"] is not None:
            window["w"].destroy()

    tray = Tray(RUNNER, open_ui, quit_app)
    if tray.start():
        server.TRAY = tray

    use_window = not args.browser
    if use_window:
        try:
            import webview
            w = webview.create_window(APP_NAME, url, width=1180, height=820, min_size=(760, 560), background_color="#0a101c",
                                      hidden=args.minimized)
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
            webbrowser.open(url)
        while not quitting.is_set():
            time.sleep(1)
    RUNNER.stop()
    if server.TRAY:
        server.TRAY.stop()


if __name__ == "__main__":
    main()
