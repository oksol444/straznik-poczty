# Ikona w zasobniku, autostart i powiadomienia.

import logging
import sys
import threading
from pathlib import Path

from desktop import APP_ID, APP_NAME

log = logging.getLogger("phishing")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
ICON = Path(__file__).resolve().parent / "static" / "icon.png"


# autostart (HKCU Run)


def autostart_command() -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized'
    pyw = Path(sys.executable).with_name("pythonw.exe")
    script = Path(__file__).resolve().parent.parent / "straznik.py"
    return f'"{pyw if pyw.exists() else sys.executable}" "{script}" --minimized'


def autostart_enabled() -> bool:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP_ID)
            return True
    except OSError:
        return False


def set_autostart(enabled: bool):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if enabled:
            winreg.SetValueEx(k, APP_ID, 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(k, APP_ID)
            except FileNotFoundError:
                pass


# ikona w zasobniku


class Tray:
    def __init__(self, runner, on_open, on_quit):
        self.runner, self.on_open, self.on_quit = runner, on_open, on_quit
        self.icon = None

    def start(self):
        try:
            import pystray
            from PIL import Image
        except Exception as e:
            log.warning(f"Ikona w zasobniku niedostępna: {e}")
            return False
        M = pystray.MenuItem
        menu = pystray.Menu(
            M("Otwórz", lambda: self.on_open(), default=True),
            pystray.Menu.SEPARATOR,
            M(lambda _: self.status_text(), None, enabled=False),
            M("Włącz ochronę", lambda: self._toggle(True), visible=lambda _: not self.runner.running),
            M("Wyłącz ochronę", lambda: self._toggle(False), visible=lambda _: self.runner.running),
            M("Uruchamiaj z Windowsem", lambda: set_autostart(not autostart_enabled()),
              checked=lambda _: autostart_enabled()),
            pystray.Menu.SEPARATOR,
            M("Zakończ", lambda: self._quit()),
        )
        self.icon = pystray.Icon(APP_ID, Image.open(ICON), APP_NAME, menu)
        self.icon.run_detached()
        return True

    def _toggle(self, on: bool):
        from desktop.server import remember_protection
        try:
            if on:
                self.runner.start(False)
                self.notify("Ochrona włączona")
            else:
                self.runner.stop()
                self.notify("Ochrona wyłączona – poczta nie jest sprawdzana")
            remember_protection(on, False)
        except Exception as e:
            self.notify(f"Nie udało się: {e}")
        self.refresh()

    def _quit(self):
        threading.Thread(target=self.on_quit, daemon=True).start()

    def needs_attention(self) -> bool:
        return bool(getattr(self.runner, "errors", None) or getattr(self.runner, "error", ""))

    def status_text(self) -> str:
        if not self.runner.running:
            return "Ochrona: wyłączona"
        if self.needs_attention():
            return "Ochrona: wymaga uwagi"
        return "Ochrona: włączona" + (" (próbna)" if self.runner.dry_run else "")

    def refresh(self):
        if self.icon:
            self.icon.title = f"{APP_NAME} – {self.status_text().split(': ', 1)[1]}"[:127]
            self.icon.update_menu()

    def notify(self, message: str, title: str = APP_NAME):
        if self.icon:
            try:
                self.icon.notify(message[:250], title)
            except Exception:
                pass

    def stop(self):
        if self.icon:
            self.icon.stop()
