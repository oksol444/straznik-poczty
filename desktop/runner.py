# Filtr w tle i zadania (pobieranie, kalibracja, douczanie).

import collections
import logging
import threading
import time
import traceback

import paths
from engines import ENGINE_FILE, load_engine

log = logging.getLogger("phishing")


class Job:
    # Jedno zadanie naraz, z logiem postępu.

    def __init__(self):
        self.name, self.title, self.status, self.result = None, "", "idle", None
        self.lines = collections.deque(maxlen=300)
        self.started = self.finished = None
        self._lock = threading.Lock()

    def log(self, msg):
        self.lines.append(f"{time.strftime('%H:%M:%S')} {msg}")
        log.info(f"[zadanie] {msg}")

    def run(self, name, title, fn):
        with self._lock:
            if self.status == "running":
                raise RuntimeError(f"Trwa już zadanie: {self.title}")
            self.name, self.title, self.status, self.result = name, title, "running", None
            self.lines.clear()
            self.started, self.finished = time.time(), None

        def work():
            try:
                self.result = fn(self.log)
                self.status = "ok"
            except Exception as e:
                self.log(f"BŁĄD: {e}")
                log.debug(traceback.format_exc())
                self.status = "failed"
            self.finished = time.time()
        threading.Thread(target=work, daemon=True).start()

    def as_dict(self):
        return {"name": self.name, "title": self.title, "status": self.status, "lines": list(self.lines),
                "started": self.started, "finished": self.finished}


class EngineProblem(RuntimeError):
    pass


def friendly_error(account: str, exc: BaseException, gmail: bool = False) -> str:
    # Krótki komunikat dla klienta; pełny tekst trafia do error_details i logu.
    import imaplib
    import socket
    import ssl
    from app.mailbox import AuthError, QuotaError
    text = str(exc)
    low = text.lower()
    if isinstance(exc, EngineProblem):
        return ("Model AI nie ocenia maili, więc każdy nowy mail dostaje ostrzeżenie. "
                "Sprawdź klucz API, limit u dostawcy i internet.")
    if "muszą być różne" in low:
        return f"Konto {account}: {text}"
    if "brak hasła" in low:
        return f"Brak zapisanego hasła do konta {account}. Wpisz hasło w ustawieniach konta."
    if "imap" in low and any(w in low for w in ("not enabled", "disabled", "wyłączon", "enable imap")):
        return f"Konto {account} ma wyłączony dostęp IMAP. Włącz IMAP w ustawieniach poczty (na stronie poczty)."
    if isinstance(exc, QuotaError) or "overquota" in low or "quota" in low:
        return f"Skrzynka {account} jest pełna. Usuń część wiadomości, żeby filtr mógł przenosić maile."
    if isinstance(exc, AuthError) or any(w in low for w in ("authenticationfailed", "invalid credentials",
                                                              "login failed", "authentication failed")):
        if gmail:
            return (f"Poczta odrzuciła hasło konta {account}. Dla Gmaila utwórz nowe hasło do aplikacji "
                    "i wpisz je w ustawieniach konta.")
        return f"Poczta odrzuciła login lub hasło konta {account}. Sprawdź je w ustawieniach konta."
    if isinstance(exc, ssl.SSLCertVerificationError) or "certificate" in low:
        return (f"Nie udało się bezpiecznie połączyć z serwerem poczty konta {account} (certyfikat). "
                "Sprawdź adres serwera oraz datę i godzinę w komputerze.")
    if isinstance(exc, ssl.SSLError):
        return f"Nie udało się nawiązać bezpiecznego połączenia z serwerem poczty konta {account}."
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return f"Serwer poczty konta {account} nie odpowiada. Filtr spróbuje ponownie za chwilę."
    if isinstance(exc, socket.gaierror):
        return f"Brak połączenia z serwerem poczty konta {account}. Sprawdź internet i adres serwera."
    if isinstance(exc, (ConnectionError, imaplib.IMAP4.abort, OSError)):
        return f"Nie można połączyć się z pocztą konta {account}. Sprawdź internet - filtr spróbuje ponownie za chwilę."
    return f"Wystąpił problem z kontem {account}. Szczegóły są w dzienniku."


class Runner:
    # errors / error_details / last_ok: słowniki {nazwa konta: ...}; config_error: błąd pliku kont.
    # on_error(konto, komunikat) przy przejściu OK -> błąd, on_recover(konto) przy błąd -> OK.

    def __init__(self, job: Job, on_learn=None, on_spam=None, on_error=None, on_recover=None):
        self.job, self.on_learn, self.on_spam = job, on_learn, on_spam
        self.on_error, self.on_recover = on_error, on_recover
        self._notified_ts = time.time()
        self._thread, self._stop = None, threading.Event()
        self.dry_run, self.started = False, None
        self.errors, self.error_details, self.last_ok = {}, {}, {}
        self.config_error = ""
        self._engine, self._engine_key = None, None
        self.last_cycle = None  # ostatnia próba cyklu

    @property
    def error(self) -> str:
        # Podsumowanie wszystkich błędów (dla starszego interfejsu).
        parts = ([self.config_error] if self.config_error else []) + list(self.errors.values())
        return " ".join(parts)

    @error.setter
    def error(self, value):
        self.config_error = value or ""

    # przeładowanie po zmianie engine.json
    def engine(self):
        key = ENGINE_FILE.stat().st_mtime if ENGINE_FILE.exists() else None
        if self._engine is None or key != self._engine_key:
            self._engine = load_engine()
            self._engine_key = key
            log.info(f"Silnik: {self._engine.label}, progi {self._engine.thresholds}")
        return self._engine

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    @property
    def stopping(self):
        return self._thread is not None and self._thread.is_alive() and self._stop.is_set()

    def start(self, dry_run: bool):
        if self._thread is not None and self._thread.is_alive() and self._stop.is_set():
            self._thread.join(timeout=90)  # poprzedni wątek kończy cykl (np. przełączenie próbna -> pełna)
        if self._thread is not None and self._thread.is_alive():
            if self._stop.is_set():
                raise RuntimeError("Ochrona jeszcze się wyłącza. Spróbuj ponownie za kilka sekund.")
            raise RuntimeError("Filtr już działa")
        self.engine()  # błąd od razu, jeśli brak silnika
        self.dry_run, self.started = dry_run, time.time()
        self._clear_errors()
        self._stop.clear()
        self._thread = threading.Thread(target=self._guarded_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        t = self._thread
        if t:
            t.join(timeout=30)
            if not t.is_alive():  # wątek w trakcie operacji IMAP zostaje do jej końca
                self._thread = None
        self._clear_errors()

    def _clear_errors(self):
        self.errors, self.error_details, self.config_error = {}, {}, ""

    def _drop_error(self, name):
        self.errors = {k: v for k, v in self.errors.items() if k != name}
        self.error_details = {k: v for k, v in self.error_details.items() if k != name}

    # słowniki podmieniane w całości - serwer czyta je z innego wątku
    def _set_error(self, acc, exc):
        log.error(f"[{acc.name}] błąd: {type(exc).__name__}: {exc}")
        if self._stop.is_set():
            return
        msg = friendly_error(acc.name, exc, gmail=getattr(acc, "gmail", False))
        was_ok = acc.name not in self.errors
        self.errors = {**self.errors, acc.name: msg}
        self.error_details = {**self.error_details, acc.name: f"{type(exc).__name__}: {exc}"}
        if was_ok and self.on_error:
            try:
                self.on_error(acc.name, msg)
            except Exception:
                pass

    def _set_ok(self, name):
        self.last_ok = {**self.last_ok, name: time.time()}
        if name in self.errors:
            self._drop_error(name)
            if self.on_recover:
                try:
                    self.on_recover(name)
                except Exception:
                    pass

    def _guarded_loop(self):
        # Nieoczekiwany błąd nie może po cichu wyłączyć ochrony.
        while not self._stop.is_set():
            try:
                return self._loop()
            except Exception as e:
                log.exception("pętla ochrony przerwana")
                self.config_error = "Ochrona przerwana przez nieoczekiwany błąd. Program spróbuje ponownie za 30 s."
                if self.on_error:
                    try:
                        self.on_error("program", f"{self.config_error} ({type(e).__name__})")
                    except Exception:
                        pass
                self._stop.wait(30)

    def _loop(self):
        from app.__main__ import open_mailbox
        from app.config import load_config
        from app.filter import AccountFilter, carry_start_point
        from app.state import State
        filters, carried = {}, set()
        names = ("app_state_dryrun.sqlite", "app_state.sqlite")
        state = State(paths.PRIVATE / names[0 if self.dry_run else 1])
        other = State(paths.PRIVATE / names[1 if self.dry_run else 0])
        while not self._stop.is_set():
            try:
                cfg = load_config()
                self.config_error = ""
            except SystemExit as e:
                self.config_error = str(e)
                self._stop.wait(30)
                continue
            except Exception as e:
                log.error(f"plik kont: {type(e).__name__}: {e}")
                self.config_error = "Nie udało się odczytać ustawień kont. Program spróbuje ponownie za 30 s."
                self._stop.wait(30)
                continue
            current = {a.name for a in cfg.accounts}
            for name in list(self.errors):
                if name not in current:  # konto usunięte z konfiguracji
                    self._drop_error(name)
            for acc in cfg.accounts:
                if self._stop.is_set():
                    break
                try:
                    f = filters.get(acc.name)
                    if f is not None:
                        try:
                            f.mb.noop()
                        except Exception:  # zerwane połączenie - nowe
                            filters.pop(acc.name, None)
                            f.mb.close()
                            f = None
                    if f is None:
                        if acc.name not in carried and self.dry_run:  # tylko pełna -> próbna
                            carry_start_point(acc.name, acc.inbox, other, state)
                            carried.add(acc.name)
                        f = filters[acc.name] = AccountFilter(acc, open_mailbox(acc), state, self.dry_run, cfg,
                                                              engine_loader=self.engine)
                    n_new, n_fb = f.run_cycle(retrain_allowed=False)
                    problem = getattr(self._engine, "problem", "")
                    if problem:
                        self._set_error(acc, EngineProblem(problem))
                    else:
                        self._set_ok(acc.name)
                    if n_new and not self.dry_run:
                        self._notify_spam(acc.name, state)
                    if not self.dry_run:
                        self._maybe_learn(acc.name, state, cfg)
                except Exception as e:
                    self._set_error(acc, e)
                    f = filters.pop(acc.name, None)
                    if f:
                        f.mb.close()
            self.last_cycle = time.time()
            self._stop.wait(cfg.check_interval_seconds)
        for f in filters.values():
            f.mb.close()

    def _notify_spam(self, account, state):
        # Powiadomienie o nowych mailach w spamie.
        rows = state.db.execute("SELECT subject, sender FROM messages WHERE account=? AND action='spam' AND ts>? "
                                "ORDER BY ts", (account, self._notified_ts)).fetchall()
        self._notified_ts = time.time()
        if rows and self.on_spam:
            try:
                self.on_spam(account, rows)
            except Exception:
                pass

    def _maybe_learn(self, account, state, cfg):
        last = float(state.get(account, "last_retrain", 0))
        if state.feedback_since(account, last) < cfg.retrain_min_feedback:
            return
        if time.time() - last < cfg.retrain_min_hours * 3600 or self.job.status == "running":
            return
        state.set(account, "last_retrain", time.time())
        if self.on_learn:
            self.on_learn(account)
