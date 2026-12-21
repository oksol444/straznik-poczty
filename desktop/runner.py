"""Filtr w tle i zadania (pobieranie, kalibracja, douczanie)."""

import collections
import logging
import threading
import time
import traceback

import paths
from engines import ENGINE_FILE, load_engine

log = logging.getLogger("phishing")


class Job:
    """Jedno zadanie naraz, z logiem postępu."""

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


class Runner:
    def __init__(self, job: Job, on_learn=None, on_spam=None):
        self.job, self.on_learn, self.on_spam = job, on_learn, on_spam
        self._notified_ts = time.time()
        self._thread, self._stop = None, threading.Event()
        self.dry_run, self.started, self.error = False, None, ""
        self._engine, self._engine_key = None, None
        self.last_cycle = None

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
        return self._thread is not None and self._thread.is_alive()

    def start(self, dry_run: bool):
        if self.running:
            raise RuntimeError("Filtr już działa")
        self.engine()  # błąd od razu, jeśli brak silnika
        self.dry_run, self.started, self.error = dry_run, time.time(), ""
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=30)
        self._thread = None

    def _loop(self):
        from app.__main__ import open_mailbox
        from app.config import load_config
        from app.filter import AccountFilter
        from app.state import State
        filters = {}
        state = State(paths.PRIVATE / ("app_state_dryrun.sqlite" if self.dry_run else "app_state.sqlite"))
        while not self._stop.is_set():
            try:
                cfg = load_config()
            except SystemExit as e:
                self.error = str(e)
                self._stop.wait(30)
                continue
            for acc in cfg.accounts:
                if self._stop.is_set():
                    break
                try:
                    if acc.name not in filters:
                        filters[acc.name] = AccountFilter(acc, open_mailbox(acc), state, self.dry_run, cfg,
                                                          engine_loader=self.engine)
                    n_new, n_fb = filters[acc.name].run_cycle(retrain_allowed=False)
                    self.error = ""
                    if n_new and not self.dry_run:
                        self._notify_spam(acc.name, state)
                    if not self.dry_run:
                        self._maybe_learn(acc.name, state, cfg)
                except Exception as e:
                    self.error = f"{acc.name}: {e}"
                    log.error(f"[{acc.name}] błąd: {e}")
                    f = filters.pop(acc.name, None)
                    if f:
                        f.mb.close()
            self.last_cycle = time.time()
            self._stop.wait(cfg.check_interval_seconds)
        for f in filters.values():
            f.mb.close()

    def _notify_spam(self, account, state):
        """Powiadomienie o nowych mailach w spamie."""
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
