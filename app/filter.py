"""Filtr jednej skrzynki.

Cykl: ocena nowych maili (spam -> folder spam, warning -> etykieta lub flaga), oznaczenia użytkownika
(foldery zgłoszeń, wyjęcie ze spamu), douczanie modelu po zebraniu oznaczeń.
"""

import email
import hashlib
import logging
import sys
import time
from email import policy
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from decision import OK, SPAM, WARNING, classify, load_bundle  # noqa: E402
from feedback import add_bytes  # noqa: E402
from prepare import prepare_emails  # noqa: E402
from trusted_senders import TrustedSenders  # noqa: E402

import paths  # noqa: E402
MODELS = paths.MODELS
PRIVATE = paths.PRIVATE
BATCH = 20
log = logging.getLogger("phishing")


def message_id(data: bytes) -> str:
    try:
        mid = email.message_from_bytes(data, policy=policy.default).get("Message-ID", "")
        mid = str(mid).strip()
    except Exception:
        mid = ""
    return mid or "sha1:" + hashlib.sha1(data).hexdigest()


def header(data: bytes, name: str) -> str:
    try:
        return str(email.message_from_bytes(data, policy=policy.default).get(name, "") or "")
    except Exception:
        return ""


class _BundleEngine:
    """Plik modelu w interfejsie silnika."""

    def __init__(self, bundle, trusted):
        self.bundle, self.params, self.thresholds = bundle, bundle["params"], bundle["thresholds"]

    def classify(self, rows, trusted=None):
        return classify(self.bundle, rows, trusted=trusted)


class AccountFilter:
    def __init__(self, account, mailbox, state, dry_run: bool = False, app_cfg=None, engine_loader=None):
        self.acc, self.mb, self.state, self.dry = account, mailbox, state, dry_run
        # engine_loader podaje aplikacja na komputer; bez niego używany jest model z pliku
        self.engine_loader = engine_loader
        self.cfg = app_cfg
        self._bundle, self._bundle_mtime = None, None
        self.trusted_file = PRIVATE / f"trusted_{account.name}.json"
        self._trusted_mtime = None
        self.reload_trusted()
        self.spam = account.spam_folder or mailbox.find_spam_folder()

    def _file_mtime(self):
        return self.trusted_file.stat().st_mtime if self.trusted_file.exists() else None

    def reload_trusted(self, force: bool = False):
        """Przeładowuje listę zaufanych po zmianie pliku."""
        m = self._file_mtime()
        if force or not hasattr(self, "trusted") or m != self._trusted_mtime:
            self.trusted = TrustedSenders.load(self.trusted_file) if m else TrustedSenders({}, {})
            self._trusted_mtime = m

    # model
    def bundle(self):
        """Model klienta albo ogólny, przeładowywany po zmianie pliku."""
        f = MODELS / f"client_{self.acc.name}.joblib"
        if not f.exists():
            f = MODELS / "baseline_tfidf_lr.joblib"
        if self._bundle is None or self._bundle_mtime != (f, f.stat().st_mtime):
            self._bundle = load_bundle(f)
            self._bundle_mtime = (f, f.stat().st_mtime)
            log.info(f"[{self.acc.name}] model: {f.name}, progi: {self._bundle['thresholds']}")
        return self._bundle

    def engine(self):
        """Silnik z engine_loader albo model z pliku."""
        if self.engine_loader is not None:
            return self.engine_loader()
        b = self.bundle()
        return _BundleEngine(b, self.trusted)

    def save_trusted(self):
        if not self.dry:
            self.trusted.save(self.trusted_file)
            self._trusted_mtime = self._file_mtime()

    # przygotowanie konta
    def init(self, history: int = 300):
        """Foldery na oznaczenia, punkt startowy (stare maile nie są oceniane) i lista zaufanych."""
        for f in (self.acc.report_folder, self.acc.safe_folder):
            if not self.dry:
                self.mb.ensure_folder(f)
        for f in (self.acc.inbox, self.acc.report_folder, self.acc.safe_folder):
            if self.dry and f != self.acc.inbox:
                continue
            self.state.set_folder(self.acc.name, f, self.mb.uidvalidity(f), self.mb.max_uid(f) if f == self.acc.inbox else 0)
        uids = self.mb.all_uids(self.acc.inbox)[-history:]
        if uids:
            heads = [self.mb.fetch(self.acc.inbox, u, headers_only=True) for u in uids]
            rows = prepare_emails(heads, self.engine().params, source=self.acc.name)
            hist = TrustedSenders.from_history(rows)
            for a, c in hist.addresses.items():
                self.trusted.addresses[a] += c
            for d, c in hist.domains.items():
                self.trusted.domains[d] += c
        self.save_trusted()
        n_tr = len([a for a, c in self.trusted.addresses.items() if c >= 2])
        log.info(f"[{self.acc.name}] init: foldery gotowe, historia {len(uids)} maili, "
                 f"{n_tr} adresów spełnia próg zaufania (plus wymagane DKIM/SPF)")

    # nowe maile
    def process_new(self):
        folder = self.acc.inbox
        validity, last = self.state.folder(self.acc.name, folder)
        cur_validity = self.mb.uidvalidity(folder)
        if last is None or validity != cur_validity:
            # nieznany stan skrzynki - zaczynamy od teraz
            self.state.set_folder(self.acc.name, folder, cur_validity, self.mb.max_uid(folder))
            log.info(f"[{self.acc.name}] ustawiono punkt startowy skrzynki (stare maile pominięte)")
            return 0
        uids = self.mb.uids_after(folder, last)
        eng = self.engine()
        for i in range(0, len(uids), BATCH):
            chunk = uids[i:i + BATCH]
            datas = [self.mb.fetch(folder, u) for u in chunk]
            # Znany mail z nowym UID to ruch użytkownika (np. wyjęcie ze spamu) - nie oceniamy go ponownie.
            known = [bool(self.state.decision_of(self.acc.name, message_id(d))) for d in datas]
            for uid, k in zip(chunk, known):
                if k:
                    self.state.set_folder(self.acc.name, folder, cur_validity, max(uid, self.state.folder(self.acc.name, folder)[1] or 0))
            chunk = [u for u, k in zip(chunk, known) if not k]
            datas = [d for d, k in zip(datas, known) if not k]
            if not chunk:
                continue
            rows = prepare_emails(datas, eng.params, source=self.acc.name, ids=chunk)
            decisions = eng.classify(rows, trusted=self.trusted)
            for uid, data, (_, row), d in zip(chunk, datas, rows.iterrows(), decisions):
                mid = message_id(data)
                action = self._apply(folder, uid, d)
                self.state.record(self.acc.name, mid, d.action, d.score, d.model_score, d.reasons, action,
                                  header(data, "Subject"), header(data, "From"))
                if d.action == OK and d.score < eng.thresholds["warning"] * 0.5:
                    self.trusted.observe(row["from_address"], row["from_domain"])
                log.info(f"[{self.acc.name}] {d.action:7s} {d.score:.2f}  {header(data, 'From')[:40]!r} "
                         f"{header(data, 'Subject')[:60]!r}" + (f"  powody: {'; '.join(d.reasons)}" if d.reasons else ""))
                self.state.set_folder(self.acc.name, folder, cur_validity, uid)
        self.save_trusted()
        return len(uids)

    def _apply(self, folder, uid, d) -> str:
        if self.dry:
            return f"dry-run:{d.action}"
        if d.action == SPAM:
            self.mb.move(folder, uid, self.spam)
            return "spam"
        if d.action == WARNING:
            self.mb.mark_warning(folder, uid, self.acc.warning_label)
            return "warning"
        return "none"

    # oznaczenia użytkownika
    def process_feedback(self):
        n = 0
        eng = self.engine()
        for folder, label in ((self.acc.report_folder, "phishing"), (self.acc.safe_folder, "ham")):
            if folder not in self.mb.folders():
                continue
            for uid in self.mb.all_uids(folder):
                data = self.mb.fetch(folder, uid)
                mid = message_id(data)
                row = prepare_emails([data], eng.params, source=self.acc.name).iloc[0]
                prev = self.state.decision_of(self.acc.name, mid)
                if self.dry:
                    log.info(f"[{self.acc.name}] dry-run: oznaczenie {label} dla {header(data, 'Subject')[:60]!r}")
                    continue
                add_bytes(self.acc.name, label, data, decision=prev, kind=f"folder:{folder}")
                if label == "phishing":
                    self.trusted.block(row["from_address"])
                    self.mb.move(folder, uid, self.spam)
                else:
                    self.trusted.allow(row["from_address"])
                    self.mb.unmark_warning(folder, uid, self.acc.warning_label)
                    self.mb.move(folder, uid, self.acc.inbox)
                self.state.add_feedback(self.acc.name, mid, label, f"folder:{folder}", prev)
                log.info(f"[{self.acc.name}] oznaczenie użytkownika: {label} - {header(data, 'Subject')[:60]!r}")
                n += 1
        # maile wyjęte przez użytkownika ze spamu
        for mid in self.state.moved_to_spam_recently(self.acc.name):
            if mid.startswith("sha1:"):  # bez Message-ID nie da się go odnaleźć
                continue
            uid = self.mb.find_by_message_id(self.acc.inbox, mid)
            if uid is None:
                continue
            data = self.mb.fetch(self.acc.inbox, uid)
            row = prepare_emails([data], eng.params, source=self.acc.name).iloc[0]
            if self.dry:
                log.info(f"[{self.acc.name}] dry-run: wyjęty ze spamu {header(data, 'Subject')[:60]!r}")
                continue
            add_bytes(self.acc.name, "ham", data, decision=SPAM, kind="wyjęty ze spamu")
            self.trusted.allow(row["from_address"])
            self.state.add_feedback(self.acc.name, mid, "ham", "wyjęty ze spamu", SPAM)
            log.info(f"[{self.acc.name}] użytkownik wyjął ze spamu: {header(data, 'Subject')[:60]!r} -> bezpieczny")
            n += 1
        self.save_trusted()
        return n

    # douczanie
    def maybe_retrain(self, force: bool = False) -> bool:
        from app.retrain import retrain
        last = float(self.state.get(self.acc.name, "last_retrain", 0))
        new_fb = self.state.feedback_since(self.acc.name, last)
        min_fb = self.cfg.retrain_min_feedback if self.cfg else 15
        min_h = self.cfg.retrain_min_hours if self.cfg else 24
        if not force and (new_fb < min_fb or time.time() - last < min_h * 3600):
            return False
        if self.dry:
            log.info(f"[{self.acc.name}] dry-run: douczanie pominięte ({new_fb} nowych oznaczeń)")
            return False
        log.info(f"[{self.acc.name}] douczanie modelu klienta ({new_fb} nowych oznaczeń)...")
        ok = retrain(self.acc.name, log=lambda m: log.info(f"[{self.acc.name}] {m}"))
        self.state.set(self.acc.name, "last_retrain", time.time())
        self._bundle = None
        return ok

    def run_cycle(self, retrain_allowed: bool = True):
        self.reload_trusted()
        n_new = self.process_new()
        n_fb = self.process_feedback()
        if retrain_allowed:
            self.maybe_retrain()
        return n_new, n_fb
