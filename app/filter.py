# Filtr jednej skrzynki: ocena nowych maili, oznaczenia użytkownika, douczanie.

import hashlib
import imaplib
import logging
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd  # noqa: E402

from decision import OK, SPAM, WARNING, classify, load_bundle  # noqa: E402
from email_features import headers_from_bytes  # noqa: E402
from feedback import add_bytes  # noqa: E402
from prepare import prepare_emails  # noqa: E402
from scoring import final_scores, link_hosts  # noqa: E402
from trusted_senders import TrustedSenders  # noqa: E402

from app.mailbox import MailboxError  # noqa: E402

import paths  # noqa: E402
import settings  # noqa: E402
MODELS = paths.MODELS
PRIVATE = paths.PRIVATE
BATCH = 20
RESCUE_DAYS = 30  # starsze maile ze spamu bez skrótu treści nie są uznawane za wyjęte
MAX_ATTEMPTS = 3  # tyle prób oceny jednego maila, potem ostrzeżenie zamiast spamu
# błędy połączenia przerywają cykl (bez liczenia prób)
NETWORK_ERRORS = (imaplib.IMAP4.abort, OSError, MailboxError)
CONTROL_MAIL = b"From: a@example.com\r\nSubject: test\r\n\r\ntest\r\n"
log = logging.getLogger("phishing")


class UnreadableMail(Exception):
    # Maila nie da się odczytać. Ponowna próba dałaby to samo, więc od razu dostaje ostrzeżenie.
    pass


def trust_observe_factor() -> float:
    # Mail OK z wynikiem poniżej (próg ostrzeżenia * ten współczynnik) wzmacnia zaufanie do nadawcy.
    # Domyślnie 0,5, dopóki settings.py nie ma klucza trust.observe_factor.
    return float(settings.load().get("trust", {}).get("observe_factor", 0.5))


def short_id(mid: str) -> str:
    # Skrót Message-ID do logu (bez treści i tematu maila).
    return hashlib.sha1(mid.encode("utf-8", "replace")).hexdigest()[:10]


def log_reasons(reasons) -> str:
    # Do logu bez nazw plików, domen i uzasadnień AI - pochodzą od nadawcy maila.
    return "; ".join(dict.fromkeys(r.split(":")[0] for r in reasons))


def message_id(data: bytes) -> str:
    # "sha1:..." to nasz identyfikator maila bez Message-ID; z nagłówka go nie przyjmujemy,
    # bo nadawca mógłby nim oznaczyć nowy mail jako już sprawdzony.
    mid = header(data, "Message-ID").strip()
    return mid if mid and not mid.lower().startswith("sha1:") else "sha1:" + hashlib.sha1(data).hexdigest()


def header(data: bytes, name: str) -> str:
    try:
        return str(headers_from_bytes(data).get(name, "") or "")
    except Exception:
        return ""


def check_folders(*names):
    # Ten sam folder w dwóch rolach byłby groźny: np. "zgłoś phishing" = odbiorcza wysyła do spamu całą pocztę.
    if len({n.strip().casefold() for n in names}) < len(names):
        raise MailboxError("Foldery: odbiorczy, spam, \"zgłoś\" i \"to bezpieczne\" muszą być różne. "
                           "Popraw je w ustawieniach konta.")


class _BundleEngine:
    # Plik modelu w interfejsie silnika.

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
        check_folders(account.inbox, self.spam, account.report_folder, account.safe_folder)

    def _file_mtime(self):
        return self.trusted_file.stat().st_mtime if self.trusted_file.exists() else None

    def reload_trusted(self, force: bool = False):
        m = self._file_mtime()
        if force or not hasattr(self, "trusted") or m != self._trusted_mtime:
            self.trusted = TrustedSenders.load(self.trusted_file) if m else TrustedSenders({}, {})
            self._trusted_mtime = m

    # model
    def bundle(self):
        # Model klienta albo ogólny, przeładowywany po zmianie pliku.
        f = MODELS / f"client_{self.acc.name}.joblib"
        if not f.exists():
            f = MODELS / "baseline_tfidf_lr.joblib"
        if self._bundle is None or self._bundle_mtime != (f, f.stat().st_mtime):
            self._bundle = load_bundle(f)
            self._bundle_mtime = (f, f.stat().st_mtime)
            log.info(f"[{self.acc.name}] model: {f.name}, progi: {self._bundle['thresholds']}")
        return self._bundle

    def engine(self):
        # Silnik z engine_loader albo model z pliku.
        if self.engine_loader is not None:
            return self.engine_loader()
        b = self.bundle()
        return _BundleEngine(b, self.trusted)

    def save_trusted(self):
        if not self.dry:
            # zapis atomowy: plik tymczasowy i podmiana
            tmp = self.trusted_file.with_name(self.trusted_file.name + ".tmp")
            self.trusted.save(tmp)
            os.replace(tmp, self.trusted_file)
            self._trusted_mtime = self._file_mtime()

    # przygotowanie konta
    def init(self, history: int = 300):
        # Foldery na oznaczenia, punkt startowy (stare maile nie są oceniane) i lista zaufanych.
        # Ponowne wywołanie nie zmienia istniejącego punktu startowego ani nie dubluje liczników.
        for f in (self.acc.report_folder, self.acc.safe_folder):
            if not self.dry:
                self.mb.ensure_folder(f)
        for f in (self.acc.inbox, self.acc.report_folder, self.acc.safe_folder):
            if self.dry and f != self.acc.inbox:
                continue
            self._init_folder(f)
        uids = self.mb.all_uids(self.acc.inbox)[-history:] if history else []
        if uids:
            heads = [self.mb.fetch(self.acc.inbox, u, headers_only=True) for u in uids]
            eng = self.engine()
            rows = prepare_emails(heads, eng.params, source=self.acc.name)
            scores, warning = self._history_scores(eng, rows)
            self.trusted.merge(TrustedSenders.from_history(rows, scores=scores, warning=warning))
        self.save_trusted()
        n_tr = len([a for a, c in self.trusted.addresses.items() if c >= 2])
        log.info(f"[{self.acc.name}] init: foldery gotowe, historia {len(uids)} maili, "
                 f"{n_tr} adresów spełnia próg zaufania (plus wymagane DMARC/DKIM)")

    def _init_folder(self, f):
        validity, last = self.state.folder(self.acc.name, f)
        cur = self.mb.uidvalidity(f)
        if last is not None and validity == cur:
            return
        self.state.set_folder(self.acc.name, f, cur, self.mb.max_uid(f) if f == self.acc.inbox else 0)

    @staticmethod
    def _history_scores(eng, rows):
        # Wyniki modelu ML dla historii - podejrzane maile nie budują zaufania. Dla LLM bez ocen (koszt).
        if getattr(eng, "kind", "ml") != "ml" or not hasattr(eng, "bundle"):
            return None, None
        try:
            return final_scores(eng.bundle["model"].predict_proba(rows)[:, 1], rows), eng.thresholds["warning"]
        except Exception as e:
            log.warning(f"historia bez ocen: {e}")
            return None, None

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
        done = 0
        for i in range(0, len(uids), BATCH):
            chunk = uids[i:i + BATCH]
            items = {}  # uid -> (dane, Message-ID, co zrobić) albo wyjątek
            for uid in chunk:
                try:
                    data = self.mb.fetch(folder, uid)
                    mid = message_id(data)
                    items[uid] = (data, mid, self._known_action(data, mid))
                except NETWORK_ERRORS:
                    raise
                except Exception as e:
                    items[uid] = e
            todo = [u for u in chunk if isinstance(items[u], tuple) and items[u][2] == "classify"]
            decisions = self._classify(eng, [(u, items[u][0]) for u in todo])
            for uid in chunk:
                item = items[uid]
                try:
                    if isinstance(item, Exception):
                        raise item
                    data, mid, what = item
                    if what == "skip":
                        pass
                    elif what == "rescued":
                        self._rescued(data, mid, eng)
                    else:
                        d = decisions[uid]
                        if isinstance(d, Exception):
                            raise d
                        self._handle(folder, uid, data, mid, d[0], d[1], eng)
                    self._clear_fail(folder, cur_validity, uid)
                except NETWORK_ERRORS:
                    raise
                except Exception as e:
                    if not self._failed(folder, cur_validity, uid, item, e, eng):
                        self.save_trusted()
                        return done  # następna próba w kolejnym cyklu
                self.state.set_folder(self.acc.name, folder, cur_validity, uid)
                done += 1
        self.save_trusted()
        return done

    def _known_action(self, data, mid) -> str:
        # Mail z nowym UID, którego Message-ID już znamy: wyjęty ze spamu, oznaczony jako bezpieczny albo kopia.
        rec = self.state.message(self.acc.name, mid)
        if rec is None:
            return "classify"
        if mid.startswith("sha1:"):
            return "skip"  # te same bajty - ten sam mail, nie nowa kopia
        if rec["feedback"] == "ham" or rec["action"] == "user-safe":
            # pomijamy tylko ten sam mail (te same bajty) - nadawca kontroluje Message-ID i From
            safe = self.state.get(self.acc.name, f"safe_sha1:{mid}")
            return "skip" if safe is not None and safe == hashlib.sha1(data).hexdigest() else "classify"
        if rec["action"] == "spam" and not rec["feedback"]:
            # wyjęty ze spamu = te same bajty co mail przeniesiony i brak go już w spamie
            sha = self.state.get(self.acc.name, f"spam_sha1:{mid}")
            # bez zapisanego skrótu (wpisy sprzed aktualizacji) nie zgadujemy - mail jest oceniany
            if sha is None or sha != hashlib.sha1(data).hexdigest():
                return "classify"
            try:
                still_in_spam = self.mb.find_by_message_id(self.spam, mid) is not None
            except NETWORK_ERRORS:
                raise
            except Exception as e:
                log.warning(f"[{self.acc.name}] nie udało się sprawdzić spamu ({e}) - mail zostanie oceniony")
                return "classify"
            return "classify" if still_in_spam else "rescued"
        return "classify"

    def _classify(self, eng, items) -> dict:
        # {uid: (decyzja, wiersz) albo wyjątek}
        if not items:
            return {}
        read = lambda some: prepare_emails([d for _, d in some], eng.params, source=self.acc.name,
                                           ids=[u for u, _ in some])
        uids, bad = [u for u, _ in items], {}
        try:
            rows = read(items)
        except Exception:
            read([("test", CONTROL_MAIL)])  # błąd także tutaj = problem programu, nie maila
            frames = {}
            for u, data in items:
                try:
                    frames[u] = read([(u, data)])
                except Exception as e:
                    bad[u] = UnreadableMail(type(e).__name__)
            if not frames:
                return bad
            uids, rows = list(frames), pd.concat(frames.values(), ignore_index=True)
        return {**bad, **self._score(eng, uids, rows)}

    def _score(self, eng, uids, rows) -> dict:
        # Błąd całej paczki: ocena po jednym mailu.
        try:
            decs = eng.classify(rows, trusted=self.trusted)
            return {u: (d, row) for u, d, (_, row) in zip(uids, decs, rows.iterrows())}
        except Exception as e:
            if len(uids) == 1:
                return {uids[0]: e}
            first = e
        out = {}
        for i, u in enumerate(uids):
            out.update(self._score(eng, [u], rows.iloc[[i]]))
        if all(isinstance(v, Exception) for v in out.values()):
            raise first  # błąd silnika, nie maili
        return out

    def _handle(self, folder, uid, data, mid, d, row, eng):
        action = self._apply(folder, uid, d)
        if action == "spam":
            self.state.set(self.acc.name, f"spam_sha1:{mid}", hashlib.sha1(data).hexdigest())
        self.state.record(self.acc.name, mid, d.action, d.score, d.model_score, d.reasons, action,
                          header(data, "Subject"), header(data, "From"))
        if d.action == OK and d.score < eng.thresholds["warning"] * trust_observe_factor():
            self.trusted.observe(row["from_address"], row["from_domain"], link_hosts(row))
        log.info(f"[{self.acc.name}] {d.action:7s} {d.score:.2f} id={short_id(mid)}"
                 + (f"  powody: {log_reasons(d.reasons)}" if d.reasons else ""))

    def _rescued(self, data, mid, eng):
        if self.dry:
            log.info(f"[{self.acc.name}] dry-run: wyjęty ze spamu id={short_id(mid)}")
            return
        row = prepare_emails([data], eng.params, source=self.acc.name).iloc[0]
        add_bytes(self.acc.name, "ham", data, decision=SPAM, kind="wyjęty ze spamu")
        self.state.unset(self.acc.name, f"spam_sha1:{mid}")
        self.state.set(self.acc.name, f"safe_sha1:{mid}", hashlib.sha1(data).hexdigest())
        self.trusted.allow(row["from_address"])
        self.state.add_feedback(self.acc.name, mid, "ham", "wyjęty ze spamu", SPAM)
        log.info(f"[{self.acc.name}] użytkownik wyjął ze spamu id={short_id(mid)} -> bezpieczny")

    # maile, których nie da się ocenić
    def _fail_key(self, folder, validity, uid):
        return f"fail:{folder}:{validity}:{uid}"

    def _clear_fail(self, folder, validity, uid):
        key = self._fail_key(folder, validity, uid)
        if self.state.get(self.acc.name, key) is not None:
            self.state.unset(self.acc.name, key)

    def _failed(self, folder, validity, uid, item, err, eng) -> bool:
        # True = pomiń mail (po MAX_ATTEMPTS próbach), False = spróbuj w następnym cyklu.
        key = self._fail_key(folder, validity, uid)
        n = int(self.state.get(self.acc.name, key, 0)) + 1
        if isinstance(err, UnreadableMail):
            n = MAX_ATTEMPTS
        log.warning(f"[{self.acc.name}] błąd przy mailu UID {uid} (próba {n}/{MAX_ATTEMPTS}): {err}")
        if n < MAX_ATTEMPTS:
            self.state.set(self.acc.name, key, n)
            return False
        self.state.unset(self.acc.name, key)
        data, mid = (item[0], item[1]) if isinstance(item, tuple) else (b"", f"uid:{validity}:{uid}")
        action = "dry-run:warning"
        if not self.dry:
            action = "warning"
            try:
                self.mb.mark_warning(folder, uid, self.acc.warning_label)
            except NETWORK_ERRORS:
                raise
            except Exception as e:
                action = "none"
                log.warning(f"[{self.acc.name}] nie udało się oznaczyć UID {uid}: {e}")
        t = eng.thresholds["warning"]
        self.state.record(self.acc.name, mid, WARNING, t, t, ["nie udało się ocenić maila - pominięty z ostrzeżeniem"],
                          action, header(data, "Subject"), header(data, "From"))
        log.warning(f"[{self.acc.name}] UID {uid} pominięty (ostrzeżenie, bez spamu)")
        return True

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
        names = self.mb.folders()
        for folder, label in ((self.acc.report_folder, "phishing"), (self.acc.safe_folder, "ham")):
            if folder not in names:
                continue
            for uid in self.mb.all_uids(folder):
                try:
                    n += self._feedback_one(folder, uid, label, eng)
                except NETWORK_ERRORS:
                    raise
                except Exception as e:
                    log.warning(f"[{self.acc.name}] nie udało się obsłużyć oznaczenia UID {uid} w {folder}: {e}")
        self.save_trusted()
        return n

    def _feedback_one(self, folder, uid, label, eng) -> int:
        data = self.mb.fetch(folder, uid)
        mid = message_id(data)
        if self.dry:
            log.info(f"[{self.acc.name}] dry-run: oznaczenie {label} id={short_id(mid)}")
            return 0
        row = prepare_emails([data], eng.params, source=self.acc.name).iloc[0]
        prev = self.state.decision_of(self.acc.name, mid)
        add_bytes(self.acc.name, label, data, decision=prev, kind=f"folder:{folder}")
        # zapis przed przeniesieniem: mail w skrzynce odbiorczej jest już znany
        self.state.add_feedback(self.acc.name, mid, label, f"folder:{folder}", prev,
                                sender=header(data, "From"), subject=header(data, "Subject"))
        if label == "phishing":
            self.trusted.block(row["from_address"])
            self.mb.move(folder, uid, self.spam)
        else:
            self.state.set(self.acc.name, f"safe_sha1:{mid}", hashlib.sha1(data).hexdigest())
            self.trusted.allow(row["from_address"])
            self.mb.unmark_warning(folder, uid, self.acc.warning_label)
            self.mb.move(folder, uid, self.acc.inbox)
        log.info(f"[{self.acc.name}] oznaczenie użytkownika: {label} id={short_id(mid)}")
        return 1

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
        self.state.set(self.acc.name, "last_cycle_ts", time.time())
        if retrain_allowed:
            self.maybe_retrain()
        return n_new, n_fb


def carry_start_point(account: str, folder: str, src, dst):
    # Przejście z pełnej ochrony do trybu próbnego: tryb próbny nie ocenia od nowa maili już obsłużonych.
    # W drugą stronę nie przenosimy - maile z okresu próbnego muszą zostać naprawdę obsłużone.
    if src.last_activity(account) <= dst.last_activity(account):
        return False
    sv, sl = src.folder(account, folder)
    if sl is None:
        return False
    dv, dl = dst.folder(account, folder)
    if dl is not None and dv == sv and dl >= sl:
        return False
    dst.set_folder(account, folder, sv, sl if dv != sv or dl is None else max(dl, sl))
    log.info(f"[{account}] punkt startowy przeniesiony z poprzedniego trybu (UID {sl})")
    return True
