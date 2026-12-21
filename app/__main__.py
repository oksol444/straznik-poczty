"""Filtr phishingu.

  python -m app set-password KONTO        zapisz hasło konta
  python -m app init KONTO [--dry-run]    przygotuj konto
  python -m app run [--once] [--dry-run]  filtruj wszystkie konta
  python -m app retrain KONTO             douczanie modelu klienta
  python -m app status                    podsumowanie
  python -m app demo                      pokaz na lokalnym folderze
  python -m app gui                       panel w przeglądarce

--dry-run niczego nie przenosi, tylko zapisuje w logu, co by zrobił.
"""

import argparse
import getpass
import logging
import shutil
import sys
import tempfile
import time
from pathlib import Path

from app.config import CONFIG_FILE, KEYRING_SERVICE, ROOT, load_config
from app.state import State

import paths  # noqa: E402
PRIVATE = paths.PRIVATE


def setup_logging():
    PRIVATE.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S",
                        handlers=[logging.StreamHandler(sys.stdout),
                                  logging.FileHandler(PRIVATE / "app.log", encoding="utf-8")])
    for noisy in ("sentence_transformers", "transformers", "httpx", "huggingface_hub"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def open_mailbox(acc):
    from app.mailbox import ImapMailbox, LocalMailbox
    if acc.provider == "local":
        return LocalMailbox(Path(acc.local_path), gmail=acc.gmail)
    return ImapMailbox(acc.host, acc.port, acc.user, acc.password(), gmail=acc.gmail)


def state_for(dry: bool) -> State:
    return State(PRIVATE / ("app_state_dryrun.sqlite" if dry else "app_state.sqlite"))


def cmd_set_password(args):
    import keyring
    pw = getpass.getpass(f"Hasło (dla Gmaila: hasło do aplikacji) dla konta '{args.account}': ")
    keyring.set_password(KEYRING_SERVICE, args.account, pw)
    print("Zapisano w Menedżerze poświadczeń Windows.")


def cmd_init(args):
    from app.filter import AccountFilter
    cfg = load_config()
    acc = cfg.account(args.account)
    mb = open_mailbox(acc)
    try:
        AccountFilter(acc, mb, state_for(args.dry_run), args.dry_run, cfg).init(cfg.initial_history)
    finally:
        mb.close()


def cmd_run(args):
    from app.filter import AccountFilter
    cfg = load_config()
    log = logging.getLogger("phishing")
    filters = {}
    while True:
        for acc in cfg.accounts:
            try:
                if acc.name not in filters:
                    filters[acc.name] = AccountFilter(acc, open_mailbox(acc), state_for(args.dry_run), args.dry_run, cfg)
                n_new, n_fb = filters[acc.name].run_cycle(retrain_allowed=not args.no_retrain)
                if n_new or n_fb:
                    log.info(f"[{acc.name}] cykl: {n_new} nowych maili, {n_fb} oznaczeń")
            except Exception as e:  # spróbuj w następnym cyklu
                log.error(f"[{acc.name}] błąd: {e}")
                f = filters.pop(acc.name, None)
                if f:
                    f.mb.close()
        if args.once:
            break
        time.sleep(cfg.check_interval_seconds)


def cmd_retrain(args):
    from app.filter import AccountFilter
    cfg = load_config()
    acc = cfg.account(args.account)
    mb = open_mailbox(acc)
    try:
        AccountFilter(acc, mb, state_for(False), False, cfg).maybe_retrain(force=True)
    finally:
        mb.close()


def cmd_status(args):
    cfg = load_config()
    st = state_for(False)
    for acc in cfg.accounts:
        dec, fb = st.summary(acc.name)
        last = float(st.get(acc.name, "last_retrain", 0))
        print(f"{acc.name} ({acc.provider}): decyzje {dec or '-'}; oznaczenia {fb or '-'}; "
              f"ostatnie douczanie: {time.strftime('%Y-%m-%d %H:%M', time.localtime(last)) if last else 'nigdy'}")


def cmd_demo(args):
    """Pokaz na lokalnym folderze z mailami z CERT i SpamAssassin."""
    import json
    sys.path.insert(0, str(ROOT / "src"))
    from app.config import Account
    from app.filter import AccountFilter
    from app.mailbox import LocalMailbox
    from jsonl_to_csv import to_message
    log = logging.getLogger("phishing")
    root = Path(tempfile.mkdtemp(prefix="phishing_demo_"))
    try:
        mb = LocalMailbox(root)
        acc = Account(name="demo", provider="local", local_path=str(root))
        st = State(root / "state.sqlite")
        flt = AccountFilter(acc, mb, st, False, None)
        flt.init(0)
        cert = [json.loads(l) for l in (ROOT / "data/raw/cert_pl/cert_pl.jsonl").read_text(encoding="utf-8").splitlines()][:6]
        ham = sorted((ROOT / "data/raw/spamassassin/easy_ham").iterdir())[:6]
        inbox = mb._dir("INBOX")
        uid = 1
        for rec in cert:
            msg = to_message(rec)
            msg["Message-ID"] = f"<cert-{rec['id']}@demo.local>"
            (inbox / f"{uid}.eml").write_bytes(msg.as_bytes()); uid += 1
        for f in ham:
            (inbox / f"{uid}.eml").write_bytes(f.read_bytes()); uid += 1
        log.info(f"--- DEMO: {len(cert)} prawdziwych maili phishingowych (CERT) + {len(ham)} bezpiecznych w skrzynce ---")
        flt.process_new()
        log.info(f"--- w spamie: {len(mb.all_uids('Spam'))}, z ostrzeżeniem: {len(mb.warnings)}, "
                 f"w skrzynce: {len(mb.all_uids('INBOX'))} ---")
        ok_uids = [u for u in mb.all_uids("INBOX") if ("INBOX", u) not in mb.warnings]
        spam_uids = mb.all_uids("Spam")
        if spam_uids:
            log.info("--- użytkownik wyjmuje jeden mail ze spamu (symulacja 'To nie spam') ---")
            mb.move("Spam", spam_uids[0], "INBOX")
        if ok_uids:
            log.info("--- użytkownik przeciąga jeden mail do 'Phishing - zgłoś' ---")
            mb.move("INBOX", ok_uids[-1], acc.report_folder)
        flt.process_feedback()
        dec, fb = st.summary("demo")
        log.info(f"--- podsumowanie: decyzje {dec}, oznaczenia {fb} ---")
    finally:
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(paths.FEEDBACK / "demo", ignore_errors=True)  # demo nie zostawia oznaczeń
        (PRIVATE / "trusted_demo.json").unlink(missing_ok=True)


def cmd_gui(args):
    from app.gui import serve
    serve(open_browser=not args.no_browser)


def main():
    ap = argparse.ArgumentParser(prog="python -m app", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("set-password"); p.add_argument("account"); p.set_defaults(fn=cmd_set_password)
    p = sub.add_parser("init"); p.add_argument("account"); p.add_argument("--dry-run", action="store_true")
    p.set_defaults(fn=cmd_init)
    p = sub.add_parser("run"); p.add_argument("--once", action="store_true"); p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-retrain", action="store_true", help="nie douczaj automatycznie"); p.set_defaults(fn=cmd_run)
    p = sub.add_parser("retrain"); p.add_argument("account"); p.set_defaults(fn=cmd_retrain)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    sub.add_parser("demo").set_defaults(fn=cmd_demo)
    p = sub.add_parser("gui"); p.add_argument("--no-browser", action="store_true"); p.set_defaults(fn=cmd_gui)
    args = ap.parse_args()
    setup_logging()
    args.fn(args)


if __name__ == "__main__":
    main()
