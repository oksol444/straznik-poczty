# Zaufani nadawcy: warunki uwierzytelnienia, silne sygnały, czas historii i zapis pliku.

import json
import time
from collections import Counter

import pandas as pd
import pytest

from scoring import final_scores, strong_signals
from trusted_senders import DAY, TrustedSenders

ADDR, DOM = "faktury@sklep.pl", "sklep.pl"


def row(**kw):
    base = {"from_address": ADDR, "from_domain": DOM, "from_name": "Sklep", "subject": "Faktura",
            "auth_spf": "pass", "auth_dkim": "pass", "auth_dmarc": "", "auth_dkim_domain": DOM,
            "reply_to_address": "", "url_domains": "sklep.pl", "urls": "https://sklep.pl/f",
            "attachment_names": ""}
    base.update(kw)
    return base


def known_sender(**kw):
    old = time.time() - 30 * DAY
    t = TrustedSenders(Counter({ADDR: 5}), Counter({DOM: 5}),
                       seen={ADDR: [old, time.time()], DOM: [old, time.time()]}, **kw)
    return t


def test_aligned_dkim_is_trusted():
    assert known_sender().is_trusted(row())
    assert known_sender().is_trusted(row(auth_dkim_domain="mail.sklep.pl"))  # subdomena


def test_misaligned_dkim_is_not_trusted():
    assert not known_sender().is_trusted(row(auth_dkim_domain="mailer-obcy.top"))


def test_spf_alone_is_not_enough():
    assert not known_sender().is_trusted(row(auth_dkim="", auth_dkim_domain=""))


def test_dmarc_pass_is_enough():
    assert known_sender().is_trusted(row(auth_dkim="", auth_spf="", auth_dmarc="pass"))


@pytest.mark.parametrize("change", [
    {"attachment_names": "faktura.pdf.exe"},
    {"reply_to_address": "zwroty@inna-firma.top"},
    {"from_name": "PKO Bank Polski"},
    {"url_domains": "pko-weryfikacja.top", "urls": "https://pko-weryfikacja.top/x"},
])
def test_strong_signal_cancels_trust(change):
    r = row(**change)
    assert strong_signals(r)
    t = known_sender()
    assert t.is_known(r) and not t.is_trusted(r)


def test_strong_signal_lets_trusted_sender_reach_spam():
    rows = pd.DataFrame([row(), row(attachment_names="faktura.pdf.exe")])
    plain = final_scores([0.9, 0.9], rows, use_blocklist=False)
    trusted = final_scores([0.9, 0.9], rows, use_blocklist=False, trusted=known_sender())
    assert trusted[0] < plain[0]
    assert trusted[1] == pytest.approx(plain[1])


def test_new_link_domain_cancels_trust():
    t = known_sender(links={ADDR: ["sklep.pl", "cdn.sklep-media.pl"]})
    assert t.is_trusted(row(url_domains="img.cdn.sklep-media.pl"))
    assert not t.is_trusted(row(url_domains="logowanie-sklep.top"))
    # nadawca bez zapisanych linków (starszy plik) - bez tej kontroli
    assert known_sender().is_trusted(row(url_domains="logowanie-sklep.top"))


def test_history_needs_time_span():
    now = time.time()
    fresh = pd.DataFrame([{**row(), "received_ts": str(now - i * 60)} for i in range(5)])
    old = pd.DataFrame([{**row(), "received_ts": str(now - i * 10 * DAY)} for i in range(5)])
    assert not TrustedSenders.from_history(fresh).is_trusted(row())
    assert TrustedSenders.from_history(old).is_trusted(row())


def test_history_skips_mails_scored_as_warning():
    now = time.time()
    rows = pd.DataFrame([{**row(), "received_ts": str(now - i * 10 * DAY)} for i in range(5)])
    t = TrustedSenders.from_history(rows, scores=[0.9] * 5, warning=0.5)
    assert t.addresses[ADDR] == 0 and not t.is_trusted(row())
    with pytest.raises(ValueError):
        TrustedSenders.from_history(rows, scores=[0.1] * 5)


def test_relay_service_never_trusted():
    a = "drive-shares-noreply@google.com"
    t = TrustedSenders(Counter({a: 50}), Counter(), seen={a: [0, time.time()]})
    assert not t.is_trusted(row(from_address=a, from_domain="google.com", auth_dmarc="pass"))


def test_save_is_atomic_and_roundtrips(tmp_path):
    f = tmp_path / "trusted.json"
    t = known_sender(links={ADDR: ["sklep.pl"]})
    t.allow("ja@firma.pl")
    t.save(f)
    assert not list(tmp_path.glob("*.tmp"))
    back = TrustedSenders.load(f)
    assert back.addresses == t.addresses and back.links == t.links and "ja@firma.pl" in back.allowed


def test_legacy_file_keeps_trust(tmp_path):
    f = tmp_path / "trusted.json"
    f.write_text(json.dumps({"addresses": {ADDR: 5}, "domains": {DOM: 5}, "blocked": []}), encoding="utf-8")
    assert TrustedSenders.load(f).is_trusted(row())


def test_corrupt_file_is_backed_up(tmp_path):
    f = tmp_path / "trusted.json"
    f.write_text('{"addresses": {', encoding="utf-8")
    t = TrustedSenders.load(f)
    assert not t.addresses and not f.exists()
    assert len(list(tmp_path.glob("trusted.json.corrupt-*"))) == 1
    t.save(f)
    assert TrustedSenders.load(f).addresses == Counter()
