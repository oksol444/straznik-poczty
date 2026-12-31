# Maile zbudowane tak, żeby zatrzymać filtr albo ukryć przed nim nadawcę i linki.

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scoring
from clean_dataset import OUTPUT_FIELDS, make_anonymizer, split_address
from email_features import html_to_text, message_from_bytes, parse_message, url_host, web_url
from prepare import prepare_emails
from trusted_senders import _auth_ok

HEAD = "From: A <a@firma.pl>\r\nTo: b@c.pl\r\nSubject: x\r\n"


def eml(body="Treść.", head="", ctype="text/plain; charset=utf-8"):
    return f"{HEAD}{head}Content-Type: {ctype}\r\n\r\n{body}".encode()


@pytest.mark.parametrize("data", [
    eml("a" * 60_000), eml("a." * 30_000), eml("https://h.pl/" + "a" * 60_000),
    eml(head="Authentication-Results: mx; spf=pass " + "\r\n ".join(["(" * 900] * 30 + [")" * 900] * 30) + "\r\n"),
    b"From: " + b"\r\n ".join([b"a " * 400] * 125) + b"<a@firma.pl>\r\n\r\nx",
], ids=["bez spacji", "kropki", "adres", "komentarze", "nadawca"])
def test_analysis_time_is_bounded(data):
    start = time.perf_counter()
    prepare_emails([data])
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize("url", [
    "https://zly.top?@bank.pl/", "https://zly.top#@bank.pl/", "https://zly.top\\@bank.pl/", "https:\\\\zly.top/x",
    "https:zly.top/x", "//zly.top/x", " https://zly\n.top/x", "https://ZLY.top:443/x", "https://bank.pl@zly.top/",
    "https://zly\u3002top/", "https://" + "a" * 5000 + "@zly.top/"])
def test_host_is_read_like_in_browser(url):
    assert url_host(web_url(url)) == "zly.top"


def test_other_addresses():
    assert web_url("mailto:a@b.pl") == web_url("#kotwica") == ""
    assert url_host(web_url("http://0x7f000001/")) == "127.0.0.1"


@pytest.mark.parametrize("html", ["<area href='https://zly.top/'>", "<form action='https://zly.top/'>",
                                  "<base href='https://zly.top/'><a href='x'>k</a>"])
def test_links_outside_anchor(html):
    p = parse_message(message_from_bytes(eml(html, ctype="text/html")))
    assert p["url_domains"] == "zly.top"


def test_text_after_last_tag_is_kept():
    assert "Zaloguj" in html_to_text("<p>Zaloguj się&x")[0]


def test_named_text_part_is_read():
    p = parse_message(message_from_bytes(eml("<p>Zaloguj się</p>", ctype='text/html; name="w.txt"')))
    assert "Zaloguj" in p["body"] and p["attachment_names"] == "w.txt"


@pytest.mark.parametrize("header,address", [
    ('"biuro@bank.pl" <x@zly.top>', "x@zly.top"), ('"B <biuro@bank.pl>" <x@zly.top>', "x@zly.top"),
    ("biuro@bank.pl <x@zly.top>", "x@zly.top"), ("Kowalski, Jan <jan@firma.pl>", "jan@firma.pl"),
    ("a@firma.pl", "a@firma.pl"), ("bez adresu", "")])
def test_sender_is_not_taken_from_display_name(header, address):
    assert split_address(header) == address


def test_dmarc_must_match_sender():
    row = {"from_domain": "bank.pl", "auth_dmarc": "pass"}
    assert _auth_ok({**row, "auth_dmarc_domain": "bank.pl"})
    assert not _auth_ok({**row, "auth_dmarc_domain": "zly.top"})


def test_blocklist_sees_names_hidden_by_anonymization(monkeypatch):
    monkeypatch.setattr(scoring, "load_blocklist", lambda *a: frozenset({"zly.top"}))
    row = prepare_emails([eml("https://jose.zly.top/x")]).iloc[0]
    assert row["url_domains"].startswith("<") and scoring.reasons(row)


def test_generic_mailbox_name_is_not_masked():
    anon = make_anonymizer(set(), {"addresses": ["biuro@moja.pl"], "names": ["biuro"], "org_domains": [], "org_names": []})
    assert anon("Nasze biuro, biuro@inna.pl", "app") == "Nasze biuro, biuro@inna.pl"
    assert "<NAME>" in anon("biuro@moja.pl", "app")


def test_brand_with_foreign_letters():
    from features import _brands_in
    assert _brands_in("N\u0435tflix") == ["netflix"]
    assert scoring._lookalike(["xn--mbnk-63d.pl"]) and not scoring._lookalike(["www.google.fr"])


def test_dataset_keeps_columns_for_trust():
    assert {"auth_dkim_domain", "auth_dmarc_domain", "received_ts"} <= set(OUTPUT_FIELDS)


def test_config_rejects_same_folders_and_short_interval(tmp_path):
    from app.config import MIN_INTERVAL, load_config, save_config
    acc = {"name": "a", "provider": "custom", "inbox": "INBOX", "report_folder": "inbox"}
    with pytest.raises(ValueError):
        save_config({}, [acc], tmp_path / "c.toml")
    save_config({"check_interval_seconds": 0}, [{**acc, "report_folder": "X", "owner": 'Jan "J"\n\\'}], tmp_path / "c.toml")
    cfg = load_config(tmp_path / "c.toml")
    assert cfg.check_interval_seconds == MIN_INTERVAL and cfg.accounts[0].owner == 'Jan "J"\n\\'
