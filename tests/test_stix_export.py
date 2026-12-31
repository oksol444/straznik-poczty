# IOC i STIX: co wolno wyeksportować, a co musi zostać (dane odbiorcy, prawdziwe domeny marek).

import base64
import json
from datetime import datetime, timezone

import pytest

stix2 = pytest.importorskip("stix2")

import ioc  # noqa: E402
import stix_export  # noqa: E402
from ioc import clean_url, defang, extract  # noqa: E402

VICTIM = "jan.kowalski@firma-ofiary.pl"
WHEN = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
BL = frozenset({"zly.top"})


def _get(result, kind):
    return {i.value: i for i in result.iocs if i.kind == kind}


def _mail(key="a", when=WHEN, **parsed):
    return stix_export.Mail(key, when, extract(parsed, blocklist=BL), "test")


@pytest.mark.parametrize("url", [
    f"https://zly.top/a?email={VICTIM}",
    f"https://zly.top/a#{VICTIM}",
    f"https://zly.top/a/{VICTIM}/x",
    "https://zly.top/a/jan.kowalski%40firma-ofiary.pl",
    "https://zly.top/a/" + base64.b64encode(VICTIM.encode()).decode(),
    "https://zly.top/a/" + VICTIM.encode().hex(),
    f"https://{VICTIM}@zly.top/a/",
    "https://zly.top/a/firma-ofiary.pl",
])
def test_recipient_never_leaves_in_url(url):
    cleaned, host, _ = clean_url(url, {VICTIM})
    assert host == "zly.top"
    assert cleaned in ("https://zly.top/a", "https://zly.top/a/")


def test_clean_url_edge_cases():
    assert clean_url("https://ZLY.top:8443/Login")[0] == "https://zly.top:8443/Login"
    assert clean_url("https://żółw.pl/")[1].startswith("xn--")
    assert clean_url("https://bank.pl@zly.top/x")[1] == "zly.top"
    assert clean_url('https://zly.top/zamówienie%20a.html>')[0] == "https://zly.top/zam%C3%B3wienie%20a.html"
    for bad in ("http://[zle", "http://zly.top:abc/", "http://<NAME>/", "javascript:alert(1)", "http://localhost/",
                "http://xn--odbiorca-20b.eu/"):
        assert clean_url(bad) is None


def test_official_domain_is_never_an_indicator():
    r = extract({"from": "mBank <info@mbank.pl>", "urls": "https://www.mbank.pl/pomoc https://zly.top/x"}, blocklist=BL)
    assert not any("mbank.pl" in i.value for i in r.iocs)
    assert "mbank" in r.brands


def test_confidence_reflects_evidence():
    r = extract({"urls": "https://zly.top/x https://pko-weryfikacja.top/y https://zwykla-firma.pl/z"}, blocklist=BL)
    d = _get(r, "domain")
    assert d["zly.top"].confidence == ioc.CERT_LISTED
    assert d["pko-weryfikacja.top"].confidence == ioc.IMPERSONATION
    assert d["zwykla-firma.pl"].confidence < stix_export.MIN_CONFIDENCE  # nie blokujemy przejętej firmy
    assert _get(r, "url")["https://zwykla-firma.pl/z"].confidence >= stix_export.MIN_CONFIDENCE


def test_home_page_is_only_observed():
    r = extract({"urls": "https://zwykla-firma.pl https://inna-firma.pl/?id=1"}, blocklist=BL)
    u = _get(r, "url")
    assert u["https://zwykla-firma.pl/"].confidence < stix_export.MIN_CONFIDENCE
    # po odcięciu parametrów wzorzec pasuje do całej witryny
    assert u["https://inna-firma.pl/"].confidence < stix_export.MIN_CONFIDENCE


@pytest.mark.parametrize("url", ["https://www.google.fr/x", "https://www.amazon.ca/x", "https://www.sec.gov/x",
                                 "https://www.iras.gov.sg/x", "https://www.logistics.dhl/x", "https://play.google.com/x"])
def test_real_sites_are_not_impersonation(url):
    assert extract({"urls": url}, blocklist=BL).iocs == []


def test_trimmed_link_does_not_block_whole_service():
    doc = "https://docs.google.com/drawings/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    assert set(_get(extract({"urls": doc + "/preview?u=1"}, blocklist=BL), "url")) == {doc + "/preview"}
    assert extract({"urls": "https://drive.google.com/uc?id=XYZ"}, blocklist=BL).iocs == []


def test_recipient_company_is_skipped():
    r = extract({"from": "kadry@firma-ofiary.pl", "to": VICTIM, "urls": "https://firma-ofiary.pl/x"}, blocklist=BL)
    assert r.iocs == []


def test_shared_service_gives_url_not_domain():
    r = extract({"urls": "https://docs.google.com/forms/d/abc https://bit.ly/abc https://bit.ly/?x=1"}, blocklist=BL)
    assert not _get(r, "domain")
    assert set(_get(r, "url")) == {"https://docs.google.com/forms/d/abc", "https://bit.ly/abc"}


def test_ip_hosts():
    r = extract({"urls": "http://8.8.8.8/a http://192.168.1.1/b"}, blocklist=BL)
    assert set(_get(r, "ip")) == {"8.8.8.8"}


def test_senders():
    r = extract({"from": "X <oszust@gmail.com>", "reply_to": "y@sent-via.netsuite.com", "to": VICTIM}, blocklist=BL)
    assert set(_get(r, "email")) == {"oszust@gmail.com"}
    assert not _get(r, "domain")


def test_own_address_and_domain_are_skipped():
    r = extract({"from": VICTIM, "reply_to": "kadry@moja.pl", "to": VICTIM, "urls": "https://intranet.moja.pl/x"},
                own_domains=["moja.pl"], blocklist=BL)
    assert r.iocs == []
    assert VICTIM not in str(r.skipped)


def test_embedded_newsletter_is_not_an_indicator():
    r = extract({"urls": "https://news-flash.o2online.de https://zly.top/x"}, blocklist=BL)
    assert not any("o2online" in i.value for i in r.iocs)
    assert ("news-flash.o2online.de", "znany legalny serwis") in r.skipped
    # wpis na liście CERT jest ważniejszy
    assert extract({"urls": "https://o2online.de/x"}, blocklist=frozenset({"o2online.de"})).iocs


@pytest.mark.parametrize("text,brand", [
    ("lNG Bank | Moje lNG", "ing"), ("lNGBANK", "ing"), ("N\u0435tflix", "netflix"), ("Bnp Paribas Bank", "bnp_paribas"),
    ("A\u00adllegro", "allegro")])
def test_disguised_brand_is_recognised(text, brand):
    assert brand in ioc.brands_in(text)


def test_ordinary_words_are_not_brands():
    assert ioc.brands_in("landing page, lista zadań, marketing") == set()


def test_model_features_do_not_use_export_brands():
    import features
    assert "bnp_paribas" not in features.BRANDS


def test_forwarding_alias_hides_recipient():
    r = extract({"from": "sklep_at_zly.top_jan@duck.com", "to": "jan@duck.com"}, blocklist=BL)
    assert r.iocs == []


def test_defang():
    assert defang("https://zly.top/a") == "hxxps://zly[.]top/a"


def test_bundle_is_valid_and_ids_are_stable():
    def ids():
        b = stix_export.build_bundle([_mail(urls="https://zly.top/x?a=1", **{"from": "a@zly.top"})])
        return b, {o.id for o in b.objects}
    (b, first), (_, second) = ids(), ids()
    assert first == second
    parsed = stix2.parse(stix_export.to_json(b), allow_custom=False)
    refs = {o.id for o in parsed.objects}
    for o in parsed.objects:
        for r in list(o.get("object_refs", [])) + [o[k] for k in ("source_ref", "target_ref", "created_by_ref") if k in o]:
            assert r in refs


def test_trimmed_url_matches_original():
    import re
    i = _get(extract({"urls": "https://zly.top/o'x.php?id=7"}, blocklist=BL), "url")
    (value, found), = i.items()
    p = stix_export.pattern(found)
    stix2.Indicator(pattern=p, pattern_type="stix", valid_from=WHEN)  # składnia wzorca
    regex = p[len("[url:value MATCHES '"):-2].replace("\\'", "'").replace("\\\\", "\\")
    assert re.search(regex, "https://zly.top/o'x.php?id=7")
    assert not re.search(regex, "https://zlyxtop/o'x.php?id=7")


def test_same_indicator_from_two_mails_is_merged():
    later = datetime(2026, 12, 5, tzinfo=timezone.utc)
    b = stix_export.build_bundle([_mail("a", later, urls="https://zly.top/x"), _mail("b", WHEN, urls="https://zly.top/x")])
    inds = [o for o in b.objects if o.type == "indicator"]
    assert len(inds) == 2  # adres i domena
    assert all(o.valid_from == WHEN for o in inds)
    assert sum(o.type == "report" for o in b.objects) == 2


def test_nothing_to_export():
    assert stix_export.build_bundle([_mail(**{"from": "info@mbank.pl"})]) is None


def test_future_date_is_clamped():
    assert stix_export.mail_time({"date": "Fri, 01 Jan 2100 00:00:00 +0000"}, 0) <= datetime.now(timezone.utc)
    assert stix_export.mail_time({"date": "bzdura"}, 1_700_000_000).year == 2023


EML = (f"From: Bank <a@zly.top>\r\nTo: {VICTIM}\r\nSubject: Tajny temat Jan Kowalski\r\n"
       "Date: Tue, 01 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
       'Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'
       f"Kliknij https://zly.top/x?u={VICTIM}\r\n--b\r\nContent-Type: application/octet-stream\r\n"
       'Content-Disposition: attachment; filename="Jan_Kowalski.exe"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
       "dGVzdAdGVzdAdGVzdAdGVzdAdGVzdAdGVzdAdGVzdAdGVzdA\r\n--b--\r\n").encode()


@pytest.fixture
def eml(tmp_path, monkeypatch):
    monkeypatch.setattr(stix_export, "private_identity", lambda: ([], []))
    f = tmp_path / "mail.eml"
    f.write_bytes(EML)
    return f, tmp_path / "out.json"


def test_cli_exports_without_recipient_data(eml):
    f, out = eml
    assert stix_export.main(["--confirmed", str(f), "-o", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "owalski" not in text and "firma-ofiary" not in text and "Tajny" not in text
    data = json.loads(text)
    assert {o["external_references"][0]["external_id"] for o in data["objects"]
            if o["type"] == "attack-pattern"} == {"T1566.001", "T1566.002"}
    assert any(o["type"] == "file" for o in data["objects"])


def test_hidden_recipient_is_read_from_delivery_header(eml):
    f, out = eml
    hidden = EML.replace(f"To: {VICTIM}".encode(), b"To: undisclosed-recipients:;\r\nDelivered-To: jan@poczta.firma-ofiary.pl")
    f.write_bytes(hidden.replace(f"x?u={VICTIM}".encode(), b"x/firma-ofiary.pl"))
    assert stix_export.main(["--confirmed", str(f), "-o", str(out)]) == 0
    assert "firma-ofiary" not in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("action,flags,code", [
    ("spam", [], 0), ("warning", [], 1), ("warning", ["--include-warning"], 0), ("ok", ["--include-warning"], 1)])
def test_model_decision_gates_export(eml, monkeypatch, action, flags, code):
    from decision import Decision
    f, out = eml
    monkeypatch.setattr(stix_export, "_decisions", lambda datas, account: [Decision(action, 0.9, 0.9)])
    assert stix_export.main([str(f), "-o", str(out), *flags]) == code
    assert out.exists() == (code == 0)
