# Kampanie: co łączy maile, a co nie może ich połączyć.

from datetime import datetime, timedelta, timezone

import pytest

stix2 = pytest.importorskip("stix2")

import campaigns  # noqa: E402
import stix_export  # noqa: E402
from ioc import extract  # noqa: E402

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
A = ("Szanowny kliencie, twoja paczka oczekuje na dopłatę. Prosimy uregulować należność w ciągu dwóch dni, "
     "inaczej przesyłka wróci do nadawcy. Dziękujemy za skorzystanie z naszych usług kurierskich.")
B = ("Zarząd spółki zaprasza na coroczne spotkanie inwestorów, podczas którego omówimy wyniki finansowe, plany "
     "rozwoju oraz nowe możliwości współpracy handlowej w regionie Europy Środkowej.")


def mail(key, day=0, text="", victims=(), files=(), **parsed):
    r = extract(parsed, files, blocklist=frozenset())
    return stix_export.Mail(key, T0 + timedelta(days=day), r, "test", "", campaigns.normalize_text(text), frozenset(victims))


def keys(mails):
    return [{m.key for m in c.mails} for c in campaigns.group(mails)]


@pytest.mark.parametrize("a,b", [
    ({"urls": "https://evil-a.top/kit/login.php"}, {"urls": "https://evil-a.top/kit/login.php"}),
    ({"from": "x@evil-a.top"}, {"reply_to": "x@evil-a.top"}),
    ({"files": [("f.exe", "a" * 64)]}, {"files": [("g.exe", "a" * 64)]}),
    ({"text": A + " Kwota 12,50"}, {"text": A + " Kwota 99,10"}),
])
def test_one_strong_feature_links(a, b):
    assert keys([mail("1", **a), mail("2", 1, **b)]) == [{"1", "2"}]


@pytest.mark.parametrize("a,b", [
    ({"from": "a@isp.example.net"}, {"from": "b@isp.example.net"}),              # wspólny dostawca
    ({"subject": "Netflix"}, {"subject": "Netflix"}),                            # sama marka
    ({"urls": "https://evil-a.top/1"}, {"urls": "https://evil-a.top/2"}),        # sama domena
    ({"urls": "https://bit.ly/1", "subject": "Netflix"}, {"urls": "https://bit.ly/2", "subject": "x"}),
    ({"text": A}, {"text": B}),
    ({"text": "Kliknij tutaj"}, {"text": "Kliknij tutaj"}),                      # za krótka treść
])
def test_weak_feature_alone_does_not_link(a, b):
    assert keys([mail("1", **a), mail("2", 1, **b)]) == []


def test_two_weak_features_link():
    assert keys([mail("1", urls="https://evil-a.top/1", subject="Netflix"),
                 mail("2", 1, urls="https://evil-a.top/2", subject="Netflix")]) == [{"1", "2"}]


def test_spoofed_recipient_domain_does_not_link():
    ms = [mail(str(n), n, victims=["uczelnia.edu.pl"], **{"from": "it@uczelnia.edu.pl"},
               urls="https://uczelnia.edu.pl/poczta/x") for n in range(3)]
    assert keys(ms) == []


def test_window_and_chaining():
    far = [mail("1", 0, urls="https://evil-a.top/k/x"), mail("2", 200, urls="https://evil-a.top/k/x")]
    assert keys(far) == []
    assert keys(far + [mail("3", 85, urls="https://evil-a.top/k/x"),
                       mail("4", 150, urls="https://evil-a.top/k/x")]) == [{"1", "2", "3", "4"}]


def test_mail_without_date_links_but_does_not_set_period():
    ms = [mail("1", 0, urls="https://evil-a.top/k/x"), mail("2", -400, urls="https://evil-a.top/k/x")]
    ms[1].dated = False
    c, = campaigns.group(ms)
    assert c.first == c.last == T0 and c.key == "1" and "bez daty: 1" in c.period
    ms[0].dated = False
    c, = campaigns.group(ms)
    camp, = [o for o in stix_export.build_bundle(ms, campaigns=[c]).objects if o.type == "campaign"]
    assert "first_seen" not in camp and "bez daty" in c.name


def test_order_does_not_matter_and_key_is_stable():
    ms = [mail(str(n), n, urls="https://evil-a.top/k/x") for n in range(4)]
    a, b = campaigns.group(ms), campaigns.group(ms[::-1])
    assert keys(ms) == keys(ms[::-1])
    assert a[0].key == b[0].key == campaigns.group(ms[:2])[0].key == "0"


def test_empty_and_single():
    assert campaigns.group([]) == [] and campaigns.group([mail("1", text=A)]) == []


def test_stix_and_report_contain_campaign_but_no_text():
    ms = [mail(str(n), n, text=A, subject="Netflix TAJNE", urls="https://evil-a.top/k/x") for n in range(2)]
    found = campaigns.group(ms)
    out = stix_export.to_json(stix_export.build_bundle(ms, campaigns=found))
    objs = stix2.parse(out, allow_custom=False).objects
    camp, = [o for o in objs if o.type == "campaign"]
    rel = {(o.relationship_type, o.source_ref.split("--")[0], o.target_ref) for o in objs if o.type == "relationship"}
    assert ("indicates", "indicator", camp.id) in rel
    assert all(camp.id in o.object_refs for o in objs if o.type == "report")
    md = campaigns.markdown(found, 2, "amber")
    assert "evil-a[.]top" in md and "evil-a.top" not in md
    assert not any(w in s.lower() for w in ("tajne", "paczka oczekuje") for s in (out, md))
