# Wyniki SPF/DKIM/DMARC czytamy tylko z nagłówka serwera odbiorcy.

from email_features import auth_results, message_from_bytes, parse_message


def _msg(headers: str, body: str = "Treść maila.") -> object:
    return message_from_bytes((headers.strip() + "\r\n\r\n" + body).replace("\n", "\r\n").encode())


def test_spoofed_x_spam_status_is_ignored():
    m = _msg("""
X-Spam-Status: No, score=-5 tests=SPF_PASS,DKIM_VALID,DKIM_PASS,DMARC_PASS
From: Bank <info@bank.pl>
Subject: Test
""")
    p = parse_message(m)
    assert p["spf"] == p["dkim"] == p["dmarc"] == ""
    assert p["spam_score"] == "-5"


def test_only_topmost_authentication_results_counts():
    # niższy nagłówek dopisał nadawca
    m = _msg("""
Authentication-Results: mx.odbiorca.pl; spf=fail smtp.mailfrom=zly.top; dkim=none
Authentication-Results: mx.odbiorca.pl; spf=pass; dkim=pass header.d=bank.pl; dmarc=pass
From: Bank <info@bank.pl>
""")
    a = auth_results(m)
    assert a["spf"] == "fail" and a["dkim"] == "none"
    assert "dmarc" not in a and a["dkim_domain"] == ""


def test_dkim_domain_and_dmarc_extracted():
    m = _msg("""
Authentication-Results: mx.google.com; dkim=fail header.d=inna.pl;
 dkim=pass (podpis OK) header.i=@news.sklep.pl header.s=s1;
 spf=pass (google.com: domain of x) smtp.mailfrom=sklep.pl;
 dmarc=pass (p=REJECT) header.from=sklep.pl
From: Sklep <news@sklep.pl>
""")
    a = auth_results(m)
    assert a == {"spf": "pass", "dmarc": "pass", "dkim": "pass", "dkim_domain": "news.sklep.pl",
                 "dmarc_domain": "sklep.pl"}


def test_received_timestamp_from_topmost_header():
    m = _msg("""
Received: from mx by odbiorca.pl; Tue, 1 Dec 2026 10:00:00 +0000
Received: from nadawca; Mon, 1 Jan 2001 10:00:00 +0000
From: a@b.pl
""")
    assert parse_message(m)["received_ts"] == "1796119200"
