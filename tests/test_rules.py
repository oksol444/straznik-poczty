import pytest

from attachment_rules import apply_rules, attachment_risk
from scoring import blocklisted


@pytest.mark.parametrize("names, level", [
    ("", "none"),
    ("umowa.pdf; zdjecie.jpg; raport.docx; paczka.zip", "none"),
    ("faktura.exe", "high"),
    ("FAKTURA.PDF.EXE", "high"),        # podwójne rozszerzenie, wielkie litery
    ("dokument.pdf.scr", "high"),
    ("logowanie.html", "high"),
    ("archiwum.r01", "high"),           # część archiwum RAR
    ("dane.rar", "medium"),
    ("arkusz.xlsm", "medium"),          # dokument z makrami
    ("dane.rar; skrypt.js", "high"),    # liczy się najgroźniejszy plik
])
def test_attachment_risk_level(names, level):
    assert attachment_risk(names)[0] == level


def test_risky_attachment_reports_reason():
    level, reasons = attachment_risk("faktura.pdf.exe")
    assert level == "high"
    assert reasons and "faktura.pdf.exe" in reasons[0]


def test_rules_combine_with_model_as_noisy_or():
    # wynik = 1 - (1 - model) * (1 - waga); domyślne wagi: high 0,8, medium 0,25
    out = apply_rules([0.5, 0.5, 0.5], ["", "faktura.exe", "dane.rar"])
    assert out[0] == pytest.approx(0.5)
    assert out[1] == pytest.approx(0.9)
    assert out[2] == pytest.approx(0.625)


def test_dangerous_attachment_never_scores_below_its_weight():
    assert apply_rules([0.0], ["faktura.exe"])[0] == pytest.approx(0.8)


def test_blocklist_matches_domain_and_subdomains_only():
    bl = frozenset({"zly-bank.top"})
    assert blocklisted(["zly-bank.top", "login.zly-bank.top"], bl) == ["zly-bank.top", "login.zly-bank.top"]
    assert blocklisted(["dobry-bank.pl", "zly-bank.top.pl", ""], bl) == []
