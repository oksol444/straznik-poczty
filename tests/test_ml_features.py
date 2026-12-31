# Cechy v2, progi wg fałszywych alarmów i kontrola jakości douczania.

import numpy as np
import pandas as pd

from decision import validate_thresholds
from features import base_domain, meta_tokens, numeric_v2, reply_domain_differs
from train_baseline import build_model, prepare_frame
from tune import choose_thresholds, fpr_threshold


def test_meta_tokens_drop_source_artifacts():
    meta = "from:none url:bit.ly url:<ORG_DOMAIN> att:pdf att:jpg from:<FREEMAIL>"
    assert meta_tokens(meta, "all") == ["url:bit.ly", "from:<freemail>"]
    assert meta_tokens(meta, "none") == ["from:<freemail>"]
    assert meta_tokens(meta, "multi_source", allowed={"from:<freemail>"}) == ["from:<freemail>"]


def test_reply_to_counts_only_other_domain():
    assert base_domain("news.mail.allegro.pl") == "allegro.pl"
    assert base_domain("x.firma.com.pl") == "firma.com.pl"
    assert reply_domain_differs("allegro.pl", "bounce+1@mail.allegro.pl") == 0.0
    assert reply_domain_differs("pkobp.pl", "oszust@evil.top") == 1.0
    assert reply_domain_differs("pkobp.pl", "") == 0.0


def test_url_buckets():
    X = pd.DataFrame({"num_urls": [0, 2, 7, 40], "from_domain": [""] * 4, "reply_to_address": [""] * 4})
    out = numeric_v2(X)
    assert out.shape == (4, 4)
    assert out[:, 1:].tolist() == [[0, 0, 0], [1, 0, 0], [0, 1, 0], [0, 0, 1]]


def test_fpr_threshold_limits_ham_flagged():
    rng = np.random.RandomState(0)
    y = np.r_[np.zeros(1000), np.ones(1000)]
    s = np.r_[rng.beta(2, 5, 1000), rng.beta(5, 2, 1000)]
    for fpr in (0.002, 0.02, 0.03):
        t, _, rec, flagged = fpr_threshold(y, s, fpr)
        assert flagged <= fpr + 1e-9
        assert (s[y == 0] >= t).mean() <= fpr + 1e-9
        assert 0 < rec <= 1
    ch = choose_thresholds(y, s, "fpr", spam_fpr=0.002, warning_fpr=0.03)
    t = validate_thresholds(ch["thresholds"])
    assert t["warning"] <= t["spam"] < 1
    assert ch["info"]["method"] == "fpr" and ch["info"]["spam"]["max_ham_fpr"] == 0.002


def test_fpr_threshold_uses_weights():
    y = np.array([0, 0, 0, 0, 1])
    s = np.array([0.1, 0.2, 0.3, 0.9, 0.95])
    # mail 0.9 z małą wagą: można go "przepuścić" przy 10% fałszywych alarmów
    t, *_ = fpr_threshold(y, s, 0.1, weights=np.array([1, 1, 1, 0.1, 1]))
    assert t <= 0.9
    t2, *_ = fpr_threshold(y, s, 0.1)
    assert t2 > 0.9


def _frame(n=40):
    rng = np.random.RandomState(1)
    rows = []
    for i in range(n):
        phish = i % 2
        rows.append({"id": f"src{i % 3}/{i}", "label": "phishing" if phish else "ham", "is_phishing": str(phish),
                     "language": "pl", "from_address": "a@bank-weryfikacja.top" if phish else "b@sklep.pl",
                     "from_domain": "bank-weryfikacja.top" if phish else "sklep.pl",
                     "reply_to_address": "x@evil.top" if phish else "", "reply_to_differs": str(phish),
                     "subject": "Pilne: zaloguj się" if phish else "Newsletter tygodnia",
                     "body": ("Twoje konto zablokowane, kliknij link i podaj hasło " if phish
                              else "Zapraszamy do lektury nowości w sklepie ") * 3 + str(rng.randint(1000)),
                     "num_urls": str(rng.randint(0, 5)), "urls": "", "url_domains": "",
                     "attachment_names": "plik.pdf" if i % 5 == 0 else "", "from_name": "",
                     "auth_spf": "", "auth_dkim": "", "auth_dmarc": ""})
    return prepare_frame(pd.DataFrame(rows).astype(str))


def test_build_model_v2_trains_and_predicts():
    df = _frame()
    p = {"features_version": 2, "meta_domains": "multi_source", "embedding_model": None, "min_df": 1}
    m = build_model(p).fit(df, df.y, clf__sample_weight=np.ones(len(df)))
    proba = m.predict_proba(df)[:, 1]
    assert proba.shape == (len(df),)
    names = m.named_steps["features"].get_feature_names_out()
    assert not any("att:" in n or "from:none" in n for n in names)
    # stare modele (v1) nadal się budują
    m1 = build_model({"embedding_model": None, "min_df": 1}).fit(df, df.y)
    assert m1.predict_proba(df).shape == (len(df), 2)


def test_quality_gate_ignores_single_flip():
    from desktop.learning import quality_gate
    g = {"ham_spam_max_increase": 0.5, "phish_spam_max_decrease": 2.0, "cert_ok_max_increase": 3.4,
         "ham_warning_max_increase": 1.0}
    n = 230
    base = {"ham_spam": np.zeros(n, bool), "ham_warning": np.zeros(n, bool), "phish_spam": np.ones(300, bool), "cert_ok": np.zeros(30, bool)}
    one = {k: v.copy() for k, v in base.items()}
    one["ham_spam"][0] = True
    one["cert_ok"][0] = True
    one["phish_spam"][0] = False
    assert quality_gate(base, one, g) == []
    bad = {k: v.copy() for k, v in base.items()}
    bad["ham_spam"][:6] = True
    bad["phish_spam"][:20] = False
    problems = quality_gate(base, bad, g)
    assert len(problems) == 2
