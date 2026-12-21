"""Funkcje używane w zapisanym modelu (pipeline scikit-learn): cechy dodatkowe i embeddingi.

Muszą być w osobnym module, bo pickle zapisuje odwołanie "moduł.funkcja".
"""

import re

import numpy as np

ENGINEERED_COLUMNS = ["from_name", "from_domain", "subject", "urls", "url_domains"]


def numeric(X):
    X = np.asarray(X, dtype=float)
    return np.column_stack([X[:, 0], np.log1p(X[:, 1])])


def numeric_names(transformer, input_features):
    return np.array(["reply_to_differs", "log_num_urls"])


# marka: (wzorzec nazwy, fragment domeny podróbek, oficjalne domeny)
# krótkie nazwy (ING, PKO, DPD) z rozróżnianiem wielkości liter
BRANDS = {
    "pko": (r"\bPKO\b|\biPKO\b|\bIKO\b", "pko", ["pkobp.pl", "ipko.pl", "pkobp.com", "pkobp"]),
    "mbank": (r"(?i)\bmbank\b", "mbank", ["mbank.pl", "mbank.com"]),
    "santander": (r"(?i)\bsantander\b", "santander", ["santander.pl", "santander.com", "santanderconsumer.pl"]),
    "ing": (r"\bING\b", "ing-", ["ing.pl", "ing.com", "ingbank.pl"]),
    "pekao": (r"(?i)\bpekao\b|\bPeoPay\b", "pekao", ["pekao.com.pl", "pekao.pl"]),
    "millennium": (r"(?i)\bmillennium\b", "millennium", ["bankmillennium.pl", "millennium.pl"]),
    "alior": (r"(?i)\balior\b", "alior", ["aliorbank.pl", "alior.pl"]),
    "credit_agricole": (r"(?i)cr[ée]dit\s*agricole", "agricole", ["credit-agricole.pl", "ca-pl.com"]),
    "inteligo": (r"(?i)\binteligo\b", "inteligo", ["inteligo.pl"]),
    "revolut": (r"(?i)\brevolut\b", "revolut", ["revolut.com", "revolut.me"]),
    "blik": (r"\bBLIK\b", "blik", ["blik.com"]),
    "inpost": (r"(?i)\binpost\b|\bpaczkomat", "inpost", ["inpost.pl", "inpost.eu", "paczkomaty.pl", "inpost.co.uk"]),
    "poczta_polska": (r"(?i)poczta\s+polska|\bpocztex\b|\benvelo\b", "poczta-polska", ["poczta-polska.pl", "pocztex.pl", "envelo.pl"]),
    "dpd": (r"\bDPD\b", "dpd", ["dpd.com.pl", "dpd.com", "dpd.pl"]),
    "dhl": (r"\bDHL\b", "dhl", ["dhl.com", "dhl.pl", "dhlparcel.pl", "dhl.de"]),
    "gls": (r"\bGLS\b", "gls", ["gls-poland.com", "gls-group.eu", "gls-group.com"]),
    "ups": (r"\bUPS\b", "ups", ["ups.com"]),
    "fedex": (r"(?i)\bfedex\b", "fedex", ["fedex.com"]),
    "allegro": (r"(?i)\ballegro\b", "allegro", ["allegro.pl", "allegromail.pl", "allegro.com", "allegrogroup.com"]),
    "olx": (r"\bOLX\b", "olx", ["olx.pl", "olx.com"]),
    "vinted": (r"(?i)\bvinted\b", "vinted", ["vinted.pl", "vinted.com", "vinted.net"]),
    "gov": (r"(?i)\bgov\.pl\b|e-?urz[ąa]d|urz[ąa]d skarbowy|\bKAS\b|krajowa administracja skarbowa"
            r"|ministerstw|\bmObywatel\b|\bePUAP\b|profil zaufany", "gov", ["gov.pl"]),
    "zus": (r"\bZUS\b|(?i:zak[łl]ad ubezpiecze[ńn])", "zus", ["zus.pl"]),
    "nfz": (r"\bNFZ\b|(?i:narodowy fundusz zdrowia)", "nfz", ["nfz.gov.pl", "gov.pl"]),
    "pge": (r"\bPGE\b|(?i:polska grupa energetyczna)", "pge", ["gkpge.pl", "pge.pl", "pge-obrot.pl", "pgeobrot.pl"]),
    "tauron": (r"(?i)\btauron\b", "tauron", ["tauron.pl", "tauron-dystrybucja.pl"]),
    "energa": (r"(?i)\benerga\b", "energa", ["energa.pl", "energa-obrot.pl"]),
    "enea": (r"(?i)\benea\b", "enea", ["enea.pl"]),
    "pgnig": (r"(?i)\bpgnig\b", "pgnig", ["pgnig.pl", "pgnigsa.pl", "orlen.pl"]),
    "orange": (r"\bOrange\b", "orange", ["orange.pl", "orange.com"]),
    "play": (r"\bPlay\b|\bPLAY\b", "play-", ["play.pl"]),
    "tmobile": (r"(?i)t-mobile", "t-mobile", ["t-mobile.pl", "t-mobile.com"]),
    "netflix": (r"(?i)\bnetflix\b", "netflix", ["netflix.com", "account.netflix.com"]),
    "spotify": (r"(?i)\bspotify\b", "spotify", ["spotify.com"]),
    "amazon": (r"(?i)\bamazon\b|\bprime\b", "amazon", ["amazon.pl", "amazon.com", "amazon.de", "amazon.co.uk",
                                                     "amazonses.com", "primevideo.com"]),
    "paypal": (r"(?i)\bpaypal\b", "paypal", ["paypal.com", "paypal.pl"]),
    "microsoft": (r"(?i)\bmicrosoft\b|\boffice ?365\b|\boutlook\b|\bonedrive\b|\bsharepoint\b|\bteams\b",
                  "microsoft", ["microsoft.com", "office.com", "office365.com", "live.com", "outlook.com",
                                "sharepoint.com", "onedrive.com", "microsoftonline.com", "teams.microsoft.com"]),
    "google": (r"(?i)\bgoogle\b|\bgmail\b", "google", ["google.com", "googlemail.com", "gmail.com", "youtube.com"]),
    "apple": (r"(?i)\bapple\b|\bicloud\b|apple ?id", "apple", ["apple.com", "icloud.com"]),
    "meta": (r"(?i)\bfacebook\b|\binstagram\b|\bmeta\b|\bwhatsapp\b", "facebook",
             ["facebook.com", "facebookmail.com", "meta.com", "instagram.com", "whatsapp.com"]),
    "linkedin": (r"(?i)\blinkedin\b", "linkedin", ["linkedin.com"]),
    "docusign": (r"(?i)\bdocusign\b", "docusign", ["docusign.net", "docusign.com"]),
    "dropbox": (r"(?i)\bdropbox\b", "dropbox", ["dropbox.com", "dropboxmail.com"]),
    "wetransfer": (r"(?i)\bwetransfer\b", "wetransfer", ["wetransfer.com"]),
    "steam": (r"(?i)\bsteam\b", "steam", ["steampowered.com", "steamcommunity.com"]),
    "booking": (r"(?i)\bbooking\.com\b", "booking", ["booking.com"]),
    "onet": (r"(?i)\bonet\b", "onet", ["onet.pl", "ringieraxelspringer.pl"]),
    "wp": (r"\bWP\b|(?i:wirtualna polska)", "wp-", ["wp.pl"]),
    "interia": (r"(?i)\binteria\b", "interia", ["interia.pl"]),
    "homepl": (r"(?i)\bhome\.pl\b", "home-pl", ["home.pl"]),
    "cyberfolks": (r"(?i)cyber_?folks", "cyberfolks", ["cyberfolks.pl"]),
    "zoom": (r"(?i)\bzoom\b", "zoom", ["zoom.us", "zoom.com"]),
    "openai": (r"(?i)\bchatgpt\b|\bopenai\b", "openai", ["openai.com", "chatgpt.com"]),
    "luxmed": (r"(?i)lux ?med", "luxmed", ["luxmed.pl"]),
}
_BRAND_RE = {k: re.compile(v[0]) for k, v in BRANDS.items()}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "t.ly", "rb.gy", "tiny.cc", "s.id", "lnkd.in", "bl.ink", "short.io", "qrco.de",
              "urlz.fr", "v.gd", "clck.ru", "u.to", "shorturl.gg"}
RISKY_TLDS = {"top", "xyz", "info", "shop", "click", "cc", "icu", "buzz", "online", "site", "live", "ru", "cn",
              "tk", "ml", "ga", "cf", "gq", "work", "rest", "fit", "support", "store", "best", "cyou", "sbs",
              "monster", "quest", "bond", "lat", "vip", "pw", "ws", "biz", "ink", "space", "website", "today"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _official(domain: str, officials) -> bool:
    domain = (domain or "").lower().strip(".")
    return any(domain == o or domain.endswith("." + o) for o in officials)


def _brands_in(text: str):
    return [k for k, rx in _BRAND_RE.items() if text and rx.search(text)]


def _url_hosts(row_domains: str):
    return [d.lower().strip(".") for d in (row_domains or "").split() if d and not d.startswith("<")]


def engineered_row(from_name, from_domain, subject, urls, url_domains):
    from_domain = (from_domain or "").lower()
    hosts = _url_hosts(url_domains)
    name_brands = _brands_in(from_name or "")
    subj_brands = _brands_in(subject or "")

    def mismatch(brands, check_links):
        for b in brands:
            officials = BRANDS[b][2]
            if _official(from_domain, officials):
                continue
            if check_links and any(_official(h, officials) for h in hosts):
                continue
            return 1.0
        return 0.0

    lookalike = 0.0
    for h in hosts + ([from_domain] if from_domain and not from_domain.startswith("<") else []):
        for b, (_, frag, officials) in BRANDS.items():
            if frag in h and not _official(h, officials):
                lookalike = 1.0
                break
        if lookalike:
            break

    tlds = [h.rsplit(".", 1)[-1] for h in hosts if "." in h]
    from_tld = from_domain.rsplit(".", 1)[-1] if "." in from_domain else ""
    depth = max((h.count(".") for h in hosts), default=0)
    return [
        mismatch(name_brands, check_links=False),                  # marka w nazwie nadawcy, obca domena
        mismatch(subj_brands, check_links=True),                   # marka w temacie, brak oficjalnej domeny
        lookalike,  # domena udaje markę
        np.log1p(sum(h in SHORTENERS for h in hosts)),             # skracacze linków
        float(any(IP_RE.match(h) for h in hosts)),                 # IP zamiast domeny
        float(any("xn--" in h for h in hosts + [from_domain])),  # punycode
        (sum(t in RISKY_TLDS for t in tlds) / len(tlds)) if tlds else 0.0,  # udział podejrzanych TLD
        float(from_tld in RISKY_TLDS),                             # nadawca z podejrzanej TLD
        np.log1p(max(depth - 1, 0)),                               # głębokość subdomen
        float(bool(re.search(r"https?://[^/\s]*@", urls or ""))),  # "@" w adresie
        np.log1p(len(set(hosts))),                                 # liczba różnych domen linków
        float(bool(hosts) and any(h == from_domain or h.endswith("." + from_domain) for h in hosts)),  # linki do domeny nadawcy
    ]


ENGINEERED_NAMES = ["brand_name_mismatch", "brand_subject_mismatch", "lookalike_domain", "log_shorteners",
                    "ip_url", "punycode", "risky_tld_share", "from_risky_tld", "log_subdomain_depth",
                    "at_in_url", "log_distinct_url_domains", "links_to_sender_domain"]


def engineered(X):
    rows = X[ENGINEERED_COLUMNS].itertuples(index=False) if hasattr(X, "itertuples") else X
    return np.array([engineered_row(*r) for r in rows], dtype=float)


def engineered_names(transformer, input_features):
    return np.array(ENGINEERED_NAMES)


# embeddingi
import hashlib  # noqa: E402
from pathlib import Path  # noqa: E402

from sklearn.base import BaseEstimator, TransformerMixin  # noqa: E402

import paths  # noqa: E402
EMB_CACHE_DIR = paths.CACHE
_ENCODERS, _EMB_CACHE = {}, {}
PERSIST_MIN_BATCH = 50


def _cache_file(model_name: str) -> Path:
    return EMB_CACHE_DIR / ("emb_" + model_name.replace("/", "__") + ".npz")


def _load_cache(model_name: str) -> dict:
    if model_name not in _EMB_CACHE:
        f = _cache_file(model_name)
        _EMB_CACHE[model_name] = dict(np.load(f)) if f.exists() else {}
    return _EMB_CACHE[model_name]


def _key(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def embed(texts, model_name: str, batch_size: int = 32) -> np.ndarray:
    """Embeddingi tekstów z pamięcią podręczną na dysku."""
    cache = _load_cache(model_name)
    keys = [_key(t) for t in texts]
    missing = [(k, t) for k, t in dict(zip(keys, texts)).items() if k not in cache]
    if missing:
        if model_name not in _ENCODERS:
            import torch
            from sentence_transformers import SentenceTransformer
            device = "cuda" if torch.cuda.is_available() else "cpu"
            try:  # najpierw bez internetu
                _ENCODERS[model_name] = SentenceTransformer(model_name, device=device, local_files_only=True)
            except Exception:
                _ENCODERS[model_name] = SentenceTransformer(model_name, device=device)
        prefix = "query: " if "e5" in model_name else ""
        vecs = _ENCODERS[model_name].encode([prefix + t for _, t in missing], batch_size=batch_size,
                                            normalize_embeddings=True, show_progress_bar=len(missing) > 200)
        for (k, _), v in zip(missing, vecs):
            cache[k] = v.astype(np.float32)
        # Na dysk trafiają tylko duże partie (trening), nie pojedyncze maile z aplikacji.
        if len(missing) >= PERSIST_MIN_BATCH:
            EMB_CACHE_DIR.mkdir(parents=True, exist_ok=True)
            np.savez(_cache_file(model_name), **cache)
    return np.vstack([cache[k] for k in keys])


class EmbeddingFeatures(BaseEstimator, TransformerMixin):
    """Kolumna tekstu -> embedding. W pliku modelu zapisuje się tylko nazwa modelu."""

    def __init__(self, model_name: str = "intfloat/multilingual-e5-base", scale: float = 1.0):
        self.model_name, self.scale = model_name, scale

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        texts = list(X.iloc[:, 0] if hasattr(X, "iloc") and getattr(X, "ndim", 1) == 2 else X)
        return self.scale * embed([str(t) for t in texts], self.model_name)

    def get_feature_names_out(self, input_features=None):
        return np.array([f"emb_{i}" for i in range(self._dim())])

    def _dim(self):
        return embed(["x"], self.model_name).shape[1]
