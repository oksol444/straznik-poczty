# Silniki oceny: model ML (progi z pliku) albo LLM (progi z kalibracji).

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

import paths
import settings
from decision import Decision, ThresholdError, decide, load_bundle, validate_thresholds
from scoring import final_scores, reasons as rule_reasons

ENGINE_FILE = paths.MODELS / "engine.json"
LLM_WORKERS = 4


class MLEngine:
    kind = "ml"

    def __init__(self, model_file: Path):
        self.file = Path(model_file)
        self.bundle = load_bundle(self.file)
        self.thresholds = self.bundle["thresholds"]
        self.params = self.bundle["params"]
        self.label = f"model ML: {self.file.name}"

    def model_scores(self, rows):
        return self.bundle["model"].predict_proba(rows)[:, 1], [[] for _ in range(len(rows))]

    def classify(self, rows, trusted=None):
        return _classify(self, rows, trusted)


class LLMEngine:
    kind = "llm"

    def __init__(self, cfg: dict):
        from llm_providers import make_provider
        self.cfg = cfg
        self.thresholds = validate_thresholds(cfg.get("thresholds"))
        self.params = {"max_body_chars": 5000}
        self.provider = make_provider(cfg["provider"], cfg["model"], effort=cfg.get("effort", "low"))
        self.label = f"AI: {cfg['provider']} / {cfg['model']}"
        self.problem = ""  # niepuste, gdy model nie ocenił żadnego z ostatnich maili; pokazuje to panel

    def model_scores(self, rows):
        # NaN = brak oceny; _classify zamienia go na próg ostrzeżenia
        scores, why = score_rows(self.provider, rows, unknown=np.nan)
        if len(scores):
            self.problem = next((w[0] for w in why if w), "brak odpowiedzi") if np.isnan(scores).all() else ""
        return scores, why

    def classify(self, rows, trusted=None):
        return _classify(self, rows, trusted)


def score_rows(provider, rows, unknown: float, progress=None):
    # Gdy ocena się nie uda, mail dostaje wynik `unknown` (próg ostrzeżenia).
    from llm_providers import LLMError, llm_view
    views = [llm_view(r) for _, r in rows.iterrows()]
    out_s, out_r = [unknown] * len(views), [[] for _ in views]
    done = [0]

    def one(i):
        try:
            res = provider.score(views[i])
            score = float(res["score"])
            if not 0.0 <= score <= 1.0:
                raise ValueError(f"wynik spoza zakresu: {score}")
            out_r[i] = [f"AI: {r}" for r in (res.get("reasons") or []) if isinstance(r, str)]
            out_s[i] = score
        except LLMError as e:
            out_r[i] = [f"AI nie oceniło maila ({e}) - ostrożnie: ostrzeżenie"]
        except Exception as e:  # zła odpowiedź (JSON, typy)
            out_r[i] = [f"AI zwróciło niepoprawną odpowiedź ({type(e).__name__}) - ostrożnie: ostrzeżenie"]
        done[0] += 1
        if progress:
            progress(done[0], len(views))
    with ThreadPoolExecutor(LLM_WORKERS) as ex:
        list(ex.map(one, range(len(views))))
    return np.array(out_s, dtype=float), out_r


def _classify(engine, rows, trusted):
    ms, extra = engine.model_scores(rows)
    ms = np.asarray(ms, dtype=float)
    failed = np.isnan(ms)
    # bez oceny: próg ostrzeżenia i bez obniżki dla zaufanego nadawcy, więc nigdy OK
    ms = np.where(failed, engine.thresholds["warning"], ms)
    final = final_scores(ms, rows, trusted=trusted)
    if failed.any():
        plain = final_scores(ms, rows, trusted=None)
        final = [p if f else s for s, p, f in zip(final, plain, failed)]
    out = []
    for m, s, ex, f, (_, row) in zip(ms, final, extra, failed, rows.iterrows()):
        why = list(ex) + list(rule_reasons(row))
        if not f and trusted is not None and trusted.is_trusted(row):
            why.append("zaufany nadawca (znany z historii skrzynki, zweryfikowany DMARC/DKIM)")
        out.append(Decision(decide(s, engine.thresholds), float(s), float(m), tuple(why)))
    return out


# wybór silnika


def load_engine(path: Path = ENGINE_FILE):
    if not Path(path).exists():
        raise ThresholdError("Nie wybrano silnika oceny - otwórz aplikację i wybierz model.")
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    if cfg.get("type") == "ml":
        f = Path(cfg["model_file"])
        return MLEngine(f if f.is_absolute() else paths.MODELS / f)
    if cfg.get("type") == "llm":
        return LLMEngine(cfg)
    raise ThresholdError(f"Nieznany typ silnika: {cfg.get('type')}")


def save_engine(cfg: dict, path: Path = ENGINE_FILE):
    if cfg["type"] == "llm":
        validate_thresholds(cfg.get("thresholds"))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


# kalibracja


def calibrate_llm(provider_name: str, model: str, rows, effort: str = "low", progress=None) -> dict:
    # Wyznacza progi na oznaczonych mailach tą samą metodą co dla ML.
    from llm_providers import make_provider
    from tune import TARGET_PRECISION, TARGET_PRECISION_WARNING, cv_threshold
    prov = make_provider(provider_name, model, effort=effort)
    t0 = time.time()
    scores, reasons = score_rows(prov, rows, unknown=np.nan, progress=progress)
    failed = int(np.isnan(scores).sum())
    if failed > len(scores) * 0.2:
        first = next((r[0] for r in reasons if r), "")
        raise RuntimeError(f"Model AI nie ocenił {failed} z {len(scores)} maili. {first}")
    ok = ~np.isnan(scores)
    sub = rows[ok]
    final = np.array(final_scores(scores[ok], sub))
    y = sub["is_phishing"].astype(int).values
    spam = cv_threshold(y, final, TARGET_PRECISION)
    warn = cv_threshold(y, final, TARGET_PRECISION_WARNING)
    t_spam, t_warn = spam[0], min(warn[0], spam[0])
    found = 100 * float((final[y == 1] >= t_warn).mean())
    need = settings.get("retrain_gate", "llm_min_detection")
    if t_spam >= 1.0 or found < need:
        raise RuntimeError(f"Ten model AI za słabo odróżnia phishing od zwykłych maili (wykrył {found:.0f}% przykładów, "
                           f"wymagane {need:.0f}%). Wybierz inny model. Dotychczasowe ustawienia zostają.")
    thresholds = validate_thresholds({"spam": round(t_spam, 4), "warning": round(t_warn, 4)})
    acc = lambda t: float(((final >= t) == (y == 1)).mean())
    return {"thresholds": thresholds, "calibration": {
        "n": int(len(scores)), "failed": failed, "seconds": round(time.time() - t0, 1),
        "spam": {"precision": spam[1], "recall": spam[2], "ham_flagged": spam[3]},
        "warning": {"precision": warn[1], "recall": warn[2], "ham_flagged": warn[3]},
        "accuracy_at_warning": acc(thresholds["warning"]), "notes": [],
        "date": time.strftime("%Y-%m-%d %H:%M")}}
