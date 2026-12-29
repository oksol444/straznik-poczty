# Phishing (.eml lub .jsonl z CERT Polska) -> paczka STIX 2.1 dla MISP / OpenCTI.
# python src/stix_export.py mail.eml            decyduje model (dwa progi), eksport tylko dla "spam"
# python src/stix_export.py --confirmed folder  phishing potwierdzony przez człowieka
# --campaigns                                   połącz maile w kampanie (campaigns.py) i zapisz szkic raportu .md

import argparse
import hashlib
import json
import re
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import stix2

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaigns as campaigns_mod  # noqa: E402
import ioc as ioc_mod  # noqa: E402
import paths  # noqa: E402
from email_features import URL_RE, _all_headers, message_from_bytes, parse_message  # noqa: E402

NAMESPACE = uuid.UUID("0b7f5e0e-6c0f-4f0e-9d53-5a1f0c7c2b11")  # stała: ten sam mail daje te same identyfikatory
EPOCH = datetime(2026, 12, 29, tzinfo=timezone.utc)
TLP = {"clear": stix2.TLP_WHITE, "green": stix2.TLP_GREEN, "amber": stix2.TLP_AMBER, "red": stix2.TLP_RED}
MIN_CONFIDENCE = ioc_mod.IN_PHISHING  # poniżej: tylko obserwacja, bez reguły do blokowania
RECIPIENT_HEADERS = ("To", "Cc", "Delivered-To", "X-Original-To", "Envelope-To")
VALID_DAYS = 90  # domeny phishingowe żyją krótko
TECHNIQUES = {"T1566": "Phishing", "T1566.001": "Spearphishing Attachment", "T1566.002": "Spearphishing Link"}


@dataclass
class Mail:
    key: str
    when: datetime
    result: ioc_mod.Extraction
    verdict: str
    source_url: str = ""
    text: str = ""  # znormalizowana treść, tylko do porównywania; nie trafia do eksportu
    victim_domains: frozenset = frozenset()
    dated: bool = True  # False: brak daty w mailu, when to data pliku


def _id(kind: str, *parts) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join(map(str, parts)))}"


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def pattern(i) -> str:
    if i.kind == "url" and i.prefix:
        return f"[url:value MATCHES '{_quote('^' + re.escape(i.value))}']"
    prop = {"url": "url:value", "domain": "domain-name:value", "email": "email-addr:value",
            "file": "file:hashes.'SHA-256'", "ip": "ipv6-addr:value" if ":" in i.value else "ipv4-addr:value"}[i.kind]
    return f"[{prop} = '{_quote(i.value)}']"


def observable(i, marking):
    kw = {"object_marking_refs": [marking]}
    if i.kind == "file":
        return stix2.File(hashes={"SHA-256": i.value}, **kw)
    cls = {"url": stix2.URL, "domain": stix2.DomainName, "email": stix2.EmailAddress,
           "ip": stix2.IPv6Address if ":" in i.value else stix2.IPv4Address}[i.kind]
    return cls(value=i.value, **kw)


def techniques(result) -> list:
    out = (["T1566.002"] if result.has_links else []) + (["T1566.001"] if result.has_attachments else [])
    return out or ["T1566"]


def build_bundle(mails, tlp: str = "amber", min_confidence: int = MIN_CONFIDENCE, now=None,
                 campaigns=()):
    # None, gdy w żadnym mailu nie ma czego eksportować.
    mark, now = TLP[tlp], now or datetime.now(timezone.utc)
    author = stix2.Identity(id=_id("identity", "straznik-poczty"), created=EPOCH, modified=EPOCH,
                            name="Strażnik Poczty", identity_class="system")
    common = {"created_by_ref": author.id, "object_marking_refs": [mark.id]}
    objects = {author.id: author, mark.id: mark}

    # Ten sam wskaźnik z kilku maili to jeden obiekt.
    merged = {}
    for m in mails:
        for i in m.result.iocs:
            if i.confidence < min_confidence:
                continue
            e = merged.setdefault(pattern(i), {"ioc": i, "first": m.when, "conf": 0, "reasons": []})
            e["first"] = min(e["first"], m.when)
            e["conf"] = max(e["conf"], i.confidence)
            e["reasons"] += [r for r in i.reasons if r not in e["reasons"]]
    indicators = {}
    for pat, e in merged.items():
        ind = stix2.Indicator(
            id=_id("indicator", pat, e["first"].isoformat()), created=e["first"], modified=max(now, e["first"]),
            name=ioc_mod.defang(e["ioc"].value), description="; ".join(e["reasons"]), pattern=pat,
            pattern_type="stix", valid_from=e["first"], valid_until=e["first"] + timedelta(days=VALID_DAYS),
            indicator_types=["malicious-activity"], confidence=e["conf"], **common)
        indicators[pat] = objects[ind.id] = ind

    def relate(source, kind, target, when):
        rel = stix2.Relationship(id=_id("relationship", source, kind, target), created=when,
                                 modified=when, relationship_type=kind, source_ref=source,
                                 target_ref=target, **common)
        # przy kilku mailach zostaje najwcześniejsza data
        if rel.id not in objects or objects[rel.id].created > rel.created:
            objects[rel.id] = rel
        return rel.id

    in_campaign = {}
    for c in campaigns:
        if not any(m.result.iocs for m in c.mails):
            continue
        camp = stix2.Campaign(
            id=_id("campaign", c.key), created=c.first, modified=max(now, c.first), name=c.name,
            **({"first_seen": c.first, "last_seen": c.last} if c.dated else {}), labels=["phishing"] + [f"brand:{b}" for b in c.brands],
            description=f"Maile: {len(c.mails)}. Co je łączy (liczba par): {campaigns_mod.why_text(c)}. "
                        "Grupowanie automatyczne, nie wskazuje sprawcy.", **common)
        objects[camp.id] = camp
        in_campaign |= {m.key: camp.id for m in c.mails}

    exported = 0
    for m in mails:
        if not m.result.iocs:
            continue
        exported += 1
        scos = [observable(i, mark.id) for i in m.result.iocs]
        for s in scos:
            objects.setdefault(s.id, s)
        observed = stix2.ObservedData(id=_id("observed-data", m.key), created=m.when, modified=m.when,
                                      first_observed=m.when, last_observed=m.when, number_observed=1,
                                      object_refs=sorted({s.id for s in scos}), **common)
        objects[observed.id] = observed
        refs = [observed.id]
        attacks = []
        for t in techniques(m.result):
            ap = stix2.AttackPattern(
                id=_id("attack-pattern", t), created=EPOCH, modified=EPOCH, name=TECHNIQUES[t],
                created_by_ref=author.id,
                external_references=[{"source_name": "mitre-attack", "external_id": t,
                                      "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/")}])
            objects[ap.id] = ap
            attacks.append(ap.id)
        refs += attacks
        camp = in_campaign.get(m.key)
        if camp:
            refs += [camp] + [relate(camp, "uses", a, m.when) for a in attacks]
        for pat in dict.fromkeys(pattern(i) for i in m.result.iocs):
            if pat not in indicators:
                continue
            ind = indicators[pat]
            refs.append(ind.id)
            refs.append(relate(ind.id, "based-on", observed.id, m.when))
            # plik wskazuje na załącznik, reszta na link; bez linków i załączników ogólne T1566
            wanted = "T1566.001" if merged[pat]["ioc"].kind == "file" else "T1566.002"
            chosen = [a for a in attacks if a == _id("attack-pattern", wanted)] or attacks
            refs += [relate(ind.id, "indicates", a, m.when) for a in chosen + ([camp] if camp else [])]
        extra = {}
        if m.source_url:
            extra["external_references"] = [{"source_name": "CERT Polska", "url": m.source_url,
                                             "description": "Źródło opisu maila, licencja CC BY-SA 4.0"}]
        report = stix2.Report(id=_id("report", m.key), created=m.when, modified=max(now, m.when),
                              name=f"Phishing {m.key}", description=m.verdict, published=m.when,
                              report_types=["indicator"], labels=["phishing"] + [f"brand:{b}" for b in m.result.brands],
                              object_refs=list(dict.fromkeys(refs)), **extra, **common)
        objects[report.id] = report
    return stix2.Bundle(objects=list(objects.values())) if exported else None


def to_json(bundle) -> str:
    # serialize(pretty=True) z stix2 sortuje pola z kosztem kwadratowym (minuty przy tysiącach obiektów).
    data = {"type": "bundle", "id": bundle.id, "objects": [json.loads(o.serialize()) for o in bundle.objects]}
    return json.dumps(data, ensure_ascii=False, indent=2)


def mail_date(parsed: dict):
    # Najpierw czas serwera odbiorcy; Date wpisuje nadawca, więc może być dowolny. None: brak daty.
    when = None
    try:
        if parsed.get("received_ts"):
            when = datetime.fromtimestamp(int(parsed["received_ts"]), timezone.utc)
        elif parsed.get("date"):
            when = parsedate_to_datetime(parsed["date"])
            when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        when = None
    return when if when and when.year >= 2000 else None


def mail_time(parsed: dict, fallback: float) -> datetime:
    when = mail_date(parsed) or datetime.fromtimestamp(int(fallback), timezone.utc)
    return min(when, datetime.now(timezone.utc).replace(microsecond=0))


def private_identity():
    # Własne adresy i domeny z data/private/anonymize.json: nigdy nie trafiają do eksportu.
    from clean_dataset import load_private_config
    cfg = load_private_config()
    return cfg["addresses"], cfg["org_domains"]


def _files(inputs) -> list:
    out = []
    for p in map(Path, inputs):
        if p.is_dir():
            out += sorted(f for f in p.rglob("*") if f.suffix.lower() in (".eml", ".jsonl"))
        elif p.is_file():
            out.append(p)
        else:
            raise SystemExit(f"Nie ma pliku: {p}")
    return list(dict.fromkeys(out))


def _decisions(datas, account):
    # Ta sama droga co w aplikacji: prepare.py, decision.py, dwa progi, zaufani nadawcy.
    from decision import classify, load_bundle
    from prepare import prepare_emails
    from trusted_senders import TrustedSenders
    trusted = None
    if account:
        f = paths.PRIVATE / f"trusted_{account}.json"
        if not f.exists():
            raise SystemExit(f"Nie ma listy zaufanych nadawców: {f}")
        trusted = TrustedSenders.load(f)
    bundle = load_bundle()
    return classify(bundle, prepare_emails(datas, bundle.get("params")), trusted=trusted)


def load_mails(inputs, confirmed=False, include_warning=False, account=None):
    # -> (maile do eksportu, liczba pominiętych)
    from decision import SPAM, WARNING
    own_addresses, own_domains = private_identity()
    mails, emls, rejected = [], [], 0

    def extract(parsed, files=()):
        return ioc_mod.extract(parsed, files, own_addresses, own_domains)

    for f in _files(inputs):
        mtime = f.stat().st_mtime
        if f.suffix.lower() != ".jsonl":
            emls.append((f.read_bytes(), mtime))
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("label") != "phishing":
                rejected += 1
                continue
            parsed = {"from": r.get("from", ""), "reply_to": r.get("reply_to", ""), "subject": r.get("subject", ""),
                      "urls": " ".join(u.rstrip(".,;") for u in URL_RE.findall(r.get("body", ""))),
                      "attachment_names": "; ".join(r.get("attachments") or [])}
            mails.append(Mail(str(r["id"]), mail_time({}, mtime), extract(parsed),
                              "Phishing opisany przez CERT Polska. Data obiektu to data pliku, nie wysłania maila.",
                              r.get("source_url", ""), campaigns_mod.normalize_text(r.get("body", "")), dated=False))

    accepted = {SPAM, WARNING} if include_warning else {SPAM}
    decisions = [None] * len(emls) if confirmed or not emls else _decisions([d for d, _ in emls], account)
    for (data, mtime), d in zip(emls, decisions):
        if d is not None and d.action not in accepted:
            rejected += 1
            continue
        msg = message_from_bytes(data)
        parsed = parse_message(msg)
        # przy ukrytych odbiorcach (UDW) adres ofiary jest tylko w nagłówkach doręczenia
        parsed["to"] = ", ".join(v for h in RECIPIENT_HEADERS for v in _all_headers(msg, h))
        verdict = ("Phishing potwierdzony przez człowieka." if d is None
                   else f"Decyzja Strażnika Poczty: {d.action}, wynik {d.score:.3f}.")
        mails.append(Mail(hashlib.sha256(data).hexdigest()[:16], mail_time(parsed, mtime),
                          extract(parsed, ioc_mod.attachment_files(msg)), verdict, "",
                          campaigns_mod.normalize_text(parsed["body"]),
                          frozenset(ioc_mod._victim_domains(ioc_mod._addresses(parsed["to"]))),
                          bool(mail_date(parsed))))
    return list({m.key: m for m in mails}.values()), rejected


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Eksport wskaźników phishingu do STIX 2.1")
    ap.add_argument("inputs", nargs="+", help="pliki .eml, .jsonl lub foldery")
    ap.add_argument("--confirmed", action="store_true", help="maile .eml są potwierdzonym phishingiem, pomiń model")
    ap.add_argument("--include-warning", action="store_true", help="eksportuj też maile z decyzją 'warning'")
    ap.add_argument("--account", help="konto, którego listy zaufanych nadawców użyć")
    ap.add_argument("--tlp", choices=TLP, default="amber", help="komu wolno przekazać paczkę (domyślnie amber)")
    ap.add_argument("--min-confidence", type=int, default=MIN_CONFIDENCE, help="od jakiej pewności tworzyć wskaźnik")
    ap.add_argument("--campaigns", action="store_true", help="połącz maile w kampanie i zapisz szkic raportu (.md)")
    ap.add_argument("-o", "--output", default=str(paths.HOME / "reports" / "stix" / "phishing.json"))
    args = ap.parse_args(argv)

    mails, rejected = load_mails(args.inputs, args.confirmed, args.include_warning, args.account)
    for m in mails:
        print(f"\n{m.key}: {m.verdict}")
        for i in sorted(m.result.iocs, key=lambda x: -x.confidence):
            role = "wskaźnik  " if i.confidence >= args.min_confidence else "obserwacja"
            print(f"  {role} {i.confidence:3} {i.kind:6} {ioc_mod.defang(i.value)}  ({'; '.join(i.reasons)})")
        for value, reason in m.result.skipped:
            print(f"  pominięto       {ioc_mod.defang(value)}  ({reason})")
    print(f"\nPhishing: {len(mails)}, pominięte maile: {rejected}")
    found = campaigns_mod.group(mails) if args.campaigns else []
    for c in found:
        print(f"  {c.name}: maile: {len(c.mails)}, okres: {c.period}; {campaigns_mod.why_text(c)}")
    if args.campaigns:
        print(f"Kampanie: {len(found)}, maile poza kampaniami: {len(mails) - sum(len(c.mails) for c in found)}")
    bundle = build_bundle(mails, args.tlp, args.min_confidence, campaigns=found)
    if bundle is None:
        print("Brak wskaźników, nie zapisano pliku.")
        return 1
    paths.write_atomic(args.output, to_json(bundle))
    if args.campaigns:
        report = Path(args.output).with_suffix(".md")
        paths.write_atomic(report, campaigns_mod.markdown(found, len(mails), args.tlp))
        print(f"Szkic raportu: {report}")
    n = sum(o.type == "indicator" for o in bundle.objects)
    print(f"Zapisano {args.output}: {n} wskaźników, {len(bundle.objects)} obiektów, TLP:{args.tlp.upper()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
