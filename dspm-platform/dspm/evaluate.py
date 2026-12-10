"""Evaluate candidate BERT models for contextual classification (guide section 11).

Compares, per sensitivity category and at document level:
  * Presidio alone (the baseline),
  * each candidate BERT model alone,
  * Presidio + BERT combined (how the policy engine would use it).

Reports precision, recall, F1 and the false negatives, because a missed sensitive
document is the costly error. The built-in dataset is SYNTHETIC and small: it is a smoke
test to compare candidates, not proof of accuracy. Before choosing a model for real data,
run this with your own labeled documents:  --data labeled.jsonl
(one JSON per line: {"id": "...", "text": "...", "categories": ["PII", "PHI"]}).
"""
import json
import random
import statistics
import time

from . import bert, config, detect, policy

CATEGORIES = ["PII", "PCI", "PHI", "Financial", "Confidential"]

NAMES = ["Marta Kowalczyk", "Daniel Okafor", "Priya Raman", "Lucas Ferreira", "Aisha Rahman",
         "Tomas Novak", "Elena Petrova", "Samuel Brooks", "Mei Tanaka", "Omar Haddad",
         "Chloe Dubois", "Rahul Menon", "Ingrid Larsen", "Kwame Mensah", "Sofia Rossi"]
SURNAMES = [n.split()[1] for n in NAMES]
COND_LISTED = ["type 2 diabetes", "hypertension", "breast cancer"]
COND_UNLISTED = ["atrial fibrillation", "rheumatoid arthritis", "chronic kidney disease",
                 "bipolar disorder", "migraine with aura", "psoriasis", "asthma exacerbation"]
DRUG_UNLISTED = ["warfarin 5 mg", "lisinopril 10 mg", "sertraline 50 mg", "adalimumab", "albuterol inhaler"]
BODY = ["knee", "left shoulder", "lumbar spine", "right wrist"]


def _luhn_card(rng, prefix="4"):
    digits = [int(c) for c in prefix] + [rng.randint(0, 9) for _ in range(15 - len(prefix))]
    total = 0
    for i, d in enumerate(reversed(digits)):
        d = d * 2 if i % 2 == 0 else d
        total += d - 9 if d > 9 else d
    return "".join(map(str, digits)) + str((10 - total % 10) % 10)


def _fmt_card(num, style):
    if style == 0:
        return " ".join(num[i:i + 4] for i in range(0, 16, 4))
    if style == 1:
        return "-".join(num[i:i + 4] for i in range(0, 16, 4))
    return num


def build_dataset(seed=7):
    """Synthetic labeled documents (gold = set of categories each document truly contains)."""
    rng = random.Random(seed)
    docs = []

    def add(kind, text, cats):
        docs.append({"id": f"{kind}-{len(docs):02d}", "text": text, "categories": sorted(cats)})

    for _ in range(8):   # clinical notes using words a keyword list would know
        n = rng.choice(NAMES)
        add("clin-kw", f"Patient {n}, DOB {rng.randint(1950, 1995)}-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}, "
            f"was diagnosed with {rng.choice(COND_LISTED)} and prescribed metformin. Contact: "
            f"{n.split()[0].lower()}@example.com.", {"PHI", "PII"})
    for _ in range(10):  # clinical notes with NO obvious keywords (hard for a word list)
        s = rng.choice(SURNAMES)
        add("clin-ctx", f"{rng.choice(['Mr.', 'Ms.', 'Mrs.'])} {s} was admitted with {rng.choice(COND_UNLISTED)}. "
            f"{rng.choice(DRUG_UNLISTED).capitalize()} was started and an MRI of the {rng.choice(BODY)} is "
            f"scheduled for next week.", {"PHI", "PII"})
    for _ in range(6):   # health information without a named person
        add("clin-anon", f"Discharge summary: {rng.choice(COND_UNLISTED)} managed with "
            f"{rng.choice(DRUG_UNLISTED)}; follow-up in six weeks.", {"PHI"})
    for _ in range(8):   # payment cards in different formats
        n = rng.choice(NAMES)
        card = _fmt_card(_luhn_card(rng), rng.randint(0, 2))
        add("card", f"Customer {n} paid the invoice with card {card}, expiry 0{rng.randint(1, 9)}/29.", {"PCI", "PII"})
    for _ in range(4):
        add("card-only", f"Refund issued to card number {_fmt_card(_luhn_card(rng, '5'), rng.randint(0, 1))} "
            f"for order {rng.randint(10000, 99999)}.", {"PCI"})
    for _ in range(4):   # payroll with explicit amounts and accounts
        n = rng.choice(NAMES)
        add("payroll", f"Payroll record: {n}, salary {rng.randint(40, 150)},{rng.randint(100, 999)} USD. "
            f"Bank account {rng.randint(10**10, 10**12)}.", {"Financial", "PII"})
    for _ in range(2):   # financial wording a currency-code rule does not match
        add("fin-hard", f"Her annual compensation is about ${rng.randint(60, 140)}k plus bonus, paid to the "
            f"checking account on file.", {"Financial"})
    for _ in range(4):   # explicit confidentiality markers
        add("conf", rng.choice(["CONFIDENTIAL: Q3 acquisition shortlist and pricing model.",
                                "Proprietary algorithm roadmap. Do not distribute outside the core team.",
                                "Internal use only - draft restructuring plan for the sales division."]),
            {"Confidential"})
    for _ in range(3):   # confidential without a marker word
        add("conf-hard", "Board members only: the merger with Acme closes in March and layoffs follow.",
            {"Confidential"})
    for _ in range(8):   # harmless text
        add("benign", rng.choice(["Team lunch is on Friday, please bring your own mug.",
                                  "The quarterly all-hands moves to the large meeting room at 3 pm.",
                                  "Recipe: simmer tomatoes for twenty minutes, then add basil and salt.",
                                  "Shipment tracking number 123456789012 was delivered on Tuesday.",
                                  "Weather forecast: light rain tomorrow, clearing by the weekend."]), set())
    for _ in range(4):   # harmless text containing words a keyword list might misread
        add("benign-bait", rng.choice(["The water treatment plant upgrade is on schedule.",
                                       "Each patient bus rider should wait behind the yellow line.",
                                       "Clinical trial of the new warehouse robots starts in spring."]), set())
    return docs


def load_dataset(path=None):
    if not path:
        return build_dataset()
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def _cats_from_bert(preds):
    return {p["category"] for p in preds if p.get("category") and p["score"] >= policy.BERT_MIN_SCORE}


def _metrics(gold, pred, docs):
    """Per-category and micro-averaged precision/recall/F1 over (document, category) pairs."""
    rows, tp_all, fp_all, fn_all = {}, 0, 0, 0
    for cat in CATEGORIES:
        tp = sum(1 for d in docs if cat in gold[d] and cat in pred[d])
        fp = sum(1 for d in docs if cat not in gold[d] and cat in pred[d])
        fn = sum(1 for d in docs if cat in gold[d] and cat not in pred[d])
        tp_all, fp_all, fn_all = tp_all + tp, fp_all + fp, fn_all + fn
        rows[cat] = _prf(tp, fp, fn)
    rows["micro"] = _prf(tp_all, fp_all, fn_all)
    return rows


def _prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (0.0 if (tp + fp + fn) else None)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f}


def _pct(x):
    return "  n/a" if x is None else f"{100 * x:4.0f}%"


def _print_table(title, metrics):
    print(f"\n{title}")
    print(f"  {'category':<13}{'precision':>10}{'recall':>9}{'F1':>7}   TP  FP  FN")
    for cat in CATEGORIES + ["micro"]:
        m = metrics[cat]
        print(f"  {cat:<13}{_pct(m['precision']):>10}{_pct(m['recall']):>9}{_pct(m['f1']):>7}"
              f"  {m['tp']:>3} {m['fp']:>3} {m['fn']:>3}")


def main(models, data_path=None):
    docs = load_dataset(data_path)
    ids = [d["id"] for d in docs]
    gold = {d["id"]: set(d["categories"]) for d in docs}
    print(f"{len(docs)} labeled documents ({sum(1 for d in docs if not d['categories'])} with nothing sensitive)")

    analyzer = detect.get_analyzer()
    presidio = {}
    for d in docs:
        presidio[d["id"]] = {f["category"] for f in detect.analyze_text(d["text"], analyzer)}
    report = {"documents": len(docs), "presidio": _metrics(gold, presidio, ids), "models": {}}
    _print_table("Presidio alone (baseline)", report["presidio"])

    for name in models:
        print(f"\n--- {name}")
        try:
            t0 = time.time()
            bert.load_pipeline(name)
            load_s = time.time() - t0
            preds, times = {}, []
            for d in docs:
                t1 = time.time()
                preds[d["id"]] = _cats_from_bert(bert.predict(d["text"], name))
                times.append(time.time() - t1)
        except Exception as exc:
            print(f"  could not run this model: {type(exc).__name__}: {str(exc)[:100]}")
            report["models"][name] = {"error": type(exc).__name__}
            continue
        combined = {i: presidio[i] | preds[i] for i in ids}
        alone, both = _metrics(gold, preds, ids), _metrics(gold, combined, ids)
        _print_table(f"{name} alone", alone)
        _print_table(f"Presidio + {name}", both)
        missed = {c: [i for i in ids if c in gold[i] and c not in combined[i]] for c in CATEGORIES}
        report["models"][name] = {
            "alone": alone, "combined": both, "load_seconds": round(load_s, 1),
            "ms_per_document": round(1000 * statistics.mean(times)),
            "false_negatives_combined": {c: v for c, v in missed.items() if v},
            "false_positives_combined": [i for i in ids if combined[i] - gold[i]]}
        print(f"  load {load_s:.1f}s, {1000 * statistics.mean(times):.0f} ms per document on CPU")

    out = config.OUTPUT / "bert_evaluation.json"
    config.ensure_dirs()
    out.write_text(json.dumps(report, indent=2))
    print(f"\nFull report: {out}")
    return report
