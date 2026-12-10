"""Contextual detection with a Hugging Face token-classification (BERT-family) model.

The model is optional: set BERT_MODEL to enable it. BERT predictions are evidence with
measurable error rates, not ground truth; the policy engine decides how to use them.
"""
import functools
import logging
import re

from . import config

log = logging.getLogger("dspm")

CHUNK_CHARS = 1200   # about 300 tokens: safely inside the 512-token BERT limit
OVERLAP_CHARS = 150

# Words inside a model's label that indicate a category. First match wins, in this order.
LABEL_KEYS = [
    ("PCI", {"CREDITCARD", "CARD", "CCV", "CVV"}),
    ("Financial", {"IBAN", "ACCOUNT", "BANK", "SALARY", "BIC", "SWIFT"}),
    ("PHI", {"DISEASE", "DISORDER", "MEDICATION", "SYMPTOM", "DIAGNOSTIC", "THERAPEUTIC",
             "LAB", "DRUG", "CLINICAL", "TREATMENT", "PROBLEM", "HOSPITAL", "MRN", "MEDICALRECORD"}),
    ("PII", {"PER", "PERSON", "NAME", "FIRSTNAME", "LASTNAME", "EMAIL", "PHONE", "TELEPHONE",
             "SSN", "DOB", "BIRTH", "ADDRESS", "STREET", "PATIENT", "STAFF", "USERNAME"}),
]


def map_label(label):
    """Map a model label such as 'B-PER' or 'Disease_disorder' to one of our categories."""
    tokens = {t for t in re.split(r"[^A-Za-z]+", label.upper()) if t and t not in ("B", "I")}
    tokens |= {label.upper().replace("_", "").replace("-", "")}
    for category, keys in LABEL_KEYS:
        if tokens & keys:
            return category
    return None


def available():
    try:
        import transformers  # noqa: F401
        import torch  # noqa: F401
        return True
    except Exception:
        return False


@functools.lru_cache(maxsize=2)
def load_pipeline(model_name):
    from transformers import pipeline
    return pipeline("token-classification", model=model_name,
                    aggregation_strategy="simple", device=-1)


def _chunks(text):
    step = CHUNK_CHARS - OVERLAP_CHARS
    for offset in range(0, max(len(text), 1), step):
        yield offset, text[offset:offset + CHUNK_CHARS]


def predict(text, model_name=None, min_score=0.0):
    """Return predictions as dicts: label, category, start, end, score (no text values)."""
    model_name = model_name or config.BERT_MODEL
    pipe = load_pipeline(model_name)
    seen, out = set(), []
    for offset, chunk in _chunks(text):
        for e in pipe(chunk):
            label = e.get("entity_group") or e.get("entity", "")
            score = round(float(e["score"]), 2)
            if score < min_score:
                continue
            start, end = offset + int(e["start"]), offset + int(e["end"])
            key = (label, start, end)
            if key in seen:  # overlap between chunks
                continue
            seen.add(key)
            out.append({"label": label, "category": map_label(label),
                        "start": start, "end": end, "score": score})
    return out
