"""First-level detection with Microsoft Presidio plus custom recognisers."""
import functools
import logging
import re

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngineProvider

from . import config

log = logging.getLogger("dspm")
# Presidio logs every recogniser it loads (and warns about other languages); keep it quiet.
logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)

CATEGORY = {
    "PERSON": "PII", "EMAIL_ADDRESS": "PII", "PHONE_NUMBER": "PII",
    "US_SSN": "PII", "US_PASSPORT": "PII", "US_DRIVER_LICENSE": "PII",
    "IN_AADHAAR": "PII", "IN_PAN": "PII", "DATE_OF_BIRTH": "PII",
    "CREDIT_CARD": "PCI",
    "MEDICAL_TERM": "PHI",
    "BANK_ACCOUNT": "Financial", "SALARY_AMOUNT": "Financial",
    "IBAN_CODE": "Financial", "US_BANK_NUMBER": "Financial",
    "CONFIDENTIAL_MARKER": "Confidential",
}


def presidio_version():
    try:
        import importlib.metadata as md
        return md.version("presidio-analyzer")
    except Exception:
        return "unknown"


@functools.lru_cache(maxsize=1)
def get_analyzer():
    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": config.SPACY_MODEL}],
    }).create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    custom = [
        PatternRecognizer(
            supported_entity="MEDICAL_TERM", name="MedicalTerms",
            deny_list=["diagnosis", "diagnosed", "prescribed", "prescription",
                       "patient", "medication", "treatment", "diabetes",
                       "metformin", "insulin", "hypertension", "cancer",
                       "medical record", "mrn", "clinical"],
            deny_list_score=0.6),
        PatternRecognizer(
            supported_entity="CONFIDENTIAL_MARKER", name="ConfidentialMarkers",
            deny_list=["confidential", "internal use only", "proprietary",
                       "trade secret", "do not distribute"],
            deny_list_score=0.7),
        PatternRecognizer(
            supported_entity="BANK_ACCOUNT", name="BankAccount",
            patterns=[Pattern("acct_digits", r"\b\d{9,18}\b", 0.3)],
            context=["bank", "account", "acct", "iban"]),
        PatternRecognizer(
            supported_entity="SALARY_AMOUNT", name="Salary",
            patterns=[Pattern("amount_currency",
                              r"\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\s?(?:USD|INR|EUR|GBP)\b", 0.4)],
            context=["salary", "compensation", "pay", "wage", "ctc"]),
        PatternRecognizer(
            supported_entity="DATE_OF_BIRTH", name="DateOfBirth",
            patterns=[Pattern("iso_date", r"\b\d{4}-\d{2}-\d{2}\b", 0.3),
                      Pattern("dmy_date", r"\b\d{1,2}[/-]\d{1,2}[/-]\d{4}\b", 0.3)],
            context=["dob", "birth", "born"]),
    ]
    for r in custom:
        analyzer.registry.add_recognizer(r)
    return analyzer


_NAME_WORD = re.compile(r"^[A-Z][A-Za-z'\u2019-]+$")


def plausible_person(span):
    """The NER model tags ordinary phrases as PERSON. Keep only 2-4 capitalised alphabetic words."""
    words = span.split()
    return 2 <= len(words) <= 4 and all(_NAME_WORD.match(w) for w in words)


def analyze_text(text, analyzer=None):
    """Return findings as dicts: entity_type, category, start, end, score. No values."""
    analyzer = analyzer or get_analyzer()
    results = []
    for offset in range(0, len(text), config.CHUNK):
        part = text[offset:offset + config.CHUNK]
        for r in analyzer.analyze(text=part, language="en", score_threshold=config.THRESHOLD):
            if r.entity_type == "PERSON" and not plausible_person(part[r.start:r.end]):
                continue
            if r.entity_type in CATEGORY:
                results.append({"entity_type": r.entity_type,
                                "category": CATEGORY[r.entity_type],
                                "start": offset + r.start, "end": offset + r.end,
                                "score": round(r.score, 2)})
    return results


def summarize(findings):
    """Categories present and a count per entity type."""
    cats = sorted({f["category"] for f in findings})
    counts = {}
    for f in findings:
        counts[f["entity_type"]] = counts.get(f["entity_type"], 0) + 1
    return cats, counts
