"""Policy engine: combine evidence into a classification and a risk assessment (guide s.12)."""
import stat
from datetime import datetime, timezone
from pathlib import Path

from . import detect

POLICY_VERSION = "poc-1.1"
WEIGHTS = {"sensitivity": 0.40, "exposure": 0.30, "location": 0.20, "confidence": 0.10}
CATEGORY_SCORE = {"PHI": 100, "PCI": 100, "Financial": 80, "PII": 60, "Confidential": 60}
HIGH_PII = {"US_SSN", "US_PASSPORT", "US_DRIVER_LICENSE", "IN_AADHAAR", "IN_PAN"}
EXPOSURE_SCORE = {"world-readable": 100, "group-readable": 50, "owner-only": 10, "unknown": 50}
LOCATION_SCORE = {"default": 50}
ALERT_LEVELS = {"High", "Critical"}
VALID_CATEGORIES = set(CATEGORY_SCORE)
# BERT predictions below this confidence are ignored when deciding the classification.
BERT_MIN_SCORE = 0.80


def level(score):
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def sensitivity_score(cats, counts):
    if not cats:
        return 0
    scores = [CATEGORY_SCORE.get(c, 0) for c in cats]
    if "PII" in cats and HIGH_PII.intersection(counts):
        scores.append(100)
    return min(100, max(scores) + 10 * (len(cats) - 1))


def exposure_label(path):
    try:
        mode = Path(path).stat().st_mode
    except OSError:
        return "unknown"
    if mode & stat.S_IROTH:
        return "world-readable"
    if mode & stat.S_IRGRP:
        return "group-readable"
    return "owner-only"


def location_score(path):
    for key, val in LOCATION_SCORE.items():
        if key != "default" and key in str(path):
            return val
    return LOCATION_SCORE["default"]


def calculate_risk(categories, entity_counts=None, exposure="unknown", location=50, confidence=70):
    """Pure scoring function used by the workflow and by the MCP tool."""
    entity_counts = entity_counts or {}
    sens = sensitivity_score(list(categories), entity_counts)
    expo = EXPOSURE_SCORE.get(exposure, 50)
    risk = round(WEIGHTS["sensitivity"] * sens + WEIGHTS["exposure"] * expo
                 + WEIGHTS["location"] * location + WEIGHTS["confidence"] * confidence)
    if not categories:
        risk = min(risk, 29)
    lvl = level(risk)
    return {"risk_score": risk, "risk_level": lvl,
            "factors": {"sensitivity": sens, "exposure": expo, "exposure_detail": exposure,
                        "location": location, "confidence": confidence},
            "alert_required": lvl in ALERT_LEVELS}


def combine_evidence(presidio_findings, bert_findings=None):
    """Merge Presidio and BERT evidence. Low-confidence BERT predictions are ignored."""
    combined = list(presidio_findings)
    for b in bert_findings or []:
        if b["score"] >= BERT_MIN_SCORE and b.get("category"):
            combined.append({"entity_type": "BERT_" + b["label"], "category": b["category"],
                             "start": b["start"], "end": b["end"], "score": b["score"]})
    return combined


def classify(record, presidio_findings, bert_findings=None, bert_model=None):
    """Build the full classification result for one file."""
    findings = combine_evidence(presidio_findings, bert_findings)
    cats, counts = detect.summarize(findings)
    scores = [f["score"] for f in findings]
    conf = round(100 * sum(scores) / len(scores)) if scores else 0
    risk = calculate_risk(cats, counts, exposure_label(record.get("path", "")),
                          location_score(record.get("path", "")), conf)
    return {
        "file_id": record.get("file_id"), "name": record.get("name"),
        "sha256": record.get("sha256"),
        "classification": cats or ["Unclassified"],
        "entity_counts": counts,
        **risk,
        "review_status": "Awaiting security review" if risk["alert_required"] else "No action",
        "provenance": {"policy_version": POLICY_VERSION,
                       "presidio_version": detect.presidio_version(),
                       "bert_model": bert_model or "not used",
                       "decided_at": datetime.now(timezone.utc).isoformat()},
    }
