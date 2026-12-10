"""LangGraph workflow for one file (guide section 8).

receive job -> retrieve text -> Presidio -> (BERT when needed) -> policy -> persist -> notify

The graph state carries only the job, a small file record and compact findings (type,
position, score). Document text is read from the secure staging folder inside the node
that needs it and is never put into the state.
"""
import fcntl
import functools
import json
import logging
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import RetryPolicy

from . import bert, config, db, detect, policy, scan

log = logging.getLogger("dspm")

REQUIRED_JOB_FIELDS = ("job_id", "file_reference", "content_hash")
BERT_REVIEW_BELOW = 0.75  # any Presidio finding weaker than this also gets a BERT second opinion


class State(TypedDict, total=False):
    job: dict
    attempts: int
    record: dict
    findings: list
    bert_findings: list
    bert_model: str
    result: dict
    status: str      # running | no_text | completed
    notes: list


# ----------------------------------------------------------------- helpers
def _note(state, message):
    return list(state.get("notes", [])) + [message]


def _within(path, root):
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def _upsert_json(path, key, item):
    """Append/replace one entry in a JSON list file; locked so parallel workers do not clash."""
    config.ensure_dirs()
    lock = open(str(path) + ".lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        items = json.loads(path.read_text()) if path.exists() else []
        items = [i for i in items if i.get(key) != item.get(key)] + [item]
        path.write_text(json.dumps(items, indent=2))
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def needs_bert(state):
    """Routing rule: use BERT for noisy OCR text, empty or weak Presidio results, or PHI."""
    if not config.BERT_MODEL:
        return False
    rec, findings = state["record"], state.get("findings", [])
    cats = {f["category"] for f in findings}
    return (rec.get("extraction_method") == "ocr" or not findings
            or "PHI" in cats or any(f["score"] < BERT_REVIEW_BELOW for f in findings))


# ------------------------------------------------------------------- nodes
def receive_job(state):
    job = state["job"]
    missing = [f for f in REQUIRED_JOB_FIELDS if not job.get(f)]
    if missing:
        raise ValueError("job is missing fields: " + ", ".join(missing))
    if not _within(job["file_reference"], config.INPUT):
        raise PermissionError("file_reference is outside the approved input folder")
    return {"status": "running", "notes": _note(state, "job accepted")}


def retrieve_text(state):
    """Reuse the discovery record when the file is unchanged; otherwise scan it now."""
    job = state["job"]
    path = job["file_reference"]
    known = scan.load_inventory().get(path)
    if known and known.get("sha256") == job["content_hash"] and scan.load_staged_text(known["sha256"]):
        record = known
    else:
        record = scan.scan_file(path, known)
    if record.get("status") == "error":
        raise RuntimeError("extraction failed: " + record.get("error", "unknown"))
    status = "running" if record.get("status") == "ok" else "no_text"
    return {"record": record, "status": status,
            "notes": _note(state, f"text via {record.get('extraction_method', '-')}")}


def run_presidio(state):
    text = scan.load_staged_text(state["record"]["sha256"])
    if text is None:
        raise FileNotFoundError("staged text is missing")
    return {"findings": detect.analyze_text(text)}


def run_bert(state):
    """Second opinion from the BERT model. Failure here degrades gracefully, never fails the job."""
    try:
        text = scan.load_staged_text(state["record"]["sha256"])
        preds = bert.predict(text, config.BERT_MODEL)
        return {"bert_findings": preds, "bert_model": config.BERT_MODEL,
                "notes": _note(state, f"bert ran ({len(preds)} predictions)")}
    except Exception as exc:
        log.warning("bert step skipped error=%s", type(exc).__name__)
        return {"bert_findings": [], "bert_model": "",
                "notes": _note(state, "bert unavailable: " + type(exc).__name__)}


def classify(state):
    result = policy.classify(state["record"], state.get("findings", []),
                             state.get("bert_findings"), state.get("bert_model"))
    return {"result": result}


def persist(state):
    rec, result = state["record"], state["result"]
    job = state["job"]
    if db.enabled():
        db.persist_result(rec, state.get("findings", []), state.get("bert_findings"),
                          state.get("bert_model"), result, detect.presidio_version(),
                          job_id=job["job_id"], attempts=state.get("attempts"))
    _upsert_json(config.RESULTS_JSON, "sha256", result)
    return {"status": "completed", "notes": _note(state, "persisted")}


def notify(state):
    """Notification-only: write a minimal alert record (no content, no sensitive values)."""
    result = state["result"]
    if not result["alert_required"]:
        return {}
    alert = {"alert_key": f"{result['sha256']}:{result['provenance']['policy_version']}",
             "file": result["name"], "server": config.SOURCE_ID,
             "classification": result["classification"], "risk": result["risk_level"],
             "review_status": result["review_status"],
             "recommended_action": "Review file access permissions and apply the approved "
                                   "data protection policy."}
    _upsert_json(config.ALERTS_JSON, "alert_key", alert)
    log.info("alert recorded file=%s risk=%s", result["name"], result["risk_level"])
    return {"notes": _note(state, "alert recorded")}


def no_text(state):
    rec = state["record"]
    if db.enabled():
        db.persist_no_text(rec, state["job"]["job_id"], state.get("attempts"))
    log.warning("no text extracted file=%s: needs manual review", rec.get("name"))
    return {"status": "no_text", "notes": _note(state, "no text: manual review")}


# ------------------------------------------------------------------- graph
def after_retrieve(state):
    return "run_presidio" if state["status"] == "running" else "no_text"


def after_presidio(state):
    return "run_bert" if needs_bert(state) else "classify"


@functools.lru_cache(maxsize=1)
def build_graph():
    g = StateGraph(State)
    g.add_node("receive_job", receive_job)
    g.add_node("retrieve_text", retrieve_text)
    g.add_node("run_presidio", run_presidio)
    g.add_node("run_bert", run_bert)
    g.add_node("classify", classify)
    g.add_node("persist", persist, retry_policy=RetryPolicy(max_attempts=3, initial_interval=0.5))
    g.add_node("notify", notify)
    g.add_node("no_text", no_text)
    g.add_edge(START, "receive_job")
    g.add_edge("receive_job", "retrieve_text")
    g.add_conditional_edges("retrieve_text", after_retrieve, ["run_presidio", "no_text"])
    g.add_conditional_edges("run_presidio", after_presidio, ["run_bert", "classify"])
    g.add_edge("run_bert", "classify")
    g.add_edge("classify", "persist")
    g.add_edge("persist", "notify")
    g.add_edge("notify", END)
    g.add_edge("no_text", END)
    return g.compile()


def run_job(job, attempts=1):
    """Run the workflow for one job. Raises on failure so the queue can retry it."""
    return build_graph().invoke({"job": job, "attempts": attempts})
