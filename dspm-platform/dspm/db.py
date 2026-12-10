"""PostgreSQL storage for inventory, findings, classifications, risk and audit (guide s.13).

Only metadata and evidence positions are stored. No document text or sensitive values.
Writes are idempotent: processing the same file content twice replaces, never duplicates.
"""
import logging
from contextlib import contextmanager

import psycopg
from psycopg.types.json import Jsonb

from . import config

log = logging.getLogger("dspm")

SCHEMA = """
CREATE TABLE IF NOT EXISTS file_inventory (
    file_id TEXT PRIMARY KEY, source_id TEXT, path TEXT NOT NULL, name TEXT, extension TEXT,
    size_bytes BIGINT, modified TIMESTAMPTZ, content_hash TEXT, extraction_method TEXT,
    ocr_pages INT DEFAULT 0, status TEXT, first_seen TIMESTAMPTZ DEFAULT now(),
    last_scanned TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS scan_jobs (
    job_id TEXT PRIMARY KEY, file_id TEXT, content_hash TEXT, status TEXT, attempts INT DEFAULT 0,
    error TEXT, created_at TIMESTAMPTZ DEFAULT now(), updated_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS presidio_findings (
    id BIGSERIAL PRIMARY KEY, file_id TEXT, content_hash TEXT NOT NULL, entity_type TEXT,
    category TEXT, start_offset INT, end_offset INT, score REAL, recogniser_version TEXT,
    created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS presidio_findings_hash ON presidio_findings (content_hash);
CREATE TABLE IF NOT EXISTS bert_predictions (
    id BIGSERIAL PRIMARY KEY, file_id TEXT, content_hash TEXT NOT NULL, model_name TEXT,
    label TEXT, category TEXT, start_offset INT, end_offset INT, score REAL,
    created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS bert_predictions_hash ON bert_predictions (content_hash);
CREATE TABLE IF NOT EXISTS classification_results (
    content_hash TEXT NOT NULL, policy_version TEXT NOT NULL, file_id TEXT,
    classification TEXT[], entity_counts JSONB, review_status TEXT, provenance JSONB,
    decided_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY (content_hash, policy_version));
CREATE TABLE IF NOT EXISTS risk_assessments (
    content_hash TEXT NOT NULL, policy_version TEXT NOT NULL, file_id TEXT,
    risk_score INT, risk_level TEXT, factors JSONB, alert_required BOOLEAN,
    created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY (content_hash, policy_version));
CREATE TABLE IF NOT EXISTS remediation_actions (
    id BIGSERIAL PRIMARY KEY, file_id TEXT, content_hash TEXT, recommendation TEXT,
    status TEXT DEFAULT 'recommended', approved_by TEXT, outcome TEXT,
    created_at TIMESTAMPTZ DEFAULT now(), UNIQUE (content_hash, recommendation));
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ DEFAULT now(), actor TEXT, action TEXT,
    file_id TEXT, detail JSONB);
"""


def enabled():
    return bool(config.DATABASE_URL)


@contextmanager
def connect():
    """One transaction per use: commits on success, rolls back on error."""
    with psycopg.connect(config.DATABASE_URL) as conn:
        yield conn


def init_db():
    with connect() as conn:
        conn.execute(SCHEMA)


def audit(conn, actor, action, file_id=None, detail=None):
    conn.execute("INSERT INTO audit_logs (actor, action, file_id, detail) VALUES (%s,%s,%s,%s)",
                 (actor, action, file_id, Jsonb(detail or {})))


def upsert_file(conn, rec):
    conn.execute(
        """INSERT INTO file_inventory (file_id, source_id, path, name, extension, size_bytes, modified,
               content_hash, extraction_method, ocr_pages, status, last_scanned)
           VALUES (%(file_id)s,%(source_id)s,%(path)s,%(name)s,%(extension)s,%(size_bytes)s,%(modified)s,
               %(sha256)s,%(extraction_method)s,%(ocr_pages)s,%(status)s, now())
           ON CONFLICT (file_id) DO UPDATE SET path=EXCLUDED.path, name=EXCLUDED.name,
               size_bytes=EXCLUDED.size_bytes, modified=EXCLUDED.modified,
               content_hash=EXCLUDED.content_hash, extraction_method=EXCLUDED.extraction_method,
               ocr_pages=EXCLUDED.ocr_pages, status=EXCLUDED.status, last_scanned=now()""",
        {"file_id": rec.get("file_id"), "source_id": rec.get("source_id"), "path": rec.get("path"),
         "name": rec.get("name"), "extension": rec.get("extension"), "size_bytes": rec.get("size_bytes"),
         "modified": rec.get("modified"), "sha256": rec.get("sha256"),
         "extraction_method": rec.get("extraction_method"), "ocr_pages": rec.get("ocr_pages", 0),
         "status": rec.get("status")})


def record_job(conn, job_id, file_id, content_hash, status, attempts=None, error=None):
    conn.execute(
        """INSERT INTO scan_jobs (job_id, file_id, content_hash, status, attempts, error)
           VALUES (%s,%s,%s,%s,COALESCE(%s,0),%s)
           ON CONFLICT (job_id) DO UPDATE SET status=EXCLUDED.status,
               attempts=COALESCE(%s, scan_jobs.attempts), error=EXCLUDED.error, updated_at=now()""",
        (job_id, file_id, content_hash, status, attempts, error, attempts))


def persist_result(rec, presidio_findings, bert_findings, bert_model, result, presidio_version,
                   job_id=None, attempts=None):
    """Store everything for one file in ONE transaction. Safe to run again for the same content."""
    h, fid = rec["sha256"], rec["file_id"]
    with connect() as conn:
        upsert_file(conn, rec)
        conn.execute("DELETE FROM presidio_findings WHERE content_hash=%s", (h,))
        for f in presidio_findings:
            conn.execute(
                """INSERT INTO presidio_findings (file_id, content_hash, entity_type, category,
                       start_offset, end_offset, score, recogniser_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (fid, h, f["entity_type"], f["category"], f["start"], f["end"], f["score"], presidio_version))
        conn.execute("DELETE FROM bert_predictions WHERE content_hash=%s", (h,))
        for b in bert_findings or []:
            conn.execute(
                """INSERT INTO bert_predictions (file_id, content_hash, model_name, label, category,
                       start_offset, end_offset, score) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (fid, h, bert_model, b["label"], b.get("category"), b["start"], b["end"], b["score"]))
        pv = result["provenance"]["policy_version"]
        conn.execute(
            """INSERT INTO classification_results (content_hash, policy_version, file_id, classification,
                   entity_counts, review_status, provenance) VALUES (%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (content_hash, policy_version) DO UPDATE SET file_id=EXCLUDED.file_id,
                   classification=EXCLUDED.classification, entity_counts=EXCLUDED.entity_counts,
                   review_status=EXCLUDED.review_status, provenance=EXCLUDED.provenance, decided_at=now()""",
            (h, pv, fid, result["classification"], Jsonb(result["entity_counts"]),
             result["review_status"], Jsonb(result["provenance"])))
        conn.execute(
            """INSERT INTO risk_assessments (content_hash, policy_version, file_id, risk_score, risk_level,
                   factors, alert_required) VALUES (%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (content_hash, policy_version) DO UPDATE SET file_id=EXCLUDED.file_id,
                   risk_score=EXCLUDED.risk_score, risk_level=EXCLUDED.risk_level,
                   factors=EXCLUDED.factors, alert_required=EXCLUDED.alert_required, created_at=now()""",
            (h, pv, fid, result["risk_score"], result["risk_level"], Jsonb(result["factors"]),
             result["alert_required"]))
        if result["alert_required"]:
            conn.execute(
                """INSERT INTO remediation_actions (file_id, content_hash, recommendation)
                   VALUES (%s,%s,%s) ON CONFLICT (content_hash, recommendation) DO NOTHING""",
                (fid, h, "Review file access permissions and apply the approved data protection policy"))
        if job_id:
            record_job(conn, job_id, fid, h, "completed", attempts)
        audit(conn, "dspm-worker", "file_classified", fid,
              {"risk_level": result["risk_level"], "classification": result["classification"],
               "policy_version": pv})


def persist_no_text(rec, job_id=None, attempts=None):
    """A file that yielded no text even after OCR: record it for manual review."""
    with connect() as conn:
        upsert_file(conn, rec)
        if job_id:
            record_job(conn, job_id, rec["file_id"], rec.get("sha256"), "needs_manual_review", attempts)
        audit(conn, "dspm-worker", "no_text_manual_review", rec["file_id"], {"status": rec.get("status")})


def get_file_metadata(file_id):
    """Inventory row plus latest classification summary. Never returns content."""
    with connect() as conn:
        conn.row_factory = psycopg.rows.dict_row
        row = conn.execute("SELECT * FROM file_inventory WHERE file_id=%s", (file_id,)).fetchone()
        if not row:
            return None
        cls = conn.execute(
            """SELECT c.classification, c.review_status, r.risk_score, r.risk_level, c.policy_version
               FROM classification_results c JOIN risk_assessments r USING (content_hash, policy_version)
               WHERE c.content_hash=%s ORDER BY c.decided_at DESC LIMIT 1""",
            (row["content_hash"],)).fetchone()
        row["latest_classification"] = cls
        for key in ("modified", "first_seen", "last_scanned"):
            if row.get(key):
                row[key] = row[key].isoformat()
        if cls:
            cls["classification"] = list(cls["classification"] or [])
        return row


def fail_job(job_id, file_id, content_hash, error, attempts=None):
    """Record a failed attempt (best effort: the database may be the thing that failed)."""
    try:
        with connect() as conn:
            record_job(conn, job_id, file_id, content_hash, "failed", attempts, error[:200])
    except Exception:
        log.warning("could not record job failure job=%s", job_id)
