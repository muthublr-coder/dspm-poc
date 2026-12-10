"""Redis Streams job queue with consumer groups, bounded retries and a dead-letter stream.

Redis only carries small job references (never document text or credentials). A job that
fails stays 'pending' in the consumer group and is retried after RETRY_IDLE_MS. After
MAX_ATTEMPTS deliveries it is moved to the dead-letter stream for a human to inspect.
Jobs are idempotent: the job id comes from the file's content hash.
"""
import logging
import time
from datetime import datetime, timezone

import redis

from . import config

log = logging.getLogger("dspm")

MAX_QUEUE_LENGTH = 10000  # backpressure: refuse new jobs beyond this
DONE_SET = "dspm:done"


def client():
    return redis.Redis.from_url(config.REDIS_URL, decode_responses=True)


def ensure_group(r):
    try:
        r.xgroup_create(config.STREAM, config.GROUP, id="0", mkstream=True)
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def job_id_for(content_hash):
    return "DSPM-" + content_hash[:12]


def enqueue(r, rec, force=False):
    """Queue one file. Returns the job id, or None if it was skipped (done/already queued)."""
    h = rec.get("sha256")
    if not h or rec.get("status") != "ok":
        return None
    if force:
        r.srem(DONE_SET, h)
    if r.sismember(DONE_SET, h):
        return None
    if r.xlen(config.STREAM) >= MAX_QUEUE_LENGTH:
        raise RuntimeError("queue is full: apply backpressure and try again later")
    job_id = job_id_for(h)
    if not r.set(f"dspm:queued:{h}", job_id, nx=True, ex=86400):
        return None  # already waiting in the queue
    r.xadd(config.STREAM, {
        "job_id": job_id, "file_id": rec["file_id"], "source_id": rec.get("source_id", ""),
        "file_reference": rec["path"], "file_type": rec.get("extension", ""),
        "content_hash": h, "scan_status": "PENDING"})
    log.info("enqueued job=%s file=%s", job_id, rec.get("name"))
    return job_id


def _dead_letter(r, msg_id, fields, attempts, reason):
    r.xadd(config.DEAD_STREAM, {**fields, "failed_message_id": msg_id, "attempts": attempts,
                                "reason": reason[:200],
                                "failed_at": datetime.now(timezone.utc).isoformat()})
    r.xack(config.STREAM, config.GROUP, msg_id)
    r.xdel(config.STREAM, msg_id)  # keep the stream length = jobs still outstanding
    r.delete(f"dspm:queued:{fields.get('content_hash', '')}")
    log.error("dead-lettered job=%s attempts=%s reason=%s", fields.get("job_id"), attempts, reason[:80])


def _times_delivered(r, msg_id):
    rows = r.xpending_range(config.STREAM, config.GROUP, min=msg_id, max=msg_id, count=1)
    return rows[0]["times_delivered"] if rows else 1


def _handle(r, msg_id, fields, handler):
    attempts = _times_delivered(r, msg_id)
    if attempts > config.MAX_ATTEMPTS:  # e.g. a worker crashed repeatedly on this job
        _dead_letter(r, msg_id, fields, attempts - 1, "exceeded max attempts")
        return "dead"
    try:
        handler(fields, attempts)
    except Exception as exc:
        reason = f"{type(exc).__name__}: {str(exc)[:120]}"
        log.warning("job failed job=%s attempt=%s/%s %s", fields.get("job_id"), attempts,
                    config.MAX_ATTEMPTS, type(exc).__name__)
        if attempts >= config.MAX_ATTEMPTS:
            _dead_letter(r, msg_id, fields, attempts, reason)
            return "dead"
        return "retry"  # stays pending; reclaimed after RETRY_IDLE_MS
    r.xack(config.STREAM, config.GROUP, msg_id)
    r.xdel(config.STREAM, msg_id)
    r.sadd(DONE_SET, fields["content_hash"])
    r.delete(f"dspm:queued:{fields['content_hash']}")
    return "ok"


def poll_once(r, consumer, handler, block_ms=1000):
    """Handle up to BATCH jobs: stale pending ones first, then new ones. Returns result counts."""
    stats = {"ok": 0, "retry": 0, "dead": 0}
    claimed = r.xautoclaim(config.STREAM, config.GROUP, consumer,
                           min_idle_time=config.RETRY_IDLE_MS, start_id="0-0", count=config.BATCH)
    messages = list(claimed[1])
    room = config.BATCH - len(messages)
    if room > 0:
        resp = r.xreadgroup(config.GROUP, consumer, {config.STREAM: ">"}, count=room, block=block_ms)
        for _stream, items in resp or []:
            messages.extend(items)
    for msg_id, fields in messages:
        stats[_handle(r, msg_id, fields, handler)] += 1
    return stats


def run_worker(handler, consumer="worker-1", drain=False, block_ms=2000):
    """Run until stopped (Ctrl+C). With drain=True, stop when no work is left."""
    r = client()
    ensure_group(r)
    log.info("worker %s started", consumer)
    while True:
        stats = poll_once(r, consumer, handler, block_ms)
        if any(stats.values()):
            print(f"[{consumer}] ok={stats['ok']} retry={stats['retry']} dead={stats['dead']}", flush=True)
        if drain and not any(stats.values()):
            pending = r.xpending(config.STREAM, config.GROUP)["pending"]
            if pending == 0:
                return
            time.sleep(max(0.2, config.RETRY_IDLE_MS / 1000 / 2))  # wait for retries to become due


def dead_letters(r, count=50):
    return r.xrange(config.DEAD_STREAM, count=count)


def requeue_dead(r):
    """Move dead-lettered jobs back to the main stream (after the cause has been fixed)."""
    moved = 0
    for msg_id, fields in r.xrange(config.DEAD_STREAM):
        clean = {k: v for k, v in fields.items()
                 if k not in ("failed_message_id", "attempts", "reason", "failed_at")}
        r.srem(DONE_SET, clean.get("content_hash", ""))
        r.xadd(config.STREAM, clean)
        r.xdel(config.DEAD_STREAM, msg_id)
        moved += 1
    return moved


def stats(r):
    ensure_group(r)
    info = r.xpending(config.STREAM, config.GROUP)
    return {"queued_total": r.xlen(config.STREAM), "pending": info["pending"],
            "dead_letters": r.xlen(config.DEAD_STREAM), "done": r.scard(DONE_SET)}
