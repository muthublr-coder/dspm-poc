"""Command line entry point:  python -m dspm <command>"""
import argparse
import json
import sys

from . import config


def cmd_init_db(args):
    from . import db
    if not db.enabled():
        sys.exit("DATABASE_URL is not set (put it in ~/dspm-platform/.env)")
    db.init_db()
    print("PostgreSQL schema is ready.")


def cmd_scan(args):
    """Discover files, extract text (with OCR where needed) and queue new or changed files."""
    from . import jobqueue, scan
    config.setup_logging("discovery")
    records = scan.scan_folder()
    r = jobqueue.client()
    jobqueue.ensure_group(r)
    queued = 0
    from . import db
    for rec in records:
        if rec.get("status") == "no_text" and db.enabled():
            db.persist_no_text(rec)  # nothing readable even after OCR: flag for manual review
        job = None if args.no_queue else jobqueue.enqueue(r, rec, force=args.force)
        queued += bool(job)
        print(f"  {rec['name']:<28} {rec.get('status'):<9} via {rec.get('extraction_method', '-'):<5} "
              f"{rec.get('change', '-'):<9} {'queued ' + job if job else ''}")
    print(f"Scanned {len(records)} files, queued {queued} jobs.")


def _handler(job, attempts):
    from . import graph
    graph.run_job(job, attempts)


def cmd_worker(args):
    from . import jobqueue
    config.setup_logging("worker")
    try:
        jobqueue.run_worker(_handler, args.name, drain=args.drain)
    except KeyboardInterrupt:
        print("worker stopped")


def cmd_run_once(args):
    """Scan and process every file through the workflow in one process (no Redis needed)."""
    from . import graph, jobqueue, scan
    config.setup_logging("run-once")
    for rec in scan.scan_folder():
        if rec.get("status") != "ok":
            print(f"  {rec['name']:<28} skipped ({rec.get('status')})")
            continue
        job = {"job_id": jobqueue.job_id_for(rec["sha256"]), "file_id": rec["file_id"],
               "file_reference": rec["path"], "content_hash": rec["sha256"]}
        out = graph.run_job(job)
        res = out["result"]
        print(f"  {rec['name']:<28} {'/'.join(res['classification']):<24} "
              f"risk {res['risk_score']:>3} {res['risk_level']:<8} notes: {'; '.join(out['notes'])}")


def cmd_status(args):
    from . import jobqueue
    print(json.dumps(jobqueue.stats(jobqueue.client()), indent=2))


def cmd_dead(args):
    from . import jobqueue
    for msg_id, f in jobqueue.dead_letters(jobqueue.client()):
        print(msg_id, f.get("job_id"), "attempts", f.get("attempts"), f.get("reason"))


def cmd_requeue(args):
    from . import jobqueue
    print("requeued", jobqueue.requeue_dead(jobqueue.client()), "dead-lettered jobs")


def cmd_eval_bert(args):
    from . import evaluate
    evaluate.main(args.models.split(","), args.data)


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m dspm")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db", help="create the PostgreSQL tables").set_defaults(fn=cmd_init_db)
    s = sub.add_parser("scan", help="discover files and queue jobs")
    s.add_argument("--no-queue", action="store_true")
    s.add_argument("--force", action="store_true", help="queue files even if already processed")
    s.set_defaults(fn=cmd_scan)
    w = sub.add_parser("worker", help="process queued jobs through the LangGraph workflow")
    w.add_argument("--name", default="worker-1")
    w.add_argument("--drain", action="store_true", help="exit when the queue is empty")
    w.set_defaults(fn=cmd_worker)
    sub.add_parser("run-once", help="scan and process inline, no queue").set_defaults(fn=cmd_run_once)
    sub.add_parser("status", help="queue statistics").set_defaults(fn=cmd_status)
    sub.add_parser("dead", help="list dead-lettered jobs").set_defaults(fn=cmd_dead)
    sub.add_parser("requeue", help="move dead letters back to the queue").set_defaults(fn=cmd_requeue)
    e = sub.add_parser("eval-bert", help="evaluate candidate BERT models on labeled data")
    e.add_argument("--models", required=True, help="comma-separated Hugging Face model names")
    e.add_argument("--data", default=None, help="path to a JSONL file of labeled documents")
    e.set_defaults(fn=cmd_eval_bert)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
