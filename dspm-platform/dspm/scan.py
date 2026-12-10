"""Discovery: enumerate files, collect metadata, fingerprint, extract text to staging."""
import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .extract import extract_text

log = logging.getLogger("dspm")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def file_id_for(path):
    """Stable id derived from the path, so a file keeps its id when its content changes."""
    return "FILE-" + hashlib.sha1(str(path).encode()).hexdigest()[:12]


def staged_path(content_hash):
    return config.STAGING / (content_hash + ".txt")


def load_staged_text(content_hash):
    p = staged_path(content_hash)
    return p.read_text() if p.exists() else None


def scan_file(path, previous=None):
    """Scan one file and return its inventory record. Extracted text goes to staging."""
    config.ensure_dirs()
    p = Path(path)
    st = p.stat()
    rec = {
        "file_id": file_id_for(p), "source_id": config.SOURCE_ID,
        "path": str(p), "name": p.name, "extension": p.suffix.lower(),
        "size_bytes": st.st_size,
        "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    if p.suffix.lower() not in config.SUPPORTED:
        rec["status"] = "unsupported"
        return rec
    if st.st_size > config.MAX_BYTES:
        rec["status"] = "skipped_too_large"
        return rec
    try:
        rec["sha256"] = sha256(p)
        if not previous:
            rec["change"] = "new"
        elif previous.get("sha256") == rec["sha256"]:
            rec["change"] = "unchanged"
        else:
            rec["change"] = "modified"
        text, method, ocr_pages = extract_text(p)
        rec["extraction_method"], rec["ocr_pages"] = method, ocr_pages
        rec["chars_extracted"] = len(text)
        if text.strip():
            rec["status"] = "ok"
            sp = staged_path(rec["sha256"])
            sp.write_text(text)
            os.chmod(sp, 0o600)
        else:
            rec["status"] = "no_text"  # even OCR found nothing: needs manual review
    except Exception as exc:
        rec["status"] = "error"
        rec["error"] = type(exc).__name__
        log.error("scan failed file=%s error=%s", p.name, type(exc).__name__)
    log.info("scanned %s status=%s method=%s", p.name, rec.get("status"), rec.get("extraction_method"))
    return rec


def load_inventory():
    if config.INVENTORY.exists():
        return {r["path"]: r for r in json.loads(config.INVENTORY.read_text())}
    return {}


def scan_folder(folder=None):
    """Scan every file under the folder. Returns the list of records."""
    config.ensure_dirs()
    folder = Path(folder or config.INPUT)
    old = load_inventory()
    records = []
    for p in sorted(folder.rglob("*")):
        if p.is_file():
            if p.suffix.lower() not in config.SUPPORTED:
                log.info("skipped unsupported: %s", p.name)
                continue
            records.append(scan_file(p, old.get(str(p))))
    config.INVENTORY.write_text(json.dumps(records, indent=2))
    return records


def main():
    config.setup_logging("discovery")
    records = scan_folder()
    print("Scanned", len(records), "files ->", config.INVENTORY)
    for r in records:
        print(" ", r["name"], "|", r.get("status"), "|", r.get("extraction_method", "-"),
              "| ocr_pages", r.get("ocr_pages", 0), "|", r.get("change", "-"))


if __name__ == "__main__":
    main()
