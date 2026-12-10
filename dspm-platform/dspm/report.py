"""Show what sensitive data was found in each file.  python -m dspm.report [filename-substring]
Values are masked: only the entity type, score and a partly hidden snippet are printed."""
import sys
from . import config, db
from .extract import extract_text


def mask(s):
    s = " ".join(s.split())
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * (len(s) - 4) + s[-2:]


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ""
    with db.connect() as conn:
        files = conn.execute(
            """SELECT f.file_id, f.name, f.path, f.content_hash, r.risk_level, r.risk_score
               FROM file_inventory f LEFT JOIN risk_assessments r
                 ON r.file_id = f.file_id AND r.content_hash = f.content_hash
               WHERE f.name ILIKE %s ORDER BY r.risk_score DESC NULLS LAST""", (f"%{flt}%",)).fetchall()
        for fid, name, path, chash, level, score in files:
            rows = conn.execute(
                """SELECT entity_type, category, start_offset, end_offset, score
                   FROM presidio_findings WHERE file_id=%s AND content_hash=%s
                   ORDER BY start_offset""", (fid, chash)).fetchall()
            print(f"\n=== {name}   risk={level} {score}   findings={len(rows)}")
            if not rows:
                print("    no sensitive data detected")
                continue
            try:
                text = extract_text(path)[0]
            except Exception as exc:
                text = ""
                print("    (could not re-read file:", type(exc).__name__, ")")
            for et, cat, s, e, sc in rows:
                print(f"    {et:<20} {cat:<13} score={sc:.2f}  {mask(text[s:e]) if text else ''}")


if __name__ == "__main__":
    main()
