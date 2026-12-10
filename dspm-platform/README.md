# DSPM platform (proof of concept)

Open-source, AI-assisted Data Security Posture Management: scans files, finds sensitive data
(PII, PCI, PHI, financial, confidential) with Presidio, OCRs scanned documents with Tesseract,
queues work in Redis Streams, runs a LangGraph workflow, scores risk with a policy engine,
stores results in PostgreSQL (positions only, never values) and exposes tools over MCP.

Tested end to end on a fresh Python 3.13 environment and on Ubuntu with Python 3.14, Redis, PostgreSQL and Tesseract.

## Install (Ubuntu or Debian, one command)
    git clone <your-repo-url> dspm-platform && cd dspm-platform
    bash deploy.sh --demo

`deploy.sh` installs Redis, PostgreSQL, Tesseract and Poppler, creates the database and a private `.env`
with generated passwords, builds a Python virtual environment, installs the packages and the spaCy
`en_core_web_lg` model (about 400 MB), creates the tables, and with `--demo` creates fake sample files
and prints the findings report. Use `bash deploy.sh` without `--demo` for a clean install. Safe to re-run.
Needs sudo, internet access and about 3 GB of disk.

Afterwards, for each new terminal:  `cd dspm-platform && source .venv/bin/activate`
Put files to check in `~/SecurityData/Input`.

## Commands (inside the venv, from the project folder)
    python -m dspm init-db                 create PostgreSQL tables
    python -m dspm scan                    scan Input folder (OCR for scanned files), queue jobs in Redis
    python -m dspm worker --drain          process queued jobs via the LangGraph workflow
    python -m dspm status | dead | requeue
    python -m dspm run-once                scan + process without the queue
    python -m dspm.report [name]           masked findings per file
    python -m dspm.mcp_client_demo         call the MCP tools over stdio
    python -m dspm.mcp_server --http --port 8765   (needs DSPM_MCP_TOKEN in .env)
    python -m dspm eval-bert --models a,b [--data labeled.jsonl]

BERT is off until BERT_MODEL is set in .env (`pip install torch --index-url https://download.pytorch.org/whl/cpu; pip install transformers`).

## Risk policy
Score = 40% sensitivity + 30% exposure + 20% location + 10% confidence.
Levels: Low 0-29, Medium 30-59, High 60-79, Critical 80-100. Alerts at High and Critical.

## Notes
- Only entity types and positions are stored, never the sensitive values.
- `.env` holds secrets and is git-ignored. Never commit it.
- The built-in BERT evaluation data is synthetic; evaluate with your own labelled files before relying on it.
- `tools/make_samples.py` creates fake test files. `tools/make_echo.py` prints paste-ready commands to rebuild the files on a server with no file upload.
