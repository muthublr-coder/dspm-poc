"""Central configuration. Values come from environment variables or a .env file."""
import logging
import os
from pathlib import Path


def _load_dotenv():
    """Tiny .env loader (KEY=VALUE lines). Real environment variables win."""
    for candidate in (Path.cwd() / ".env", Path.home() / "dspm-platform" / ".env"):
        if candidate.is_file():
            for line in candidate.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, val = line.partition("=")
                    os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))
            break


_load_dotenv()

BASE = Path(os.environ.get("DSPM_BASE", str(Path.home() / "SecurityData")))
INPUT, OUTPUT, LOGS = BASE / "Input", BASE / "Output", BASE / "Logs"
STAGING = OUTPUT / "staging"
INVENTORY = OUTPUT / "file_inventory.json"
FINDINGS_JSON = OUTPUT / "presidio_findings.json"
RESULTS_JSON = OUTPUT / "classification_results.json"
ALERTS_JSON = OUTPUT / "alerts.json"

SOURCE_ID = os.environ.get("DSPM_SOURCE_ID", "LOCAL-INPUT")
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
DATABASE_URL = os.environ.get("DATABASE_URL", "")  # empty = JSON files only
SPACY_MODEL = os.environ.get("SPACY_MODEL", "en_core_web_lg")
BERT_MODEL = os.environ.get("BERT_MODEL", "")  # empty = BERT step disabled

SUPPORTED_TEXT = {".pdf", ".docx", ".xlsx", ".csv", ".txt"}
SUPPORTED_IMAGES = {".png", ".jpg", ".jpeg", ".tif", ".tiff"}
SUPPORTED = SUPPORTED_TEXT | SUPPORTED_IMAGES
MAX_BYTES = int(os.environ.get("DSPM_MAX_BYTES", 50 * 1024 * 1024))

# OCR limits: protect the server from huge scanned documents.
OCR_MAX_PAGES = int(os.environ.get("DSPM_OCR_MAX_PAGES", 20))
OCR_DPI = int(os.environ.get("DSPM_OCR_DPI", 200))
OCR_MIN_CHARS_PER_PAGE = 20  # fewer characters than this = treat the page as scanned

# Detection
THRESHOLD = 0.5
CHUNK = 100000

# Queue (guide section 6 starting values)
STREAM = "dspm:jobs"
GROUP = "dspm-workers"
DEAD_STREAM = "dspm:dead"
MAX_ATTEMPTS = int(os.environ.get("DSPM_MAX_ATTEMPTS", 3))
RETRY_IDLE_MS = int(os.environ.get("DSPM_RETRY_IDLE_MS", 30000))
BATCH = int(os.environ.get("DSPM_BATCH", 5))


def ensure_dirs():
    for d in (INPUT, OUTPUT, LOGS, STAGING):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(STAGING, 0o700)


def setup_logging(name="dspm"):
    """Log to Logs/<name>.log. Never log document content or sensitive values."""
    ensure_dirs()
    logger = logging.getLogger("dspm")
    if not logger.handlers:
        handler = logging.FileHandler(LOGS / f"{name}.log")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
