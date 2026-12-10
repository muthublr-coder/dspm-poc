"""Text extraction for each supported file type, with a Tesseract OCR fallback."""
import csv
import logging
from pathlib import Path

from . import config

log = logging.getLogger("dspm")


def _ocr_image(image):
    import pytesseract
    return pytesseract.image_to_string(image)


def _ocr_pdf_page(path, page_number):
    """OCR a single PDF page (1-based). Returns text, or '' on failure."""
    from pdf2image import convert_from_path
    images = convert_from_path(str(path), dpi=config.OCR_DPI,
                               first_page=page_number, last_page=page_number)
    return "\n".join(_ocr_image(img) for img in images)


def extract_pdf(path):
    """Use embedded text per page; OCR only the pages that have (almost) none."""
    from pypdf import PdfReader
    reader = PdfReader(path)
    parts, ocr_pages = [], 0
    for number, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""
        if len(text.strip()) < config.OCR_MIN_CHARS_PER_PAGE and ocr_pages < config.OCR_MAX_PAGES:
            try:
                ocr_text = _ocr_pdf_page(path, number)
                if len(ocr_text.strip()) > len(text.strip()):
                    text = ocr_text
                    ocr_pages += 1
            except Exception as exc:  # OCR is best effort; never log content
                log.warning("ocr failed page=%s error=%s", number, type(exc).__name__)
        parts.append(text)
    return "\n".join(parts), ("ocr" if ocr_pages else "text"), ocr_pages


def extract_image(path):
    from PIL import Image
    with Image.open(path) as img:
        return _ocr_image(img), "ocr", 1


def extract_docx(path):
    import docx
    d = docx.Document(path)
    parts = [p.text for p in d.paragraphs]
    for table in d.tables:
        for row in table.rows:
            parts.append(" | ".join(c.text for c in row.cells))
    return "\n".join(parts)


def extract_xlsx(path):
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    out = []
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            out.append(" | ".join("" if v is None else str(v) for v in row))
    return "\n".join(out)


def extract_csv(path):
    with open(path, newline="", errors="replace") as f:
        return "\n".join(" | ".join(r) for r in csv.reader(f))


def extract_text(path):
    """Return (text, method, ocr_pages). method is 'text' or 'ocr'."""
    path = Path(path)
    ext = path.suffix.lower()
    if ext == ".pdf":
        return extract_pdf(path)
    if ext in config.SUPPORTED_IMAGES:
        return extract_image(path)
    if ext == ".docx":
        return extract_docx(path), "text", 0
    if ext == ".xlsx":
        return extract_xlsx(path), "text", 0
    if ext == ".csv":
        return extract_csv(path), "text", 0
    return path.read_text(errors="replace"), "text", 0
