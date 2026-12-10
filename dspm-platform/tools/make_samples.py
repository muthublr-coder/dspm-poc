#!/usr/bin/env python3
"""Create FAKE sample files in ~/SecurityData/Input so the pipeline can be demonstrated.
All names, card numbers and account numbers below are invented test values.
Creates: contract_sample.txt, patient_sample.txt, payments_sample.csv (text files),
scan_test.png / scan_test.pdf (scanned image with sensitive text, needs OCR),
scan_clean.png / scan_clean.pdf (scanned image with harmless text)."""
import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

DEST = Path(os.environ.get("DSPM_BASE", str(Path.home() / "SecurityData"))) / "Input"
DEST.mkdir(parents=True, exist_ok=True)

(DEST / "contract_sample.txt").write_text(
    "CONFIDENTIAL - Do not distribute\n"
    "Employment agreement for Jordan Ellis.\n"
    "Annual salary: USD 185,000 paid to bank account 123456789012.\n"
    "This agreement is Confidential and Proprietary.\n")
(DEST / "patient_sample.txt").write_text(
    "Patient record\n"
    "Name: Maria Gonzalez   DOB: 03/14/1982\n"
    "Diagnosis: type 2 diabetes and hypertension. Prescribed metformin.\n"
    "Contact: maria.gonzalez@example.com, phone 415-555-0132\n"
    "History of cancer; follow-up with oncology scheduled.\n")
(DEST / "payments_sample.csv").write_text(
    "customer,card_number,expiry\n"
    "Daniel Okafor,4111 1111 1111 1111,09/29\n"
    "Priya Raman,5500 0000 0000 0004,11/28\n")


def font(size):
    for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"):
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default(size=size)


def scan(name, lines):
    img = Image.new("RGB", (1700, 400 + 70 * len(lines)), "white")
    d = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        d.text((80, 120 + 70 * i), line, fill="black", font=font(44))
    img.save(DEST / f"{name}.png")
    img.save(DEST / f"{name}.pdf")          # image-only PDF: forces the OCR path


scan("scan_test", [
    "CONFIDENTIAL - PATIENT BILLING",
    "Patient: Robert Chen, diagnosed with diabetes and cancer.",
    "Prescribed insulin for hypertension.",
    "Card number 4111 1111 1111 1111 expires 09/29.",
])
scan("scan_clean", [
    "Office newsletter",
    "The team lunch is on Friday at noon.",
    "Please bring a mug for the coffee machine.",
    "The meeting room has a new projector.",
])
print("Created sample files in", DEST)
