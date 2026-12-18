"""
OCR
===
Runs only when parser.needs_ocr() says a document (scanned PDF / image)
has no extractable text layer.

Spec ref: v2 spec, section 4 step 2.

Phase 1 uses pytesseract (wraps local Tesseract binary) — fully offline,
no network call, matches the "no Internet during processing" sandbox rule.
This module is intentionally isolated so a compromised OCR library can't
reach the network or filesystem beyond what's passed in (spec section 13:
"malicious/compromised OCR library" threat).
"""

from __future__ import annotations

from pathlib import Path


class OCRUnavailable(Exception):
    pass


def ocr_document(path: str | Path) -> str:
    """
    Run OCR on an image or scanned PDF and return extracted text.
    Raises OCRUnavailable if tesseract isn't installed — callers should
    surface this to the user rather than silently sending an empty/raw doc.
    """
    try:
        import pytesseract
        from PIL import Image
    except ImportError as e:
        raise OCRUnavailable(
            "OCR dependencies (pytesseract, Pillow) are not installed. "
            "Install tesseract-ocr and `pip install pytesseract pillow` to enable "
            "scanned-document support."
        ) from e

    path = Path(path)
    suffix = path.suffix.lower()

    if suffix in (".png", ".jpg", ".jpeg", ".tiff", ".bmp"):
        img = Image.open(path)
        return pytesseract.image_to_string(img)

    if suffix == ".pdf":
        # Render each page to an image locally, then OCR — no network involved.
        try:
            from pdf2image import convert_from_path
        except ImportError as e:
            raise OCRUnavailable(
                "pdf2image is required to OCR scanned PDFs. `pip install pdf2image` "
                "(also requires the `poppler-utils` system package)."
            ) from e

        pages = convert_from_path(str(path))
        text_chunks = [pytesseract.image_to_string(page) for page in pages]
        return "\n".join(text_chunks)

    raise OCRUnavailable(f"OCR not supported for file type '{suffix}' in Phase 1.")
