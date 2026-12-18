"""
Document Parser
================
Extracts raw text / structured rows from user-provided files.

Spec ref: privacy_preserving_mcp_spec_v2.md, sections 4 and 6.

IMPORTANT: this module runs *inside the sandbox* (see sandbox/README.md).
It must never write extracted content anywhere outside the working
directory handed to it, and must never make a network call.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ParsedDocument:
    """Normalized output of parsing, regardless of source format."""

    doc_type: str  # "csv" | "text" | "pdf" | "xlsx" | "docx" | "image"
    raw_text: str  # full extracted text (used for NER/PII scanning — includes table content)
    rows: list[dict] = field(default_factory=list)  # structured rows, if any
    field_names: list[str] = field(default_factory=list)  # column/table headers, for contextual detection
    narrative_text: str = ""  # prose only, excluding table dump — see engine.py for why this is kept separate


class ParseError(Exception):
    pass


def parse_document(path: str | Path) -> ParsedDocument:
    """Dispatch to the right parser based on file extension."""
    path = Path(path)
    if not path.exists():
        raise ParseError(f"File not found: {path}")

    suffix = path.suffix.lower()
    if suffix == ".csv":
        return _parse_csv(path)
    if suffix in (".txt", ".md"):
        return _parse_text(path)
    if suffix == ".pdf":
        return _parse_pdf(path)
    if suffix in (".xlsx", ".xlsm"):
        return _parse_xlsx(path)
    if suffix == ".docx":
        return _parse_docx(path)
    if suffix in (".png", ".jpg", ".jpeg", ".tiff", ".bmp"):
        # Real gap found during testing: ocr.py already supports these
        # extensions directly, but this dispatcher used to reject them
        # before OCR ever got a chance to run — a scanned receipt uploaded
        # as a plain image would fail immediately with "unsupported file
        # type" instead of being OCR'd. Route it through OCR here; the
        # caller (engine.py) doesn't need needs_ocr() for this case since
        # an image file always needs OCR.
        from .ocr import ocr_document

        text = ocr_document(path)
        return ParsedDocument(doc_type="image", raw_text=text, rows=[], field_names=[])

    raise ParseError(
        f"Unsupported file type '{suffix}'. Supported: .csv, .txt, .pdf, "
        f".xlsx/.xlsm, .docx, .png/.jpg/.jpeg/.tiff/.bmp (via OCR)."
    )


def _parse_csv(path: Path) -> ParsedDocument:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        field_names = reader.fieldnames or []
        rows = [dict(r) for r in reader]

    # Reconstruct a flat text view too, since PII/NER detection scans raw_text
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=field_names)
    writer.writeheader()
    writer.writerows(rows)

    return ParsedDocument(doc_type="csv", raw_text=buf.getvalue(), rows=rows, field_names=field_names)


def _parse_text(path: Path) -> ParsedDocument:
    text = path.read_text(encoding="utf-8", errors="replace")
    return ParsedDocument(doc_type="text", raw_text=text, rows=[], field_names=[], narrative_text=text)


def _parse_pdf(path: Path) -> ParsedDocument:
    try:
        import pdfplumber
    except ImportError as e:  # pragma: no cover
        raise ParseError("pdfplumber is required for PDF parsing") from e

    text_chunks: list[str] = []
    narrative_chunks: list[str] = []
    rows: list[dict] = []
    field_names: list[str] = []

    with pdfplumber.open(path) as pdf:
        for page in pdf.pages:
            page_text = page.extract_text() or ""
            text_chunks.append(page_text)

            # Phase 3: separate prose from table content using word-level
            # bounding boxes, rather than leaving narrative_text empty for
            # every PDF (the Phase 2 fallback — see docs/ARCHITECTURE.md
            # "PDF prose/table separation"). pdfplumber's text extraction
            # doesn't distinguish prose from table cells by itself, but it
            # does expose each table's bounding box (find_tables()) and
            # each word's position (extract_words()) — words whose
            # position falls inside a table's bbox are table content;
            # everything else is prose. This only helps when a table has
            # a detectable bounding box (ruled/bordered tables); borderless
            # tables may still leak into narrative_text, which is safe
            # (the narrative redaction pass runs full detection on it
            # too) but not perfectly separated.
            table_bboxes = [t.bbox for t in page.find_tables()]
            words = page.extract_words()
            prose_words = [
                w for w in words
                if not any(
                    bx0 <= w["x0"] and w["x1"] <= bx1 and by0 <= w["top"] and w["bottom"] <= by1
                    for bx0, by0, bx1, by1 in table_bboxes
                )
            ]
            if prose_words:
                narrative_chunks.append(_words_to_lines(prose_words))

            # Try to pull tables (common in bank statements) as structured rows
            for table in page.extract_tables():
                if not table or len(table) < 2:
                    continue
                headers = [h.strip() if h else f"col_{i}" for i, h in enumerate(table[0])]
                if not field_names:
                    field_names = headers
                for raw_row in table[1:]:
                    rows.append(dict(zip(headers, raw_row)))

    # If the PDF had no extractable text at all, it's likely a scanned image —
    # caller should fall back to OCR (see ocr.py).
    raw_text = "\n".join(text_chunks)
    narrative_text = "\n".join(narrative_chunks)
    return ParsedDocument(
        doc_type="pdf", raw_text=raw_text, rows=rows, field_names=field_names, narrative_text=narrative_text
    )


def _words_to_lines(words: list[dict]) -> str:
    """Reconstruct approximate line breaks from word positions (grouping
    by vertical position) so narrative_text reads as prose, not one long
    run-on line."""
    if not words:
        return ""
    lines: list[list[dict]] = []
    current_line: list[dict] = [words[0]]
    for w in words[1:]:
        if abs(w["top"] - current_line[-1]["top"]) < 3:  # same line, within tolerance
            current_line.append(w)
        else:
            lines.append(current_line)
            current_line = [w]
    lines.append(current_line)
    return "\n".join(" ".join(w["text"] for w in line) for line in lines)


def _parse_xlsx(path: Path) -> ParsedDocument:
    """
    Phase 2: Excel input (spec section 17 roadmap). Reads the first
    worksheet as a table (header row + data rows), same shape as CSV —
    feeds straight into the same column_profiler/aggregator pipeline with
    no special-casing needed downstream. Additional worksheets are
    appended to raw_text as plain text so their content still passes
    through detection, even though only the first sheet becomes
    structured rows (matches the CSV/PDF-table precedent of "one primary
    table per document" already established elsewhere in this codebase).
    """
    try:
        import openpyxl
    except ImportError as e:
        raise ParseError("openpyxl is required for .xlsx parsing (`pip install openpyxl`).") from e

    wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
    sheet_names = wb.sheetnames
    if not sheet_names:
        raise ParseError(f"Workbook has no worksheets: {path}")

    primary = wb[sheet_names[0]]
    all_rows = [r for r in primary.iter_rows(values_only=True) if r is not None and any(_filled(v) for v in r)]
    if not all_rows:
        wb.close()
        return ParsedDocument(doc_type="xlsx", raw_text="", rows=[], field_names=[])

    header_idx = _find_header_row(all_rows)
    header_row = all_rows[header_idx]
    width = max(i for i, v in enumerate(header_row) if _filled(v)) + 1
    field_names = [str(h).strip() if _filled(h) else f"col_{i}" for i, h in enumerate(header_row[:width])]

    # Real bank/insurer/school exports put a header BLOCK above the table
    # ("Account Holder: ...", "Account Number: ...", "IFSC: ...") and a
    # footer below it ("Closing Balance", "computer generated statement").
    # The first version of this parser took row 1 as the header
    # unconditionally: on a real bank export the bank's NAME became the
    # first column header, every other column became col_1..col_6, and the
    # holder-detail lines were treated as transactions. Those preamble and
    # footer lines are prose, so they go to narrative_text, which gets
    # the full narrative detect-and-redact pass in engine.py.
    narrative_lines = [_row_to_line(r) for r in all_rows[:header_idx]]
    rows: list[dict] = []
    text_chunks: list[str] = [",".join(field_names)]

    for raw_row in all_rows[header_idx + 1 :]:
        cells = list(raw_row[:width]) + [None] * max(0, width - len(raw_row))
        filled = sum(1 for v in cells if _filled(v))
        overflow = any(_filled(v) for v in raw_row[width:])
        if overflow or (width >= 4 and filled < 3 and filled / width < 0.5):
            narrative_lines.append(_row_to_line(raw_row))
            continue
        row_dict = {field_names[i]: ("" if v is None else v) for i, v in enumerate(cells)}
        rows.append(row_dict)
        text_chunks.append(",".join(str(v) for v in row_dict.values()))
    text_chunks = narrative_lines + text_chunks

    # Any additional worksheets: include as plain text only (not
    # structured rows) so their content is still scanned for PII even
    # though the tiered aggregator only operates on the primary table.
    for extra_name in sheet_names[1:]:
        sheet = wb[extra_name]
        text_chunks.append(f"\n[Sheet: {extra_name}]")
        for raw_row in sheet.iter_rows(values_only=True):
            if raw_row is None or all(v is None for v in raw_row):
                continue
            text_chunks.append(",".join(str(v) for v in raw_row if v is not None))

    wb.close()
    return ParsedDocument(
        doc_type="xlsx",
        raw_text="\n".join(text_chunks),
        rows=rows,
        field_names=field_names,
        narrative_text="\n".join(narrative_lines),
    )


def _filled(v) -> bool:
    return v is not None and str(v).strip() != ""


def _row_to_line(raw_row) -> str:
    return " ".join(str(v).strip() for v in raw_row if _filled(v))


def _find_header_row(all_rows: list[tuple]) -> int:
    """
    Locate the table's header row in a sheet that may start with a free-form
    preamble. The header is the first row that (a) fills at least 3 cells
    and at least 60% of the widest row, (b) consists of text labels, not
    numbers, and (c) is followed by a row of similar width. Falls back to
    row 0, preserving the old behaviour for plain tables.
    """
    widest = max(sum(1 for v in r if _filled(v)) for r in all_rows)
    if sum(1 for v in all_rows[0] if _filled(v)) >= 0.6 * widest:
        return 0  # ordinary table: no preamble, never second-guess row 0
    for i, r in enumerate(all_rows[:-1]):
        cells = [v for v in r if _filled(v)]
        if len(cells) < 3 or len(cells) < 0.6 * widest:
            continue
        if any(isinstance(v, (int, float)) for v in cells):
            continue
        nxt = sum(1 for v in all_rows[i + 1] if _filled(v))
        if nxt >= 0.5 * len(cells):
            return i
    return 0


def _parse_docx(path: Path) -> ParsedDocument:
    """
    Phase 2: Word input (spec section 17 roadmap). Extracts paragraph
    text (feeds the free-text pseudonymization path — same as a narrative
    PDF or .txt document) and any tables (feeds the tiered
    aggregation/row path — same as a CSV or a PDF-embedded table). A
    document can reasonably have both narrative text (e.g. a cover letter
    paragraph) and a table (e.g. an attached ledger) — this captures both
    rather than assuming a Word doc is purely one shape or the other.
    """
    try:
        import docx
    except ImportError as e:
        raise ParseError("python-docx is required for .docx parsing (`pip install python-docx`).") from e

    document = docx.Document(str(path))

    narrative_chunks = [p.text for p in document.paragraphs if p.text.strip()]
    text_chunks = list(narrative_chunks)

    rows: list[dict] = []
    field_names: list[str] = []
    for table in document.tables:
        if not table.rows:
            continue
        header_cells = [c.text.strip() for c in table.rows[0].cells]
        if not field_names:
            field_names = header_cells
        for row in table.rows[1:]:
            cells = [c.text for c in row.cells]
            rows.append(dict(zip(header_cells, cells)))
            text_chunks.append(",".join(cells))

    return ParsedDocument(
        doc_type="docx",
        raw_text="\n".join(text_chunks),
        rows=rows,
        field_names=field_names,
        narrative_text="\n".join(narrative_chunks),
    )


def needs_ocr(parsed: ParsedDocument) -> bool:
    """Heuristic: a PDF with almost no extractable text is probably scanned."""
    return parsed.doc_type == "pdf" and len(parsed.raw_text.strip()) < 20
