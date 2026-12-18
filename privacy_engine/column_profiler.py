"""
Column Profiler
=================
Spec ref: extends v2 spec section 8 beyond its original financial-
transaction shape (amount/merchant/date). Built after testing showed the
original amount_field/merchant_field/date_field-based tiering couldn't
handle academic (Subject/Grade/Credits), medical (test/result), legal,
HR, or other non-financial tabular data — it either refused via
FieldMappingError or missed the point of the data entirely.

This module classifies each column of a structured table (CSV/PDF-table)
into one of four types, without any assumption about what domain the
document belongs to:

  - SENSITIVE:   identity data — must never appear raw in any tier.
                 Determined by header label rules + cell-value sampling,
                 not by hardcoded "amount/merchant/date" column names.
  - NUMERIC:     mostly-numeric values — can be summed/averaged (Tier A)
                 or range-bucketed (Tier B).
  - DATE:        mostly-date values — can be bucketed to week/month.
  - CATEGORICAL: everything else (text, codes, grades, subjects,
                 diagnoses, clause types, property IDs that aren't
                 flagged sensitive, ...). Kept as-is in both tiers by
                 default, since minimizing meaning-bearing categorical
                 content is usually what the user is actually asking
                 about (the domain-general analogue of "the AI needs the
                 amount, not the account number").

No column is assumed to be "the" amount or "the" merchant — that
assumption is exactly what made the original design financial-only.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field as dc_field
from datetime import datetime

from .detectors.contextual_detector import sensitive_field_names
from .detectors.structured_detector import detect_structured
from .generalizer import _DATE_FORMATS

_SAMPLE_SIZE = 8  # how many cell values to sample per column for classification

# Header patterns that indicate identity data even without an ID-number
# shape — e.g. "Employee Name", "Patient Name", "Student Name". Deliberately
# does NOT match merchant/vendor/company/business-style "name" columns,
# consistent with the spec's stance (section 7) that merchant identity is
# generally not sensitive — those stay categorical/content, not redacted.
_NAME_HEADER_PATTERN = re.compile(
    r"^(?!.*(?:merchant|vendor|company|business|payee|store|shop|brand)).*\bname\b", re.IGNORECASE
)

# Column headers that name a PERSON by role without the word "name" —
# found on a realistic insurance agent's register, where the "Nominee"
# column (24 family members' names) was classified as plain categorical
# content and five of those names reached the AI raw in the row tier
# (NER caught the others only by luck). Role headers are deterministic
# evidence; they must not depend on NER.
_PERSON_ROLE_HEADER_PATTERN = re.compile(
    r"^\s*(?:nominee|appointee|guardian|beneficiary|insured|life\s*assured|policy\s*holder|policyholder|"
    r"account\s*holder|card\s*holder|proposer|father|mother|spouse|husband|wife|parent|student|candidate|"
    r"patient|employee|customer|client|tenant|landlord|owner|applicant|claimant|passenger|guest|"
    r"doctor|physician|referred\s*by|prepared\s*by|agent)s?(?:'s)?\s*$",
    re.IGNORECASE,
)

# Structured-PII entity types that indicate a column is sensitive if found
# in sampled cell values, regardless of header wording.
_SENSITIVE_STRUCTURED_TYPES = {
    "BANK_ACCOUNT", "IFSC", "GSTIN", "CARD_NUMBER", "PAN_INDIA",
    "AADHAAR_INDIA", "PHONE", "EMAIL", "API_KEY_LIKE",
}


# Numeric-looking identifiers: summing "Subject Code" (101+085+041...) or
# bucketing a PIN code is meaningless. Seen on a realistic marksheet, where
# the aggregate reported "Code: 188 (avg 94.0)". They stay categorical.
_CODE_HEADER = re.compile(r"(?i)(?:\bcode\b|\bid\b|\bno\.?$|\bnumber\b|\bpin\b|\bzip\b|\byear\b$)")


@dataclass
class ColumnProfile:
    numeric: list[str] = dc_field(default_factory=list)
    date: list[str] = dc_field(default_factory=list)
    sensitive: dict[str, str] = dc_field(default_factory=dict)  # column -> entity_type
    categorical: list[str] = dc_field(default_factory=list)
    # Long free-text columns (bank narrations, notes, remarks). Never used
    # as a group key; in the row tier each cell gets full span-level
    # detection + redaction (see engine.py) instead of either passing
    # through raw or being replaced wholesale.
    free_text: list[str] = dc_field(default_factory=list)



def _is_numeric(values: list[str]) -> bool:
    if not values:
        return False
    hits = 0
    for v in values:
        cleaned = v.replace(",", "").replace("₹", "").replace("$", "").strip()
        try:
            float(cleaned)
            hits += 1
        except (ValueError, TypeError):
            continue
    return hits / len(values) >= 0.7


def _is_date(values: list[str]) -> bool:
    if not values:
        return False
    hits = 0
    for v in values:
        for fmt in _DATE_FORMATS:
            try:
                datetime.strptime(v.strip(), fmt)
                hits += 1
                break
            except (ValueError, TypeError):
                continue
    return hits / len(values) >= 0.7


def _is_sensitive_by_content(values: list[str]) -> str | None:
    """Sample cell values for structured PII shapes regardless of header
    wording — catches columns with unhelpful headers like 'Contact'
    instead of 'Phone'.

    Only counts a hit that IS the cell (covers most of it). A real bank
    statement's Narration column ("UPI/619234871234/Swiggy/swiggy@axisbank/
    SWIGGY") contains a 12-digit UPI reference that matches the account-
    number shape; treating that as "this column is account numbers"
    pseudonymized every narration wholesale, so the AI could no longer see
    a single merchant. Partial hits are handled per cell instead (see
    _is_free_text and engine.py)."""
    for v in values:
        core = len(v.strip())
        for ent in detect_structured(v):
            if ent.entity_type in _SENSITIVE_STRUCTURED_TYPES and core and len(ent.text.strip()) >= 0.8 * core:
                return ent.entity_type
    return None


def _is_free_text(values: list[str]) -> bool:
    """Long, multi-token cells: narrations, notes, remarks, descriptions."""
    if not values:
        return False
    long_cells = [v for v in values if len(v.strip()) >= 25 and re.search(r"[\s/]", v.strip())]
    return len(long_cells) / len(values) >= 0.5


def _has_partial_sensitive(values: list[str]) -> bool:
    return any(
        ent.entity_type in _SENSITIVE_STRUCTURED_TYPES or ent.entity_type == "UPI_ID"
        for v in values
        for ent in detect_structured(v)
    )


def classify_columns(rows: list[dict], field_names: list[str]) -> ColumnProfile:
    """
    Classify every column in a structured table. This is the generic
    replacement for the old amount_field/merchant_field/date_field
    guessing — works for financial, academic, medical, HR, legal, or any
    other tabular domain without prior knowledge of its shape.
    """
    profile = ColumnProfile()

    # Header-based sensitive detection first (cheap, and matches the
    # existing contextual_detector rules — roll number, patient ID, PAN,
    # GSTIN, customer ID, etc.)
    header_sensitive = sensitive_field_names(field_names)

    for col in field_names:
        if not col:
            continue

        sample = [str(row.get(col, "")) for row in rows[:_SAMPLE_SIZE] if row.get(col)]

        if col in header_sensitive:
            profile.sensitive[col] = header_sensitive[col]
            continue

        if _PERSON_ROLE_HEADER_PATTERN.search(col):
            profile.sensitive[col] = "PERSON"
            continue

        if _NAME_HEADER_PATTERN.search(col):
            profile.sensitive[col] = "PERSON"
            continue

        content_sensitive_type = _is_sensitive_by_content(sample)
        if content_sensitive_type:
            profile.sensitive[col] = content_sensitive_type
            continue

        if _is_numeric(sample) and not _CODE_HEADER.search(col):
            profile.numeric.append(col)
        elif _is_date(sample):
            profile.date.append(col)
        elif _is_free_text(sample) or _has_partial_sensitive(sample):
            profile.free_text.append(col)
        else:
            profile.categorical.append(col)

    # Prefer lower-cardinality categorical columns first for grouping —
    # sort by number of distinct values observed in the sample rows.
    if len(profile.categorical) > 1:
        def cardinality(col: str) -> int:
            return len({str(row.get(col, "")) for row in rows})

        profile.categorical.sort(key=cardinality)

    return profile
