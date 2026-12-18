"""
Structured-Data Detection
==========================
Spec ref: v2 spec, section 6 — deterministic-pattern layer that catches
identifiers an ML/NER detector often misses: account numbers, card
numbers, IFSC/SWIFT codes, government IDs, etc.

Kept separate from pii_detector.py deliberately — NER and regex fail in
different ways, and the spec's whole point (section 6, 26) is that no
single technique is trusted alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class StructuredEntity:
    entity_type: str
    text: str
    start: int
    end: int
    source: str = "structured"


# Each pattern is deliberately specific to reduce false positives that would
# otherwise flood the consent screen (spec section 5: consent layer must
# show a *useful* diff, not noise).
_PATTERNS: list[tuple[str, str]] = [
    ("BANK_ACCOUNT", r"\b\d{9,18}\b"),  # generic account-number-length digit run
    ("IFSC", r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),  # Indian IFSC code format
    ("GSTIN", r"\b\d{2}[A-Z]{5}\d{4}[A-Z]\d[A-Z\d]\d\b"),  # Indian GST identification number (15 chars)
    ("SWIFT", r"\b[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?\b"),
    ("CARD_NUMBER", r"\b(?:\d[ -]*?){13,16}\b"),
    # Masked card numbers as printed in real bank narrations
    # ("ATW/416021XXXXXX7781/KOTHRUD PUNE"). The BIN + last four digits
    # together identify the card, and neither the 13-16-digit pattern nor
    # Luhn can match them because of the X/* run. Found leaking raw from a
    # realistic savings-account statement.
    ("CARD_NUMBER", r"\b\d{4,6}[ -]?[Xx*]{4,8}[ -]?\d{4}\b"),
    ("UPI_ID", r"(?<![\w.])[A-Za-z0-9._\-]{2,}@[A-Za-z]{2,20}\b(?!\.[A-Za-z0-9])"),
    ("VEHICLE_PLATE", r"\b[A-Z]{2}[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}\b"),
    ("PASSPORT_LIKE", r"\b[A-PR-WY][1-9]\d{6}\b"),
    ("PAN_INDIA", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),  # Indian PAN (tax ID) format
    ("AADHAAR_INDIA", r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
    ("IP_ADDRESS", r"(?<![\d.])(?<!ersion )(?<!ersion: )(?<!release )(?<!build )(?<!\bv)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
    ("IP_ADDRESS", r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![\w:])"),
    ("PHONE", r"\b(?:\+?\d{1,3}[-.\s]?)?\d{10}\b"),
    ("PHONE", r"(?<![\w])(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"),
    ("PHONE", r"(?<![\w])\+\d{1,3}[\s-]?\d{4,5}[\s-]?\d{4,6}\b"),
    ("EMAIL", r"\b[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}\b"),
    ("API_KEY_LIKE", r"\b(?:sk|pk|rk|api|key|token|secret)[-_](?:[A-Za-z0-9]+[-_]){0,4}[A-Za-z0-9]{16,}\b"),
    ("API_KEY_LIKE", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("API_KEY_LIKE", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ("API_KEY_LIKE", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("API_KEY_LIKE", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("API_KEY_LIKE", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("API_KEY_LIKE", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    # Social/professional profile URLs — added after testing a resume
    # found "linkedin.com/in/rahulsharma" leaking raw. These embed a
    # unique, identity-linked handle even when no other PII pattern
    # matches the URL itself.
    ("SOCIAL_PROFILE", r"\b(?:linkedin\.com/in|github\.com|twitter\.com|x\.com)/[A-Za-z0-9_-]+\b"),
]

_COMPILED = [(etype, re.compile(pat)) for etype, pat in _PATTERNS]


def _luhn_valid(digits: str) -> bool:
    """Checksum validation for card numbers — cuts false positives on
    generic 13-16 digit runs (spec section 9: 'checksums' as a technique)."""
    digits = re.sub(r"[ -]", "", digits)
    if not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def detect_structured(text: str) -> list[StructuredEntity]:
    """Run all regex/checksum detectors over the text."""
    entities: list[StructuredEntity] = []

    for entity_type, pattern in _COMPILED:
        for m in pattern.finditer(text):
            value = m.group(0)

            # Extra validation for card numbers to avoid flooding on any
            # 13-16 digit run (e.g. long reference numbers).
            if entity_type == "CARD_NUMBER" and not re.search(r"[Xx*]", value) and not _luhn_valid(value):
                continue

            # The SWIFT/BIC shape (8 or 11 uppercase alphanumerics) matches
            # ANY 8- or 11-letter capitalised word. Real bank narrations are
            # all caps, so "ACME SOFTLABS PVT LTD" and "MSEDCL ELECTRICITY"
            # came out as "ACME SWIFT_001" / "MSEDCL SWIFT_004", destroying
            # the merchant names the user is asking about. Accept the match
            # only when it contains a digit or sits right after a SWIFT/BIC
            # label.
            if entity_type == "SWIFT" and not any(c.isdigit() for c in value):
                if not re.search(r"(?i)\b(?:swift|bic)\b[^\n]{0,15}$", text[max(0, m.start() - 25) : m.start()]):
                    continue

            entities.append(
                StructuredEntity(entity_type=entity_type, text=value, start=m.start(), end=m.end())
            )

    return entities
