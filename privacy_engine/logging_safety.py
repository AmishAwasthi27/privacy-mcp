"""
Logging Safety
===============
Spec ref: v2 spec, section 13 threat table — "Accidental application
logging."

FINDING (discovered during build, not hypothetical): Presidio's own
internal logger emits raw detected text at DEBUG level, e.g.:

    DEBUG:presidio-analyzer:Context list is: balance 1234567890 rahul account sharma

If any part of the application (or a library it depends on) is ever run
with DEBUG logging enabled — including accidentally, e.g. a developer
debugging locally, or a future dependency update that changes a default —
raw account numbers and names would be written straight to whatever log
sink is configured. This is a real instance of the threat, not a
theoretical one.

Fix: force every known third-party logger that touches document content
to WARNING or above, unconditionally, at import time — regardless of
whatever root logging level the host application sets. This must be
imported before any detector runs (see engine.py, pii_detector.py).
"""

from __future__ import annotations

import logging

# Every logger name that is known (from direct testing) or plausible (same
# dependency tree) to have access to raw extracted document text at DEBUG
# level. Add to this list if a future dependency is found to do the same —
# treat any new WARNING-suppressed logger discovery as a genuine finding,
# not a formality.
_CONTENT_TOUCHING_LOGGERS = [
    "presidio-analyzer",
    "presidio-anonymizer",
    "spacy",
    "pdfplumber",
    "pdfminer",
    "PIL",
    "pytesseract",
]

def enforce_safe_logging() -> None:
    """
    Force content-touching loggers to WARNING+ regardless of root logger
    config. Idempotent — safe to call multiple times / from multiple
    import sites.
    """
    for name in _CONTENT_TOUCHING_LOGGERS:
        logger = logging.getLogger(name)
        logger.setLevel(logging.WARNING)
        # Also strip any DEBUG/INFO handlers a library may have attached
        # directly (belt and suspenders — setLevel alone can be
        # overridden by a handler with its own lower level).
        for handler in logger.handlers:
            if handler.level < logging.WARNING:
                handler.setLevel(logging.WARNING)


class ContentTouchingLoggerFilter(logging.Filter):
    """
    Extra safety net: even at WARNING+, refuse to let a log record through
    if it looks like it contains a raw entity dump pattern ("Context list
    is:") from the specific Presidio behavior we found. This is a targeted
    patch for the exact finding above, not a general PII scrubber — the
    real fix is the level enforcement above; this just catches the case
    where some future code path logs at WARNING by mistake.
    """

    _SUSPECT_PREFIXES = ("Context list is:",)

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        if any(msg.startswith(p) for p in self._SUSPECT_PREFIXES):
            record.msg = "[SUPPRESSED: potential raw-content log line]"
            record.args = ()
        return True


def install_content_filter() -> None:
    for name in _CONTENT_TOUCHING_LOGGERS:
        logging.getLogger(name).addFilter(ContentTouchingLoggerFilter())


# Enforced at import time — importing this module anywhere in the app is
# enough to lock down these loggers before detection runs.
enforce_safe_logging()
install_content_filter()
