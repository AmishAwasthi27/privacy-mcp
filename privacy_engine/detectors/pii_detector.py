"""
PII / Entity Detection (NER layer)
===================================
Spec ref: v2 spec, section 6 — "use an existing, battle-tested PII engine
as your base layer instead of building NER from scratch." Uses Presidio
(Microsoft, open source) rather than a hand-rolled NER pipeline.

This is one of several detection layers (see structured_detector.py and
contextual_detector.py) — no single layer is trusted alone (spec section 6
table, section 26).
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider


@dataclass
class PIIEntity:
    entity_type: str  # e.g. PERSON, EMAIL_ADDRESS, PHONE_NUMBER, LOCATION
    text: str
    start: int
    end: int
    score: float
    source: str = "ner"


def _force_offline_tldextract() -> None:
    """
    Real finding from testing on a fresh install: Presidio's EmailRecognizer
    calls ``tldextract.extract()``, whose default extractor DOWNLOADS the
    public-suffix list the first time it runs (then caches it on disk). On a
    brand-new machine the first document containing an email address
    therefore attempted an outbound connection mid-pipeline, tripped
    sandbox.network_guard, and crashed the whole run with
    NetworkBlockedError. It only "worked" later because some other code path
    had already populated the cache outside the guard.

    Swap the module-level ``tldextract`` the recognizer uses for an extractor
    pinned to the snapshot bundled inside the tldextract package
    (suffix_list_urls=()), with no disk cache — fully offline, deterministic.
    """
    import tldextract
    from presidio_analyzer.predefined_recognizers.generic import email_recognizer

    offline = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

    class _OfflineTLD:
        extract = staticmethod(offline)
        TLDExtract = tldextract.TLDExtract

    email_recognizer.tldextract = _OfflineTLD


@lru_cache(maxsize=1)
def _get_analyzer() -> AnalyzerEngine:
    _force_offline_tldextract()
    # Cached because loading the spaCy model is the expensive part;
    # this keeps repeated calls within one sandbox session fast.
    #
    # Explicitly pin the spaCy model to en_core_web_sm — Presidio's default
    # config expects en_core_web_lg, and if that isn't present it will try
    # to shell out to `pip install`/`spacy download`, which is exactly the
    # kind of unexpected-network-call behavior the sandbox threat model
    # (spec section 13) forbids. Pinning avoids that path entirely.
    nlp_configuration = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }
    provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
    nlp_engine = provider.create_engine()
    return AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])


# Presidio's default recognizer set already covers PERSON, EMAIL_ADDRESS,
# PHONE_NUMBER, LOCATION, DATE_TIME, IBAN_CODE, CREDIT_CARD, etc. We ask
# for a broad set and let downstream contextual logic decide relevance.
_REQUESTED_ENTITIES = [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "LOCATION",
    "IBAN_CODE",
    "CREDIT_CARD",
    "DATE_TIME",
]


def detect_pii(text: str, language: str = "en") -> list[PIIEntity]:
    """Run Presidio's NER-based analyzer over extracted document text."""
    if not text.strip():
        return []

    analyzer = _get_analyzer()
    results = analyzer.analyze(text=text, entities=_REQUESTED_ENTITIES, language=language)

    entities = []
    for r in results:
        entities.append(
            PIIEntity(
                entity_type=r.entity_type,
                text=text[r.start : r.end],
                start=r.start,
                end=r.end,
                score=r.score,
                source="ner",
            )
        )
    return entities
