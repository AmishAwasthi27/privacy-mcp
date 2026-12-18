"""
Privacy Engine — orchestrator (spec sections 4-5).

The single entry point the MCP server and CLI call. Returns a ConsentPreview,
never an AI-ready payload: nothing leaves until the human approves it.

Pipeline: parse -> OCR (if needed) -> injection sanitize -> detect (NER +
regex + contextual + cue patterns) -> classify query tier -> aggregate (Tier
A) or pseudonymize + generalize rows (Tier B) -> final safety scan of the
built payload -> consent preview.
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from sandbox.network_guard import no_network

from . import injection_guard
from .aggregator import classify_query, run_aggregation_tier, run_row_tier
from .column_profiler import classify_columns
from .detectors.contextual_detector import (
    detect_address_mentions,
    detect_bank_narration_names,
    detect_contextual,
    detect_credential_assignments,
    detect_name_introductions,
    sensitive_field_names,
)
from .detectors.names_gazetteer import GAZETTEER, detect_known_names
from .detectors.pii_detector import PIIEntity, detect_pii
from .detectors.structured_detector import StructuredEntity, detect_structured
from .ocr import OCRUnavailable, ocr_document
from .parser import ParsedDocument, needs_ocr, parse_document
from .pseudonymizer import KeyProvider, PseudonymVault

Hit = tuple[int, int, str, str]  # (start, end, entity_type, text)


class FieldMappingError(Exception):
    """A table whose every column is identity data: nothing is safe to send at
    any tier, so refuse loudly instead of falling back to an unsafe path."""


# --------------------------------------------------------------------------
# Labels shown on the consent screen
# --------------------------------------------------------------------------

_ENTITY_TYPE_LABELS = {
    "BANK_ACCOUNT": "bank account number",
    "IFSC": "bank IFSC/routing code",
    "GSTIN": "GST registration number",
    "CARD_NUMBER": "card number",
    "PAN_INDIA": "tax ID (PAN)",
    "AADHAAR_INDIA": "government ID",
    "PHONE": "phone number",
    "EMAIL": "email address",
    "API_KEY_LIKE": "credential/API key",
    "CREDENTIAL": "password/secret/token",
    "IP_ADDRESS": "IP address",
    "UPI_ID": "UPI payment ID",
    "VEHICLE_PLATE": "vehicle registration",
    "PASSPORT_LIKE": "passport-style ID",
    "SOCIAL_PROFILE": "social/professional profile link",
    "PERSON": "full name",
    "EMAIL_ADDRESS": "email address",
    "PHONE_NUMBER": "phone number",
    "LOCATION": "address/location",
    "MEDICAL_ID": "medical/patient ID",
    "STUDENT_ID": "student/roll ID",
    "EMPLOYEE_ID": "employee ID",
    "MEMBER_ID": "member ID",
    "CLAIM_ID": "claim number",
    "CUSTOMER_ID": "customer ID",
    "POLICY_ID": "policy number",
    "GOV_ID": "government ID",
    "TAX_ID": "tax ID",
}


def _humanize_entity_type(entity_type: str) -> str:
    # Fallback instead of KeyError: a new detector type must still be listed
    # (GSTIN once silently vanished from the consent screen this way).
    return _ENTITY_TYPE_LABELS.get(entity_type, entity_type.replace("_", " ").lower())


# --------------------------------------------------------------------------
# Hit filtering
# --------------------------------------------------------------------------

_PSEUDONYM = re.compile(r"[A-Z_]+_\d{3}")

# Only a specific calendar day is personal data. NER's DATE_TIME also covers
# "40 years", "30 days", "since 2021" and misread ID numbers; redacting those
# destroyed policy terms on a real policy schedule.
_MONTHS = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
_CALENDAR_DATE = re.compile(
    rf"(?i)\b\d{{1,2}}[/.-]\d{{1,2}}[/.-]\d{{2,4}}\b|\b\d{{4}}-\d{{2}}-\d{{2}}\b|"
    rf"\b\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTHS}\b|\b{_MONTHS}\s+\d{{1,2}}\b"
)

# NER sometimes tags the field label itself ("Policyholder:") as a person.
_ROLE_LABEL_ONLY = re.compile(
    r"(?i)^(?:policy\s*holder|policyholder|nominee|appointee|proposer|insured|life\s*assured|claimant|"
    r"beneficiary|account\s*holder|customer|patient|student|candidate|applicant|guardian|employee|"
    r"tenant|landlord|buyer|seller|agent|branch|name)$"
)

# Values of these (non-sensitive) columns are document vocabulary, not people:
# NER read the plan "Jeevan Suraksha Gold" as a PERSON.
_PRODUCT_LIKE_HEADER = re.compile(
    r"(?i)^\s*(?:plan|plan\s*name|product|product\s*name|scheme|subject|course|category|plan\s*type|"
    r"type|status|result|grade|department|item)\s*$"
)

_COMMON_FIRST_NAME_LOOKALIKES = {
    "will", "may", "grace", "mark", "rose", "faith", "hope", "dawn",
    "summer", "grant", "june", "april", "august", "ivy", "jade",
}


def _trim_whitespace_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Never let a span start/end on whitespace: NER spans with a trailing
    newline glued the next token onto the pseudonym ("PERSON_001Bangalore")."""
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    return start, end


def _split_multiline_hits(text: str, hits: list[Hit]) -> list[Hit]:
    """
    Split spans that cross a line break into one span per line. NER returned
    "Kavitha Rangarajan\\nSum Assured" as one PERSON, eating the next line's
    label. A later-line piece that is a bare field label (followed by ':') is
    dropped, unless it starts with a known first name ("Rahul Sharma:" in a
    chat log stays redacted).
    """
    out: list[Hit] = []
    for start, end, etype, value in hits:
        if _ROLE_LABEL_ONLY.match(value.strip()):
            continue
        if "\n" not in text[start:end]:
            out.append((start, end, etype, value))
            continue
        pos = start
        for i, piece in enumerate(text[start:end].split("\n")):
            p_start, p_end = _trim_whitespace_span(text, pos, pos + len(piece))
            pos += len(piece) + 1
            if p_start >= p_end:
                continue
            frag = text[p_start:p_end]
            if i > 0 and text[p_end : p_end + 1] == ":" and frag.split()[0].lower() not in GAZETTEER:
                continue
            out.append((p_start, p_end, etype, frag))
    return out


def _apply_redactions(text: str, hits: list[Hit], vault: PseudonymVault) -> tuple[str, list[str]]:
    """
    Replace each hit with its pseudonym. Overlap-safe: longest span wins and
    overlapping spans are skipped, so every character is replaced at most once
    (naive sequential replacement once left raw name fragments behind).
    Returns the new text and the entity types that were replaced.
    """
    hits = [h for h in hits if h[2] != "DATE_TIME" or _CALENDAR_DATE.search(h[3])]
    trimmed: list[Hit] = []
    for start, end, etype, _ in _split_multiline_hits(text, hits):
        start, end = _trim_whitespace_span(text, start, end)
        if start < end:
            trimmed.append((start, end, etype, text[start:end]))

    accepted: list[Hit] = []
    for hit in sorted(trimmed, key=lambda h: h[1] - h[0], reverse=True):
        if not any(hit[0] < e and hit[1] > s for s, e, _, _ in accepted):
            accepted.append(hit)

    replaced: list[str] = []
    for start, end, etype, value in sorted(accepted, key=lambda h: h[0], reverse=True):
        text = text[:start] + vault.pseudonym_for(etype, value) + text[end:]
        replaced.append(etype)
    return text, replaced


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------


def _all_name_hits(text: str):
    """Cue-introduced names, gazetteer first names, bank-narration payees."""
    return detect_name_introductions(text) + detect_known_names(text) + detect_bank_narration_names(text)


def _expand_first_name_echoes(pii_entities: list[PIIEntity], text: str) -> list[PIIEntity]:
    """Once "Priya Nair" is known, a later bare "Hi Priya," is the same person.
    Skips short and common-word first names (Will, May, Grace...)."""
    covered = [(e.start, e.end) for e in pii_entities]
    extra: list[PIIEntity] = []
    for full_name in {e.text for e in pii_entities if e.entity_type == "PERSON" and " " in e.text}:
        first = full_name.split()[0]
        if len(first) < 4 or first.lower() in _COMMON_FIRST_NAME_LOOKALIKES:
            continue
        for m in re.finditer(r"\b" + re.escape(first) + r"\b", text):
            if not any(m.start() < e and m.end() > s for s, e in covered):
                extra.append(PIIEntity("PERSON", m.group(0), m.start(), m.end(), 0.5, "contextual"))
    return extra


def _detect(text: str, field_names: list[str] | None = None):
    """All input-side detectors. No single layer is trusted alone (spec 6)."""
    pii = detect_pii(text)
    for ent in _all_name_hits(text):
        pii.append(PIIEntity("PERSON", ent.text, ent.start, ent.end, 0.6, "contextual"))
    for ent in detect_address_mentions(text):
        pii.append(PIIEntity("LOCATION", ent.text, ent.start, ent.end, 0.6, "contextual"))
    pii.extend(_expand_first_name_echoes(pii, text))
    structured = detect_structured(text)
    contextual = detect_contextual(text, field_names) + detect_credential_assignments(text)
    return pii, structured, contextual


def _final_output_scan_and_redact(
    payload_text: str, vault: PseudonymVault, protected_labels: set[str] | None = None
) -> tuple[str, list[str]]:
    """
    Re-scan the FULLY BUILT payload, whatever tier produced it, and redact any
    residual identity. Exists because per-column classification will always
    miss some names (a "Client" column once became the Tier A group label,
    "Rahul Sharma: HowMuch: 22,700"); the text about to be sent is the ground
    truth. Must never be run over the user's own task line.

    `protected_labels` (tabular output only): our own headers and product-like
    values, never redacted even if NER misfires on them or on a fragment of
    them. DATE_TIME hits are dropped there too: dates were already bucketed.
    """
    hits: list[Hit] = (
        [(e.start, e.end, e.entity_type, e.text) for e in detect_pii(payload_text)]
        + [(e.start, e.end, e.entity_type, e.text) for e in detect_structured(payload_text)]
        + [(e.start, e.end, "PERSON", e.text) for e in _all_name_hits(payload_text)]
        + [(e.start, e.end, "LOCATION", e.text) for e in detect_address_mentions(payload_text)]
        + [(e.start, e.end, "CREDENTIAL", e.text) for e in detect_credential_assignments(payload_text)]
    )
    # Skip anything that is or contains a pseudonym: re-redacting it produced
    # garbled tokens like "PERSON_005_004".
    hits = [h for h in hits if not _PSEUDONYM.search(h[3])]
    if protected_labels:
        hits = [
            h for h in hits
            if h[2] != "DATE_TIME"
            and h[3].strip() not in protected_labels
            and not (len(h[3].strip()) >= 4 and any(h[3].strip() in lbl for lbl in protected_labels))
        ]
    text, replaced = _apply_redactions(payload_text, hits, vault)
    return text, [f"{_humanize_entity_type(t)} (caught by final safety scan)" for t in replaced]


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------


@dataclass
class DetectionSummary:
    pii_entities: list[PIIEntity] = field(default_factory=list)
    structured_entities: list[StructuredEntity] = field(default_factory=list)
    contextual_entities: list = field(default_factory=list)
    injection_findings: list = field(default_factory=list)
    sensitive_columns: dict[str, str] = field(default_factory=dict)

    def total_count(self) -> int:
        return len(self.pii_entities) + len(self.structured_entities) + len(self.contextual_entities)


@dataclass
class ConsentPreview:
    """What the consent layer shows the human before anything is sent."""

    tier: str  # "aggregation" | "row"
    ai_payload: str  # exact text that WOULD be sent to the AI
    excluded_summary: list[str]  # what was held back, by kind (never the values)
    detection_summary: DetectionSummary
    task_instruction: str
    subject_pseudonym: str | None = None


class PrivacyEngineSession:
    """One document + one query. The vault is session-scoped unless persisted."""

    def __init__(self, persist_vault: bool = False, vault_dir: Path | None = None):
        vault_dir = vault_dir or Path(tempfile.gettempdir()) / "privacy-mcp"
        key = KeyProvider.get_or_create_key(vault_dir / "vault.key")
        self.vault = PseudonymVault.new_session(key=key, persist_path=(vault_dir / "vault.enc") if persist_vault else None)
        self._persist_vault = persist_vault

    def process(self, file_path: str | Path, user_query: str) -> ConsentPreview:
        # Enforced, not just documented: libraries have tried live network
        # calls mid-pipeline (see sandbox/network_guard.py).
        with no_network():
            return self._process_inner(file_path, user_query)

    def _process_inner(self, file_path: str | Path, user_query: str) -> ConsentPreview:
        parsed = parse_document(file_path)
        if needs_ocr(parsed):
            try:
                text = ocr_document(file_path)
            except OCRUnavailable as e:
                raise RuntimeError(f"Document appears to be scanned but OCR is unavailable: {e}")
            parsed = ParsedDocument(parsed.doc_type, text, parsed.rows, parsed.field_names, text)

        # Injection sanitization runs before any detector, on the text AND on
        # every table cell: row-tier payloads are built from cells, and a
        # malicious "Merchant" cell once reached the AI untouched.
        clean_text, injection_findings = injection_guard.sanitize(parsed.raw_text)
        rows = []
        for row in parsed.rows:
            clean_row = {}
            for key, value in row.items():
                if isinstance(value, str):
                    value, cell_findings = injection_guard.sanitize(value)
                    injection_findings.extend(cell_findings)
                clean_row[key] = value
            rows.append(clean_row)

        pii, structured, contextual = _detect(clean_text, parsed.field_names)
        detection = DetectionSummary(
            pii_entities=pii,
            structured_entities=structured,
            contextual_entities=contextual,
            injection_findings=injection_findings,
            sensitive_columns=sensitive_field_names(parsed.field_names) if parsed.field_names else {},
        )

        # Register every identity up front so pseudonyms stay stable across
        # the whole session, whichever tier is used.
        subject = None
        for ent in pii:
            if ent.entity_type == "PERSON":
                subject = self.vault.pseudonym_for("PERSON", ent.text)
        for ent in structured:
            self.vault.pseudonym_for(ent.entity_type, ent.text)

        tier = classify_query(user_query)
        excluded = set(self._excluded_summary(detection))

        def preview(tier_name: str, data_text: str, protected: set[str] | None, narrative: str = "") -> ConsentPreview:
            # The task line is the user's own words and is never scanned.
            data_text, caught = _final_output_scan_and_redact(data_text, self.vault, protected)
            excluded.update(caught)
            body = f"{narrative}\n\n{data_text}" if narrative else data_text
            return ConsentPreview(
                tier=tier_name,
                ai_payload=f"{body}\n\nTask: {user_query}",
                excluded_summary=sorted(excluded),
                detection_summary=detection,
                task_instruction=user_query,
                subject_pseudonym=subject,
            )

        if not rows:
            # Unstructured document: free-text pseudonymization is the only path.
            return preview("row", self._pseudonymize_free_text(clean_text, pii, structured, contextual), None)

        profile = classify_columns(rows, parsed.field_names)
        for col, etype in profile.sensitive.items():
            excluded.add(f"column '{col}' ({_humanize_entity_type(etype)})")
        protected = set(parsed.field_names) | {f"Closing {c}" for c in profile.numeric}
        for col in profile.categorical:
            if _PRODUCT_LIKE_HEADER.search(col):
                protected.update(str(r.get(col, "")).strip() for r in rows if str(r.get(col, "")).strip())
        # Prose alongside a table (a contract with a payment schedule, a
        # statement's header block) is content too, redacted on its own.
        narrative = self._redact_narrative_text(parsed.narrative_text)

        if tier == "aggregation":
            agg = run_aggregation_tier(rows, profile, user_query)
            if agg is not None and (agg.group_totals or agg.group_counts or agg.closing_values):
                return preview("aggregation", agg.to_data_text(), protected, narrative)
            # Nothing aggregatable: fall through to the row tier.

        if profile.numeric or profile.date or profile.categorical or profile.free_text:
            result = run_row_tier(rows, profile, self.vault, redact_text=self._redact_cell)
            return preview("row", result.to_data_text(subject), protected, narrative)

        raise FieldMappingError(
            f"This document has a table, but every column ({parsed.field_names}) was classified as "
            "sensitive identity data: nothing is left to summarize or export safely."
        )

    def _redact_cell(self, value: str) -> str:
        """Span-level redaction of one free-text cell (bank narration, notes).
        The final scan over the whole output still runs afterwards."""
        pii, structured, contextual = _detect(value)
        return self._pseudonymize_free_text(value, pii, structured, contextual)

    def _redact_narrative_text(self, narrative_text: str) -> str:
        if not narrative_text.strip():
            return ""
        clean, _ = injection_guard.sanitize(narrative_text)
        redacted = self._pseudonymize_free_text(clean, *_detect(clean))
        return _final_output_scan_and_redact(redacted, self.vault)[0]

    def _pseudonymize_free_text(self, text: str, pii, structured, contextual=None) -> str:
        """Replace every detected span with its pseudonym. Must include the
        contextual hits (roll numbers, policy numbers...): leaving them out once
        let a "detected" roll number reach the AI raw."""
        hits = [(e.start, e.end, e.entity_type, e.text) for e in [*pii, *structured, *(contextual or [])]]
        return _apply_redactions(text, hits, self.vault)[0]

    @staticmethod
    def _excluded_summary(detection: DetectionSummary) -> list[str]:
        excluded = {_humanize_entity_type(e.entity_type) for e in [*detection.pii_entities, *detection.structured_entities]}
        excluded.update(f"column '{c}' ({_humanize_entity_type(t)})" for c, t in detection.sensitive_columns.items())
        return sorted(excluded)

    def resolve_response(self, ai_response_text: str) -> str:
        """Local-only re-identification of the AI's answer for display."""
        return self.vault.resolve_text(ai_response_text)

    def close(self) -> None:
        """End of session: discard the vault unless persistence was requested."""
        if self._persist_vault:
            self.vault.persist()
        else:
            self.vault.discard()
