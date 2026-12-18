"""
Contextual Detection
=====================
Spec ref: v2 spec, section 6 — disambiguates values that structured/NER
detection can't resolve alone, e.g. "Reference number: 83927462" (probably
not sensitive) vs "Customer ID: 83927462" (probably sensitive).

Works off field names / table headers / nearby labels rather than the
value's shape.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class ContextualEntity:
    entity_type: str
    text: str
    start: int
    end: int
    matched_label: str
    source: str = "contextual"


# label pattern -> (entity_type, sensitive?)
# "sensitive": True means treat any number/value following this label as PII
# even if no other detector flagged it.
_LABEL_RULES: list[tuple[str, str, bool]] = [
    (r"customer\s*id", "CUSTOMER_ID", True),
    (r"account\s*id", "CUSTOMER_ID", True),
    (r"employee\s*(id|no\.?|number)", "EMPLOYEE_ID", True),
    (r"member\s*(id|no\.?|number)", "MEMBER_ID", True),
    (r"claim\s*(id|no\.?|number)", "CLAIM_ID", True),
    (r"account\s*(no\.?|number)", "BANK_ACCOUNT", True),
    (r"card\s*(no\.?|number)", "CARD_NUMBER", True),
    (r"policy\s*(no\.?|number)", "POLICY_ID", True),
    (r"patient\s*(id|no\.?|number)", "MEDICAL_ID", True),
    (r"medical\s*record\s*(no\.?|number)", "MEDICAL_ID", True),
    (r"ssn|social security", "GOV_ID", True),
    (r"pan\s*(no\.?|number)?", "TAX_ID", True),
    (r"aadhaar", "GOV_ID", True),
    (r"gstin", "TAX_ID", True),
    # Academic identifiers — added after testing revealed roll/student
    # numbers weren't covered by any detector (structured, NER, or
    # contextual), and leaked raw end-to-end on a real transcript document.
    (r"roll\s*(no\.?|number)", "STUDENT_ID", True),
    (r"student\s*id", "STUDENT_ID", True),
    (r"enrollment\s*(no\.?|number)", "STUDENT_ID", True),
    (r"registration\s*(no\.?|number)", "STUDENT_ID", True),
    # Intermediary / candidate codes — "Agent Code: AG-55821" leaked raw
    # from a realistic insurance policy schedule: the generic catch-all
    # below only knows id/no/number/#, not "code".
    (r"(?:agent|advisor|adviser|broker|intermediary|employee|staff|seat|candidate)\s*code", "GENERIC_ID", True),
    (r"transaction\s*(id|ref)", "TRANSACTION_ID", False),  # usually not identity-sensitive on its own
    (r"reference\s*(no\.?|number)", "REFERENCE_ID", False),
    (r"order\s*(no\.?|number)", "ORDER_ID", False),
]

# Generic catch-all — checked separately from the enumerated list above.
# Every domain tested so far (HR, insurance, academic, medical, CA/
# finance, customer support) found at least one missing ID-style label
# that needed its own hand-added rule ("Employee ID", "Policy Number",
# "Roll Number", "Account ID", ...). Rather than keep adding entries one
# domain at a time, this rule catches "<word> ID/No/Number/#" generically,
# so a future domain's "Case ID", "Booking Number", "Passport Number", or
# "License Number" — none of which have a dedicated rule above — is
# caught proactively instead of reactively. Deliberately excludes a small
# set of labels that are usually document/product metadata rather than
# personal identity, matching the same reasoning already applied to
# transaction/reference/order above (kept non-sensitive to preserve some
# utility) — the trade-off is intentionally biased toward over-inclusion:
# a false positive here just means an extra pseudonym in the output,
# while a false negative is an actual leak.
_GENERIC_ID_EXCLUSIONS = (
    r"transaction|reference|order|version|model|page|serial|tracking|"
    r"invoice|part|batch|lot|sku|item"
)
_LABEL_RULES.append(
    (rf"\b(?!(?:{_GENERIC_ID_EXCLUSIONS})\b)[a-z]+\s*(?:id|no\.?|number|#)\b", "GENERIC_ID", True)
)

_COMPILED_LABELS = [(re.compile(pat, re.IGNORECASE), etype, sensitive) for pat, etype, sensitive in _LABEL_RULES]

# After a matching label, capture the value on the same line (colon or
# whitespace separated).
_VALUE_AFTER_LABEL = re.compile(r"[:\-.#]*\s*([A-Za-z0-9\-/]{3,20})")


# Financial/formal documents commonly introduce the account holder's name
# in patterns that NER alone sometimes misses (a real finding: spaCy's
# small model failed to tag "Rahul Sharma" as PERSON in "Bank Statement
# for Rahul Sharma" — see docs/ARCHITECTURE.md finding #5). These patterns
# add a second, cheap chance to catch the name via structure rather than
# semantics.
_NAME_INTRO_PATTERNS = [
    r"\b(?i:statement|account|invoice|receipt|bill|transcript|report card|record)\s+for\s+([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){0,2})",
    # OCR-damaged variant of the pattern above. A scanned "Statement for
    # Rahul Sharma" can come back from OCR as "Statement for ahul Sharma"
    # (leading glyph dropped) — the strict pattern needs a capitalised
    # first token, so the name sailed straight into the payload. Found
    # while testing the OCR path inside the filesystem jail; it is NOT
    # jail-specific (the in-process path leaked identically), and an
    # earlier scanned-document test only passed because that particular
    # OCR run happened to read the "R". A lowercase first token is
    # accepted only when followed by 1-2 Capitalised words, and common
    # determiners are excluded so "invoice for the Client" is untouched.
    r"\b(?i:statement|account|invoice|receipt|bill|transcript|report card|record)\s+for\s+"
    r"(?!(?i:the|a|an|this|that|these|those|our|your|my|his|her|their|all|any|each|every|services?|goods)\b)"
    r"([a-z]{2,}(?:[ \t]+[A-Z][a-z]+){1,2})",
    r"\b(?i:account\s+holder)\s*:?\s*([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){0,2})",
    # Broad, proactive role/relationship-label list — every domain tested
    # so far (insurance, customer support, academic, medical) found at
    # least one missing trigger word that needed adding by hand ("policy
    # holder", "customer", "patient", ...). Consolidated here into one
    # large alternation covering common role labels across insurance,
    # legal, real estate, travel, HR, and government/immigration
    # documents — proactively, rather than one domain-driven addition at
    # a time. Same over-inclusion bias as the generic ID rule in
    # _LABEL_RULES: a false positive here costs an extra pseudonym, a
    # false negative is an actual leak.
    r"\b(?i:"
    r"dear|mr\.?|mrs\.?|ms\.?|dr\.?|"
    r"patient|student|customer|client|caller|requester|"
    r"policy\s*holder|policyholder|insured|claimant|beneficiary|"
    r"buyer|seller|landlord|tenant|lessee|lessor|"
    r"traveler|passenger|guest|"
    r"plaintiff|defendant|witness|applicant|petitioner|respondent|"
    r"guardian|next of kin|emergency contact|nominee|appointee|proposer|life\s*assured|"
    r"employee|employer|supervisor|manager|"
    r"referred by|submitted by|prepared by|reported by|reviewed by|"
    r"approved by|signed by|authorized by|attention|attn"
    r")\s*:?\s+(?!(?:Not|None|Nil|Unknown|Applicable|Same|As)\b)([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){0,2})",
    # Same OCR-damage tolerance for role labels, but ONLY with an explicit
    # colon ("Customer: ahul Sharma"). Without the colon a lowercase first
    # token would mangle ordinary prose such as "customer service Team".
    r"\b(?i:patient|student|customer|client|applicant|passenger|policy\s*holder|policyholder|"
    r"insured|claimant|beneficiary|buyer|seller|employee|guest)\s*:\s*"
    r"(?!(?i:the|a|an|this|that|our|your|my|none|n/a|na|nil|unknown|not)\b)"
    r"([a-z]{2,}(?:[ \t]+[A-Z][a-z]+){1,2})",
    # Document-subject phrasing: "Statement of X", "Re: onboarding of X",
    # "Profile for X", "Details of X" — NER routinely misses these.
    r"\b(?i:statement|report|memo|summary|profile|file|case|application|onboarding|offboarding|details|"
    r"record|records|account|invoice|payslip|certificate|letter|reference|referral|discharge|admission)\s+"
    r"(?i:of|for)\s+(?!(?i:the|a|an|this|that|our|your|my|all|any|each)\b)([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})",
    # "User X", "name is X", "Name: X", sign-offs
    r"\b(?i:user|username|contact|contacted|called|name\s+is|name\s*:|signed|regards|sincerely|thanks|thank\s+you|cheers|"
    r"yours\s+(?:truly|sincerely|faithfully)|cc|bcc|attn|reporting\s+manager\s+(?:will\s+be|is)|manager\s+(?:will\s+be|is)|"
    r"assigned\s+to|forwarded\s+to|handled\s+by|escalated\s+to|created\s+by|updated\s+by|owner)\s*,?\s*:?\s+"
    r"(?!(?i:the|a|an|this|that|our|your|my|all|any|each|none|n/a|support|team)\b)([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})",
    # Labelled name fields, incl. ALLCAPS forms: "NAME: X", "FATHER'S NAME: X", "Spouse name - X"
    r"\b(?i:(?:father|mother|spouse|husband|wife|guardian|applicant|candidate|nominee|full|first|last|legal|patient|customer|client)'?s?\s+)?(?i:name)[\"']?\s*[:\-]\s*[\"']?"
    r"(?!(?i:the|a|an|this|that|our|your|my|none|n/a|na|nil|unknown|not)\b)((?:[A-Z][a-z]+|[A-Z]{2,})(?:[ \t]+(?:[A-Z][a-z]+|[A-Z]{2,})){1,2})",
    # Relationship / agency phrasing in narrative prose: "her husband X", "colleague X", "on behalf of X", "accompanied by X"
    r"\b(?i:husband|wife|spouse|partner|brother|sister|father|mother|son|daughter|uncle|aunt|cousin|nephew|niece|friend|colleague|"
    r"neighbou?r|boss|doctor|nurse|teacher|roommate|fianc[eé]e?|on\s+behalf\s+of|accompanied\s+by|along\s+with|together\s+with|"
    r"made\s+by|paid\s+by|requested\s+by|raised\s+by|owned\s+by|booked\s+by|issued\s+to|addressed\s+to)\s*:?\s+"
    r"(?!(?i:the|a|an|this|that|our|your|my|all|any|each|none)\b)((?:[A-Z][a-z]+|[A-Z]{2,})(?:[ \t]+(?:[A-Z][a-z]+|[A-Z]{2,})){1,2})",
    # Transfer phrasing: "from X to", "paid to X", "transfer to X", "received from X"
    r"\b(?i:(?:received|credited|debited|paid|payment|transfer|transferred|sent|remitted|refund(?:ed)?)\s+(?:by\s+\w+\s+)?(?:from|to))\s+"
    r"([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})(?=\s+(?:to|on|for|via|vide|towards|account|a/c|,|\.)|$|\s*[\n,.])",
]
# NOTE: deliberately compiled WITHOUT the global re.IGNORECASE flag — only
# the trigger keywords use the inline (?i:...) scoped-case-insensitive
# group above. The captured NAME portion ([A-Z][a-z]+) must stay strictly
# case-sensitive (true Title Case), or a second pass over already-
# pseudonymized text can match inside our own ALL-CAPS pseudonym tokens.
# This was a real bug found during testing: with global IGNORECASE, this
# pattern matched "PERSON" inside our own "PERSON_002" token (stopping at
# the underscore, since "_" isn't in [a-z] even case-insensitively),
# leaving the "_002" suffix behind and producing a garbled artifact like
# "PERSON_003_002" in the output.
_COMPILED_NAME_INTROS = [re.compile(p) for p in _NAME_INTRO_PATTERNS]


def detect_name_introductions(text: str) -> list[ContextualEntity]:
    """
    Second-chance structural detection for person names in common
    financial-document intro phrasing, to reduce (not eliminate) NER false
    negatives. This does not replace the NER layer or the consent screen —
    it's a cheap additional layer, consistent with the spec's "no single
    detector is trusted alone" principle (section 6).
    """
    entities: list[ContextualEntity] = []
    for pattern in _COMPILED_NAME_INTROS:
        for m in pattern.finditer(text):
            name = m.group(1)
            entities.append(
                ContextualEntity(
                    entity_type="PERSON",
                    text=name,
                    start=m.start(1),
                    end=m.end(1),
                    matched_label=m.group(0)[: m.start(1) - m.start()].strip(),
                )
            )
    return entities


# Address-intro patterns — added after testing a legal contract found a
# street address ("42 MG Road, Bangalore") leaking raw: Presidio's
# LOCATION recognizer is unreliable on partial addresses embedded in
# prose (it caught an unrelated word as LOCATION while missing the actual
# address). This is a structural second-chance detector, same approach as
# detect_name_introductions above, for common address-introduction phrasing.
_ADDRESS_INTRO_PATTERNS = [
    # Captures the full remainder of the line, but stops early at clause
    # boundaries (", and ", a closing parenthesis, or a period) so it
    # doesn't run on into unrelated sentence content. Balances two real
    # bugs found in testing: capturing only up to the first comma missed
    # later segments of a real multi-part address ("Flat 402, Sunrise
    # Towers, Whitefield, Bangalore" — only "Flat 402" got redacted,
    # leaking the rest); capturing to the full line length swallowed an
    # unrelated clause on a legal contract ("residing at 42 MG Road,
    # Bangalore, and Priya Consulting Services ("Contractor"),").
    r"\b(?i:residing at|resides at|resident of|lives at|living at|staying at|located at|domiciled at|ship\s+to|deliver(?:ed)?\s+to|bill\s+to|"
    r"residence|residential|(?:home|permanent|mailing|billing|shipping|delivery|office|current|registered|correspondence)?\s*address)\s*:?\s+([^\n]{3,120}?)(?=,?\s+and\b|\)|\.\s|\.$|\n|$)",
]
_COMPILED_ADDRESS_INTROS = [re.compile(p) for p in _ADDRESS_INTRO_PATTERNS]

# Unlabeled street addresses: "139 Oak Avenue, Chennai" with no cue word.
_STREET_ADDRESS = re.compile(
    r"\b\d{1,5}[A-Za-z]?(?:[-/]\d+)?[ \t]+(?:[A-Z][A-Za-z]*[ \t]+){1,3}"
    r"(?:Road|Rd|Street|St|Avenue|Ave|Lane|Ln|Marg|Nagar|Colony|Cross|Main|Layout|Drive|Dr|Boulevard|Blvd|Way|Court|Place|Salai|Highway|Hwy)\b"
    r"(?:[ \t]*,[ \t]*[A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+)?){0,2}"
)


def detect_address_mentions(text: str) -> list[ContextualEntity]:
    """Second-chance structural detection for physical addresses in
    common intro phrasing ("residing at X", "address: X") — the
    domain-general analogue of detect_name_introductions above."""
    entities: list[ContextualEntity] = []
    for pattern in _COMPILED_ADDRESS_INTROS:
        for m in pattern.finditer(text):
            addr = m.group(1)
            entities.append(
                ContextualEntity(
                    entity_type="LOCATION",
                    text=addr,
                    start=m.start(1),
                    end=m.end(1),
                    matched_label=m.group(0)[: m.start(1) - m.start()].strip(),
                )
            )
    for m in _STREET_ADDRESS.finditer(text):
        entities.append(ContextualEntity(entity_type="LOCATION", text=m.group(0), start=m.start(), end=m.end(), matched_label="street address"))
    return entities


def detect_contextual(text: str, field_names: list[str] | None = None) -> list[ContextualEntity]:
    """
    Scan for label -> value patterns in raw text, and also flag any
    structured table field_names (e.g. CSV/PDF-table headers) that match
    a sensitive label rule, even without inspecting each cell value here
    (the caller cross-references rows separately — see engine.py).
    """
    entities: list[ContextualEntity] = []

    for pattern, entity_type, sensitive in _COMPILED_LABELS:
        if not sensitive:
            continue
        for label_match in pattern.finditer(text):
            remainder = text[label_match.end() : label_match.end() + 40]
            value_match = _VALUE_AFTER_LABEL.match(remainder)
            if not value_match:
                continue
            value = value_match.group(1)
            start = label_match.end() + value_match.start(1)
            end = label_match.end() + value_match.end(1)
            entities.append(
                ContextualEntity(
                    entity_type=entity_type,
                    text=value,
                    start=start,
                    end=end,
                    matched_label=label_match.group(0).strip(),
                )
            )

    return entities


def sensitive_field_names(field_names: list[str]) -> dict[str, str]:
    """
    For CSV/table columns: return {field_name: entity_type} for any column
    header that matches a sensitive label rule. Used by the aggregator to
    know which *columns* must never be sent raw, regardless of per-cell
    detection (spec section 6: 'field names, table headers' as context
    signals).
    """
    result: dict[str, str] = {}
    for field in field_names:
        if field and _CREDENTIAL_HEADER.search(field):
            result[field] = "CREDENTIAL"
            continue
        for pattern, entity_type, sensitive in _COMPILED_LABELS:
            if sensitive and pattern.search(field):
                result[field] = entity_type
                break
    return result


# --- Credentials -----------------------------------------------------------
# "password: Hunter2!x", "api_key = abc...", "Bearer token: ..." — a secret
# is recognised by its LABEL, not its shape (passwords have no shape).
_CREDENTIAL_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_\- ]?key|secret(?:[_\- ]?key)?|(?:access|auth|bearer|refresh)[_\- ]?token|token|"
    r"password|passwd|pwd|passphrase)\b\s*[:=]\s*[\"']?([^\s\"',;]{4,})"
)
_CREDENTIAL_HEADER = re.compile(
    r"(?i)^\s*(?:api[_\- ]?key|secret(?:[_\- ]?key)?|(?:access|auth|bearer|refresh)?[_\- ]?token|"
    r"password|passwd|pwd|passphrase)\s*$"
)


def detect_credential_assignments(text: str) -> list[ContextualEntity]:
    out: list[ContextualEntity] = []
    for m in _CREDENTIAL_ASSIGNMENT.finditer(text):
        out.append(
            ContextualEntity(
                entity_type="CREDENTIAL",
                text=m.group(1),
                start=m.start(1),
                end=m.end(1),
                matched_label=text[m.start() : m.start(1)].strip(),
            )
        )
    return out


# --- Indian bank-statement narrations ---------------------------------------
# Real narrations are slash-delimited and ALL CAPS, which defeats both NER
# and the Title-case cue patterns above:
#   UPI/<ref>/<note>/<vpa>/<PAYEE NAME>
#   IMPS/P2A/<ref>/<Payee Name>/<note>
#   CHQ DEP/<cheque no>/<DRAWER NAME>
# Found on a realistic savings statement where "SUNITA WAGHMARE" and
# "FARHAN SIDDIQUI" relied on NER luck. Position in the narration is the
# evidence: the segment after a VPA, after the IMPS reference, or after the
# cheque number is the counterparty. A single-word segment ("SWIGGY",
# "UBER") is a merchant and is kept; company suffixes are kept too.
_NARRATION_LINE = re.compile(r"(?im)\b(?:UPI|IMPS|NEFT|RTGS|CHQ\s*DEP|CHQ|CLG|TRF)\b[^\n]*")
_COMPANY_WORDS = re.compile(
    r"(?i)\b(?:ltd|limited|pvt|private|llp|inc|corp|bank|insurance|fund|finance|services|technologies|"
    r"softlabs|labs|solutions|enterprises|traders|stores|mart|foods|india|payments?)\b"
)
_PERSONISH_SEGMENT = re.compile(r"^\s*([A-Za-z][A-Za-z.']+(?:\s+[A-Za-z][A-Za-z.']+){1,2})\s*$")


def detect_bank_narration_names(text: str) -> list[ContextualEntity]:
    out: list[ContextualEntity] = []
    for line_m in _NARRATION_LINE.finditer(text):
        line = line_m.group(0)
        if "/" not in line:
            continue
        segs, pos = [], line_m.start()
        for seg in line.split("/"):
            segs.append((seg, pos))
            pos += len(seg) + 1
        head = segs[0][0].strip().upper()
        for i, (seg, start) in enumerate(segs):
            if i == 0:
                continue
            prev = segs[i - 1][0].strip()
            after_vpa = "@" in prev
            after_ref = prev.isdigit() and (head.startswith("IMPS") or head.startswith("CHQ") or head.startswith("CLG"))
            if not (after_vpa or after_ref):
                continue
            m = _PERSONISH_SEGMENT.match(seg)
            if not m or _COMPANY_WORDS.search(seg):
                continue
            name = m.group(1)
            s0 = start + m.start(1)
            out.append(ContextualEntity("PERSON", name, s0, s0 + len(name), matched_label=f"{head} narration"))
    return out
