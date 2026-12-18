"""
Generalizer
============
Spec ref: v2 spec, section 7 ("Generalization (new)") and section 8
("Tier B — Row Tier").

Used only when a query genuinely needs row-level reasoning (Tier B).
Reduces linkage/re-identification risk by bucketing exact values instead
of sending them precisely — the mitigation for the "re-identification from
sanitized data" threat in section 13 (Netflix-Prize-style pattern
matching against amounts/dates).
"""

from __future__ import annotations

from datetime import datetime


def generalize_amount(amount: float, bucket_size: float = 5000.0) -> str:
    """
    Bucket an exact amount into a range, e.g. 18500 -> '15,000-20,000'
    (spec section 7 example: '₹18,500 → ₹15,000–₹20,000').

    The default bucket_size (5000) assumes a financial/currency scale.
    For non-financial numeric data (ratings, scores, ages, lab values),
    callers should compute an adaptive bucket_size via
    adaptive_bucket_size() below rather than relying on this default — see
    that function's docstring for why this matters (a real usability bug
    found via a survey dataset: a 1-5 satisfaction rating bucketed with
    the ₹5000 default collapsed every possible rating into a single
    identical range, destroying all signal for the query being asked).
    """
    if bucket_size <= 0:
        bucket_size = 1.0
    lower = int(amount // bucket_size) * bucket_size
    upper = lower + bucket_size
    return f"{lower:,.0f}-{upper:,.0f}"


def adaptive_bucket_size(values: list[float]) -> float:
    """
    Compute a sensible bucket size from the actual observed range of a
    numeric column, instead of assuming a financial (₹5000-ish) scale.

    Real bug this fixes: row-tier generalization used a hardcoded 5000
    default for ALL numeric columns regardless of domain. On a survey
    dataset with a 1-5 satisfaction rating column, every value from 1 to 5
    bucketed identically to "0-5,000" — collapsing 100% of the actual
    signal in the column the user was specifically asking about ("which
    respondents gave the lowest ratings"). Safe (no leak), but a serious
    utility failure: Tier B exists specifically to preserve enough
    row-level signal to answer exactly this kind of question.

    Aims for roughly 8-12 buckets across the observed range, with a floor
    of 1 (never smaller — that would defeat generalization entirely) and
    rounded to a "nice" magnitude so bucket boundaries read naturally.
    """
    if not values:
        return 1.0
    lo, hi = min(values), max(values)
    span = hi - lo
    if span <= 0:
        # All values identical — any small fixed bucket keeps behavior
        # sane without dividing by zero.
        return max(1.0, abs(lo) * 0.1 or 1.0)

    raw_bucket = span / 10.0
    # Round to a "nice" number: 1, 2, 5, 10, 20, 50, 100, ... — avoids
    # ugly boundaries like "3.7-7.4" while staying close to the target
    # bucket count.
    import math

    magnitude = 10 ** math.floor(math.log10(raw_bucket)) if raw_bucket > 0 else 1
    for mult in (1, 2, 5, 10):
        candidate = magnitude * mult
        if candidate >= raw_bucket:
            return max(1.0, float(candidate))
    return max(1.0, float(magnitude * 10))


def generalize_date(date_str: str, granularity: str = "week") -> str:
    """
    Bucket a date to week or month granularity.
    granularity: "week" | "month"
    """
    dt = _parse_date(date_str)
    if dt is None:
        return "UNKNOWN_DATE"

    if granularity == "month":
        return dt.strftime("%B %Y")  # e.g. "April 2026"

    # ISO week bucketing, phrased human-readably like the spec example
    # ("Week of Apr 8")
    week_start = dt - _timedelta_to_monday(dt)
    return f"Week of {week_start.strftime('%b %-d' if _supports_dash(dt) else '%b %d')}"


def _timedelta_to_monday(dt: datetime):
    from datetime import timedelta

    return timedelta(days=dt.weekday())


def _supports_dash(dt: datetime) -> bool:
    # %-d isn't portable to all platforms (e.g. some Windows libc); fall back safely.
    try:
        dt.strftime("%-d")
        return True
    except ValueError:
        return False


_DATE_FORMATS = ["%d/%m/%Y", "%Y-%m-%d", "%m/%d/%Y", "%d-%m-%Y"]


def _parse_date(date_str: str) -> datetime | None:
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(date_str.strip(), fmt)
        except ValueError:
            continue
    return None
