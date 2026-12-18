"""
Aggregator — Tiered Data Minimization (domain-agnostic)
===========================================================
Spec ref: v2 spec, section 8 (the core fix to the utility/privacy tradeoff),
generalized beyond its original financial-transaction shape after testing
showed the original amount/merchant/date design couldn't handle academic,
medical, HR, legal, or other non-financial tabular data.

Every request is classified into:
  - Tier A (Aggregation): compute stats locally, AI never sees raw rows.
  - Tier B (Row): AI needs row-level reasoning; send pseudonymized +
    generalized rows only, never raw identity fields.

Both tiers now work off a ColumnProfile (column_profiler.py) rather than
assuming a specific "amount"/"merchant"/"date" shape — a numeric column is
just "a numeric column," summed and labeled with its own header, whatever
domain it's from (spending amount, exam score, claim payout, lab value).

This module does NOT call the AI. It prepares the payload that the MCP
server will later send, after the consent layer approves it.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Literal

from .column_profiler import ColumnProfile
from .generalizer import adaptive_bucket_size, generalize_amount, generalize_date
from .pseudonymizer import PseudonymVault

Tier = Literal["aggregation", "row"]

# Keywords that signal the query needs row-level / pattern reasoning
# (fraud, duplicates, anomalies) rather than a summary stat. Kept
# deliberately generic — "duplicate"/"anomaly"/"suspicious" apply just as
# well to a medical chart or an academic record as to a bank statement.
_ROW_TIER_SIGNALS = [
    r"\bfraud\b",
    r"\bduplicate\b",
    r"\banomal(y|ies)\b",
    r"\bsuspicious\b",
    r"\bunusual\b",
    r"\bwhich (transaction|charge|payment|entry|entries|record)s?\b",
    r"\bfind (all|the)\b.*\b(transaction|charge|entry|entries|record)s?\b",
    r"\blowest\b|\bhighest\b|\bworst\b|\bbest\b",  # e.g. "which subject did I score lowest in"
]
_COMPILED_SIGNALS = [re.compile(p, re.IGNORECASE) for p in _ROW_TIER_SIGNALS]


def classify_query(user_query: str) -> Tier:
    """
    Decide whether a natural-language request needs row-level reasoning.
    Default is Tier A (strongest privacy) — Tier B only on explicit signal,
    per spec section 8: 'Tier A (default, strongest privacy)'.
    """
    for pattern in _COMPILED_SIGNALS:
        if pattern.search(user_query):
            return "row"
    return "aggregation"


@dataclass
class AggregationResult:
    tier: Literal["aggregation"] = "aggregation"
    # group label -> {numeric_column_header: total}
    group_totals: dict[str, dict[str, float]] = field(default_factory=dict)
    # group label -> {numeric_column_header: number of values summed}
    group_value_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    # for count-only aggregation when there's no numeric column at all
    # (e.g. a grades table with letter grades, no numeric score column)
    group_counts: dict[str, int] = field(default_factory=dict)
    # running-balance columns are reported as a closing value, never summed
    closing_values: dict[str, float] = field(default_factory=dict)
    group_column: str | None = None
    row_count: int = 0

    def to_data_text(self) -> str:
        """The data portion only, with no task instruction appended —
        this is what the final-output safety scan should run against
        (see engine.py's use of this method). Never scan the task
        instruction line; that's the user's own words."""
        lines = []
        if self.group_column:
            lines.append(f"Totals by {self.group_column} ({self.row_count} rows):")
        elif self.group_totals:
            lines.append(f"Totals across {self.row_count} rows:")
        if self.group_totals:
            for group, totals in sorted(
                self.group_totals.items(), key=lambda x: -sum(x[1].values())
            ):
                counts = self.group_value_counts.get(group, {})
                parts = []
                for col, val in totals.items():
                    n = counts.get(col, 0)
                    # Averages are what people actually ask of marksheets
                    # and ledgers ("class average in Maths"); a total alone
                    # forces the AI to guess the denominator.
                    avg = f" (avg {val / n:,.1f} over {n})" if n > 1 else ""
                    parts.append(f"{col}: {val:,.0f}{avg}")
                lines.append(f"{group}: {', '.join(parts)}")
        elif self.group_counts:
            for group, count in sorted(self.group_counts.items(), key=lambda x: -x[1]):
                lines.append(f"{group}: {count}")
        for col, val in self.closing_values.items():
            lines.append(f"Closing {col}: {val:,.2f}")
        return "\n".join(lines)



@dataclass
class RowTierResult:
    tier: Literal["row"] = "row"
    rows: list[dict] = field(default_factory=list)  # already pseudonymized + generalized, generic column->value dicts

    def to_data_text(self, subject_pseudonym: str | None) -> str:
        """The data portion only, with no task instruction appended —
        see AggregationResult.to_data_text docstring for why this must
        stay separate from the task instruction line."""
        lines = []
        if subject_pseudonym:
            lines.append(f"{subject_pseudonym}'s records:")
        for row in self.rows:
            parts = [f"{col}: {val}" for col, val in row.items()]
            lines.append(" | ".join(parts))
        return "\n".join(lines)



_RUNNING_BALANCE = re.compile(r"(?i)\bbalance\b")

# Header words that usually make a meaningful "summarize by" dimension, in
# priority order. Found on a realistic household ledger: the old rule (pick
# the lowest-cardinality text column) grouped spending by payment *Mode*
# (UPI/Card/Cash) instead of *Category*, so "summarize my spending" never
# mentioned groceries, rent or utilities at all.
_PREFERRED_GROUP_HEADERS = [
    "category", "head", "type", "department", "dept", "subject", "plan", "product",
    "status", "result", "grade", "class", "section", "merchant", "vendor", "region",
    "branch", "city", "mode",
]


def _to_number(raw) -> float | None:
    if raw is None:
        return None
    text = str(raw).replace(",", "").replace("₹", "").replace("$", "").strip()
    if not text:
        return None
    try:
        return float(text)
    except (ValueError, TypeError):
        return None


def choose_group_column(rows: list[dict], profile: ColumnProfile, user_query: str | None = None) -> str | None:
    """
    Pick the categorical column to group a Tier A aggregate by:
      1. a column the user names in the query ("by department", "per subject")
      2. a column whose header is a conventional summary dimension
      3. the lowest-cardinality remaining column (the original rule)
    Columns with a single distinct value are useless as groups. On a large
    table, a column that is nearly unique per row (a bank narration) is
    rejected too: "grouping" by it just re-emits every row, which is what
    Tier A promises not to do. Then the result is overall totals.
    """
    cands = list(profile.categorical)
    if not cands:
        return None
    card = {c: len({str(r.get(c, "")).strip() for r in rows}) for c in cands}
    n = len(rows)
    limit = max(2, int(0.5 * n)) if n >= 20 else n
    useful = [c for c in cands if 2 <= card[c] <= limit] or ([] if n >= 20 else cands)
    if not useful:
        return None

    q = (user_query or "").lower()
    for c in useful:
        words = [w for w in re.findall(r"[a-z]+", c.lower()) if len(w) >= 3]
        if words and all(re.search(rf"\b{re.escape(w)}", q) for w in words):
            return c
    for pref in _PREFERRED_GROUP_HEADERS:
        for c in useful:
            if re.search(rf"\b{pref}", c.lower()):
                return c
    return min(useful, key=lambda c: (card[c], cands.index(c)))


def run_aggregation_tier(
    rows: list[dict], profile: ColumnProfile, user_query: str | None = None
) -> AggregationResult | None:
    """
    Tier A: pure local computation, generic across domains. Raw rows are
    consumed here and never passed anywhere else — the return value
    contains only already-aggregated numbers/counts (spec section 8,
    'Raw rows discarded after computation — never modeled').

    Returns None if the table has nothing aggregatable (no numeric column
    and no categorical column to count) — caller should fall back to Tier
    B or refuse, per the fail-loud-not-silent principle established after
    the field-mapping loophole (see engine.py FieldMappingError history).
    """
    group_col = choose_group_column(rows, profile, user_query)
    balance_cols = [c for c in profile.numeric if _RUNNING_BALANCE.search(c)]
    numeric_cols = [c for c in profile.numeric if c not in balance_cols]

    result = AggregationResult(row_count=len(rows))
    for col in balance_cols:
        vals = [v for v in (_to_number(r.get(col)) for r in rows) if v is not None]
        if vals:
            result.closing_values[col] = vals[-1]

    if numeric_cols:
        result.group_column = group_col
        for row in rows:
            if group_col:
                group_val = str(row.get(group_col, "Unknown")).strip() or "Unknown"
            else:
                group_val = "Overall"
            totals = result.group_totals.setdefault(group_val, {})
            counts = result.group_value_counts.setdefault(group_val, {})
            for num_col in numeric_cols:
                amount = _to_number(row.get(num_col))
                if amount is None:
                    totals.setdefault(num_col, 0.0)
                    continue
                totals[num_col] = totals.get(num_col, 0.0) + amount
                counts[num_col] = counts.get(num_col, 0) + 1
        return result

    if group_col:
        # No numeric column at all (e.g. letter grades, categorical
        # survey responses) — fall back to frequency counts, which is
        # still a pure local aggregate with zero raw rows sent.
        result.group_column = group_col
        counts = Counter(str(row.get(group_col, "Unknown")).strip() or "Unknown" for row in rows)
        result.group_counts = dict(counts)
        return result

    if result.closing_values:
        return result
    return None  # nothing aggregatable — caller decides what to do


def run_row_tier(
    rows: list[dict],
    profile: ColumnProfile,
    vault: PseudonymVault,
    redact_text=None,
) -> RowTierResult:
    """
    Tier B: pseudonymize sensitive columns, generalize numeric/date
    columns, and pass categorical columns through as-is — generic across
    domains. Categorical content (diagnosis, subject, clause type, grade)
    is kept because it's usually the actual content the user is asking
    about, the domain-general analogue of "the AI needs the amount, not
    the account number" (spec section 7).
    """
    result = RowTierResult()

    # Compute an adaptive bucket size per numeric column from its actual
    # observed range, rather than assuming a financial (~5000) scale —
    # see adaptive_bucket_size() docstring for the real bug this fixes
    # (a 1-5 rating column collapsing to a single meaningless bucket under
    # the old fixed financial default).
    bucket_sizes: dict[str, float] = {}
    for col in profile.numeric:
        values = []
        for row in rows:
            raw = row.get(col, "")
            try:
                values.append(float(str(raw).replace(",", "").replace("₹", "").replace("$", "").strip()))
            except (ValueError, TypeError):
                continue
        bucket_sizes[col] = adaptive_bucket_size(values)

    for row in rows:
        out_row: dict = {}
        for col, value in row.items():
            value_str = str(value) if value is not None else ""

            if col in profile.sensitive:
                entity_type = profile.sensitive[col]
                out_row[col] = vault.pseudonym_for(entity_type, value_str)
            elif col in profile.numeric:
                try:
                    num = float(value_str.replace(",", "").replace("₹", "").replace("$", "").strip())
                    out_row[col] = generalize_amount(num, bucket_size=bucket_sizes.get(col, 5000.0))
                except (ValueError, TypeError):
                    out_row[col] = value_str
            elif col in profile.date:
                out_row[col] = generalize_date(value_str, granularity="week")
            elif col in getattr(profile, "free_text", ()) and redact_text is not None:
                out_row[col] = redact_text(value_str) if value_str.strip() else value_str
            else:
                out_row[col] = value_str

        result.rows.append(out_row)

    return result
