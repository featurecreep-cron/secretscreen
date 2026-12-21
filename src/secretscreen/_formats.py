"""Value-format detection via vendored gitleaks patterns.

Layer 3: detect secrets by their value shape regardless of key name.
Uses 222 battle-tested regex patterns from the gitleaks project (MIT license).

Gitleaks patterns include optional keyword pre-filters for performance:
if a rule has keywords, we check for keyword presence before running the regex.
"""

from __future__ import annotations

import importlib.resources
import re
import tomllib
from dataclasses import dataclass
from functools import cache


@dataclass(frozen=True, slots=True)
class FormatRule:
    """A gitleaks detection rule. Its pattern is compiled the first time it is used.

    Compiling all 221 patterns was the largest single cost of importing this
    package, and one value rarely needs more than the few rules whose keywords
    it contains.
    """

    id: str
    description: str
    pattern: str
    flags: int
    keywords: tuple[str, ...]
    entropy: float | None
    secret_group: int

    @property
    def regex(self) -> re.Pattern[str]:
        """The compiled pattern. One that Python cannot compile matches nothing."""
        return _compile(self.pattern, self.flags)


# Matches nothing. Stands in for a pattern Python's re rejects, so one bad
# vendored rule cannot raise out of a redaction call. tests/test_formats.py
# asserts no rule resolves to this — a rule that silently never matches is a
# detection gap, and the test is what keeps it from being silent.
_NEVER = re.compile(r"(?!)")


@cache
def _compile(pattern: str, flags: int) -> re.Pattern[str]:
    # No warnings.catch_warnings() here: it swaps process-wide filter state and
    # is not thread-safe, which did not matter at import and does on a call
    # path. No vendored pattern warns; tests/test_formats.py holds that.
    try:
        return re.compile(pattern, flags)
    except re.error:
        return _NEVER


def _prepare_regex(pattern: str) -> tuple[str, int]:
    """Preprocess a gitleaks regex for Python compatibility.

    Gitleaks targets Go's regexp2 (PCRE-like). Python's re module requires
    global flags at the start of the expression. This extracts mid-pattern
    inline flags like (?i) and returns them as re module flags.

    Also replaces POSIX classes like [[:alnum:]] and unsupported escapes.
    """
    flags = 0

    # Extract (?i) that appears after position 0 — Python 3.11+ rejects these
    # We strip ALL (?i) occurrences and apply re.IGNORECASE globally.
    # This is slightly broader than the original intent (which scoped (?i) to
    # a subexpression) but matches the gitleaks behavior where (?i) typically
    # applies to the whole pattern.
    if "(?i)" in pattern:
        pattern = pattern.replace("(?i)", "")
        flags |= re.IGNORECASE

    # Replace \z (Go end-of-string anchor) with Python equivalent \Z
    pattern = pattern.replace(r"\z", r"\Z")

    return pattern, flags


def _load_rules() -> tuple[tuple[FormatRule, ...], frozenset[str]]:
    """Load gitleaks rules from vendored TOML. Patterns are compiled on first use.

    Returns (rules, all_keywords) where all_keywords is the union of
    every keyword across all rules, used for cross-rule pre-filtering.
    """
    toml_path = importlib.resources.files("secretscreen").joinpath("gitleaks.toml")
    data = tomllib.loads(toml_path.read_text(encoding="utf-8"))

    rules: list[FormatRule] = []
    all_kw: set[str] = set()
    for entry in data.get("rules", []):
        regex_str = entry.get("regex")
        if not regex_str:
            continue

        regex_str, flags = _prepare_regex(regex_str)

        keywords = tuple(entry.get("keywords", ()))
        all_kw.update(keywords)
        rules.append(
            FormatRule(
                id=entry["id"],
                description=entry.get("description", ""),
                pattern=regex_str,
                flags=flags,
                keywords=keywords,
                entropy=entry.get("entropy"),
                secret_group=entry.get("secretGroup", 0),
            )
        )

    return tuple(rules), frozenset(all_kw)


# Loaded once at import time; each pattern is compiled when first needed.
RULES: tuple[FormatRule, ...]
_ALL_KEYWORDS: frozenset[str]
RULES, _ALL_KEYWORDS = _load_rules()


def matches_known_format(value: str) -> FormatRule | None:
    """Check if a value matches any known secret format.

    Returns the matching rule, or None.
    Uses a two-phase keyword pre-filter: first builds the set of keywords
    present in the value (single pass), then checks per-rule intersection.
    """
    if len(value) < 8:
        return None  # too short for any meaningful format

    value_lower = value.lower()

    # Single-pass keyword scan: find which keywords appear in this value.
    # This replaces per-rule O(keywords × len(value)) substring scans
    # with one O(all_keywords × len(value)) pass + O(1) set lookups per rule.
    matched_keywords = {kw for kw in _ALL_KEYWORDS if kw in value_lower}

    for rule in RULES:
        # Keyword pre-filter: if the rule has keywords, at least one must
        # appear in the value (case-insensitive) before we bother with regex.
        if rule.keywords:
            if not matched_keywords.intersection(rule.keywords):
                continue

        if rule.regex.search(value):
            return rule

    return None
