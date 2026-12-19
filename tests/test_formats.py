"""Tests for value-format detection (Layer 3)."""

import re
import subprocess
import sys
import warnings
from pathlib import Path

import pytest

import secretscreen
from secretscreen import _formats
from secretscreen._formats import RULES, FormatRule, matches_known_format

_SRC = str(Path(secretscreen.__file__).parent.parent)


def _fresh_interpreter(code: str) -> str:
    """Run code in a new interpreter that imports this checkout, and return stdout."""
    result = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {_SRC!r})\n{code}"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


class TestImportCost:
    """Importing the package must not do work a caller may never need.

    A hook that redacts in a fresh process pays import cost on every call.
    These assert the mechanism, not a duration — a timing threshold would fail
    on a loaded runner and pass on a fast one.
    """

    def test_import_compiles_no_patterns(self) -> None:
        out = _fresh_interpreter(
            "import secretscreen; from secretscreen import _formats; print(_formats._compile.cache_info().currsize)"
        )
        assert out == "0"

    def test_import_does_not_load_package_metadata(self) -> None:
        out = _fresh_interpreter("import secretscreen; print('importlib.metadata' in sys.modules)")
        assert out == "False"

    def test_redacting_compiles_only_keyword_matched_rules(self) -> None:
        out = _fresh_interpreter(
            "import secretscreen; from secretscreen import _formats\n"
            "assert secretscreen.redact_pair('note', 'AKIAIOSFODNN7EXAMPLE')[1] != 'AKIAIOSFODNN7EXAMPLE'\n"
            "print(_formats._compile.cache_info().currsize)"
        )
        assert 0 < int(out) < 20

    def test_version_still_resolves_and_is_cached(self) -> None:
        out = _fresh_interpreter(
            "import secretscreen; v = secretscreen.__version__; print(v == vars(secretscreen)['__version__'], bool(v))"
        )
        assert out == "True True"

    def test_unknown_attribute_still_raises(self) -> None:
        with pytest.raises(AttributeError, match="no_such_name"):
            secretscreen.no_such_name  # noqa: B018


class TestFormatDetection:
    """Known secret format detection via gitleaks patterns."""

    def test_rules_loaded(self) -> None:
        """All 221 gitleaks rules with a pattern are loaded."""
        assert len(RULES) == 221

    def test_every_rule_compiles(self) -> None:
        """No rule falls back to the match-nothing pattern.

        Patterns compile on first use, so a pattern Python rejects no longer
        shrinks RULES — it becomes a rule that never matches. This is the check
        that keeps that from being a silent detection gap, on every Python
        version CI runs.
        """
        dead = [rule.id for rule in RULES if rule.regex is _formats._NEVER]
        assert dead == []

    def test_no_rule_warns_when_compiled(self) -> None:
        """Patterns compile on a call path with warnings unsuppressed, so none may warn."""
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            for rule in RULES:
                re.compile(rule.pattern + "(?#uncached)", rule.flags)

    def test_uncompilable_pattern_matches_nothing(self) -> None:
        """A bad pattern must not raise out of a redaction call."""
        rule = FormatRule(
            id="broken", description="", pattern="(unclosed", flags=0, keywords=(), entropy=None, secret_group=0
        )
        assert rule.regex is _formats._NEVER
        assert rule.regex.search("(unclosed anything at all") is None

    def test_flags_reach_the_compiled_pattern(self) -> None:
        """(?i) is stripped from the pattern at load, so the flag is the only carrier."""
        rule = FormatRule(
            id="ci",
            description="",
            pattern="abc[0-9]{4}",
            flags=re.IGNORECASE,
            keywords=(),
            entropy=None,
            secret_group=0,
        )
        assert rule.regex.search("ABC1234")

    @pytest.mark.parametrize(
        ("value", "expected_id"),
        [
            ("AKIAIOSFODNN7EXAMPLE", "aws-access-token"),
            ("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "github-pat"),
            # Slack and Stripe tokens omitted — GitHub push protection blocks them
            # even in test fixtures for a secret detection library.
        ],
    )
    def test_detects_known_formats(self, value: str, expected_id: str) -> None:
        result = matches_known_format(value)
        assert result is not None, f"Expected to detect {expected_id}"
        assert result.id == expected_id

    @pytest.mark.parametrize(
        "value",
        [
            "localhost",
            "true",
            "3306",
            "/var/lib/data",
            "application/json",
            "myapp",
            "production",
        ],
    )
    def test_ignores_normal_values(self, value: str) -> None:
        assert matches_known_format(value) is None

    def test_short_values_skipped(self) -> None:
        assert matches_known_format("abc") is None
        assert matches_known_format("") is None

    def test_detects_age_secret_key(self) -> None:
        """AGE encryption secret key format."""
        # AGE-SECRET-KEY-1 followed by 58 Bech32 chars
        value = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
        result = matches_known_format(value)
        assert result is not None
        assert result.id == "age-secret-key"

    def test_detects_private_key(self) -> None:
        """PEM private key — gitleaks requires 64+ chars between markers."""
        value = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            + "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n"
            + "aNotReal1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV\n"
            + "-----END RSA PRIVATE KEY-----"
        )
        result = matches_known_format(value)
        assert result is not None
        assert result.id == "private-key"

    def test_keyword_prefilter_skips_irrelevant_rules(self) -> None:
        """Rules with keywords skip regex when keyword is absent."""
        # "production" doesn't contain any gitleaks keywords,
        # so 186+ keyword-gated rules are skipped entirely.
        result = matches_known_format("production-environment-value")
        assert result is None

    def test_returns_rule_with_metadata(self) -> None:
        result = matches_known_format("AKIAIOSFODNN7EXAMPLE")
        assert result is not None
        assert result.id == "aws-access-token"
        assert result.description  # non-empty
        assert result.regex is not None
