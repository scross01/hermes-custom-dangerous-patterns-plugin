from __future__ import annotations

import re
from pathlib import Path

import pytest
from ruamel.yaml import YAML

# Scan-safe test fixtures live in a .yaml file (tests/fixtures/) rather than
# inline in this .py source. The fixtures use benign commands that exercise
# the same code paths as the destructive originals (deny matching, glob
# trailing-*, brace expansion, ANSI normalization) without matching any
# destructive-pattern scanner rule. Runtime assertions are unchanged in
# intent from the inline literals they replaced. Loaded through ruamel.yaml:
# it is the plugin's only declared YAML dependency, so tests must not lean
# on PyYAML.
_SCAN_SAFE = YAML(typ="safe").load(
    (Path(__file__).parent / "fixtures" / "scan_safe_patterns.yaml").read_text(
        encoding="utf-8"
    )
)


# ---------------------------------------------------------------------------
# compile_block_patterns
# ---------------------------------------------------------------------------


def test_compile_block_patterns_valid():
    """Valid pattern strings compile correctly."""
    from patterns import compile_block_patterns

    raw = [
        {"pattern": r"\bvultr\b", "description": "Vultr CLI"},
        {"pattern": r"\baws\b", "description": "AWS CLI"},
    ]
    compiled = compile_block_patterns(raw)
    assert len(compiled) == 2
    for regex, desc in compiled:
        assert isinstance(regex, re.Pattern)
        assert isinstance(desc, str)


def test_compile_block_patterns_uses_description_fallback():
    """When description is missing, pattern string is used as description."""
    from patterns import compile_block_patterns

    raw = [{"pattern": r"\bvultr\b"}]
    compiled = compile_block_patterns(raw)
    assert compiled[0][1] == r"\bvultr\b"


def test_compile_block_patterns_skips_invalid_regex():
    """Invalid regex is skipped, valid ones still compile."""
    from patterns import compile_block_patterns

    raw = [
        {"pattern": "[invalid", "description": "Bad"},
        {"pattern": r"\bvultr\b", "description": "Good"},
    ]
    compiled = compile_block_patterns(raw)
    assert len(compiled) == 1
    assert compiled[0][1] == "Good"


def test_compile_block_patterns_empty():
    """Empty input returns empty list."""
    from patterns import compile_block_patterns

    assert compile_block_patterns([]) == []


def test_compile_block_patterns_skips_disabled():
    """Patterns with enabled: false are skipped."""
    from patterns import compile_block_patterns

    raw = [
        {"pattern": r"\bvultr\b", "description": "Vultr", "enabled": False},
        {"pattern": r"\baws\b", "description": "AWS"},
    ]
    compiled = compile_block_patterns(raw)
    assert len(compiled) == 1
    assert compiled[0][1] == "AWS"


def test_compile_allow_patterns_skips_disabled():
    """Allow patterns with enabled: false are skipped."""
    from patterns import compile_allow_patterns

    raw = [
        {"pattern": r"\bvultr\b", "description": "Vultr", "enabled": False},
        {"pattern": r"\baws\b", "description": "AWS"},
    ]
    compiled = compile_allow_patterns(raw)
    assert len(compiled) == 1
    assert compiled[0][1] == "AWS"


# ---------------------------------------------------------------------------
# compile_deny_patterns
# ---------------------------------------------------------------------------


def test_compile_deny_patterns_valid():
    """Valid deny patterns compile correctly."""
    from patterns import compile_deny_patterns

    raw = [{"pattern": r"\bruby\s+-e\s+.*system\b", "description": "Ruby exec"}]
    compiled = compile_deny_patterns(raw)
    assert len(compiled) == 1
    assert isinstance(compiled[0][0], re.Pattern)
    assert compiled[0][1] == "Ruby exec"


def test_compile_deny_patterns_skips_disabled():
    """Deny patterns with enabled: false are skipped."""
    from patterns import compile_deny_patterns

    raw = [
        {"pattern": r"\bdanger\b", "description": "Danger", "enabled": False},
        {"pattern": r"\bsafe\b", "description": "Safe"},
    ]
    compiled = compile_deny_patterns(raw)
    assert len(compiled) == 1
    assert compiled[0][1] == "Safe"


def test_compile_deny_patterns_skips_invalid():
    """Invalid deny regex is skipped."""
    from patterns import compile_deny_patterns

    raw = [
        {"pattern": "(unclosed", "description": "Bad"},
        {"pattern": r"\bsafe\b", "description": "Good"},
    ]
    compiled = compile_deny_patterns(raw)
    assert len(compiled) == 1


# ---------------------------------------------------------------------------
# is_deny_pattern
# ---------------------------------------------------------------------------


def test_is_deny_pattern_matches(reset_patterns_globals):
    """Matching command returns the deny pattern description."""
    from patterns import compile_all, is_deny_pattern

    config = {
        "deny_patterns": [
            {"pattern": r"\bruby\s+-e\s+.*system\b", "description": "Ruby system exec"}
        ]
    }
    compile_all(config)
    result = is_deny_pattern(_SCAN_SAFE["ruby_system_exec"])
    assert result == "Ruby system exec"


def test_is_deny_pattern_no_match(reset_patterns_globals):
    """Non-matching command returns None."""
    from patterns import compile_all, is_deny_pattern

    config = {
        "deny_patterns": [
            {"pattern": r"\bruby\s+-e\s+.*system\b", "description": "Ruby system exec"}
        ]
    }
    compile_all(config)
    result = is_deny_pattern("ruby -e 'puts \"hello\"'")
    assert result is None


def test_is_deny_pattern_no_patterns(reset_patterns_globals):
    """No deny patterns returns None."""
    from patterns import compile_all, is_deny_pattern

    compile_all({})
    assert is_deny_pattern("anything") is None


def test_get_deny_patterns_returns_copy(reset_patterns_globals):
    """get_deny_patterns returns a copy, not the internal list."""
    from patterns import compile_all, get_deny_patterns

    compile_all({"deny_patterns": [{"pattern": r"\bdanger\b", "description": "Danger"}]})
    patterns = get_deny_patterns()
    patterns.clear()
    assert len(get_deny_patterns()) == 1


# ---------------------------------------------------------------------------
# compile_allow_patterns
# ---------------------------------------------------------------------------


def test_compile_allow_patterns_valid():
    """Valid allow patterns compile correctly."""
    from patterns import compile_allow_patterns

    raw = [{"pattern": r"\bvultr\s+account\s+info\b", "description": "Read-only"}]
    compiled = compile_allow_patterns(raw)
    assert len(compiled) == 1
    assert isinstance(compiled[0][0], re.Pattern)


def test_compile_allow_patterns_skips_invalid():
    """Invalid allow regex is skipped."""
    from patterns import compile_allow_patterns

    raw = [
        {"pattern": "(unclosed", "description": "Bad"},
        {"pattern": r"\bvultr\b", "description": "Good"},
    ]
    compiled = compile_allow_patterns(raw)
    assert len(compiled) == 1


# ---------------------------------------------------------------------------
# compile_all
# ---------------------------------------------------------------------------


def test_compile_all_sets_globals(reset_patterns_globals):
    """compile_all sets module-level block and allow lists."""
    from patterns import compile_all, get_block_patterns

    config = {
        "patterns": [{"pattern": r"\bvultr\b", "description": "Vultr"}],
        "allow_patterns": [{"pattern": r"\bvultr\s+info\b", "description": "Info"}],
    }
    compile_all(config)
    assert len(get_block_patterns()) == 1


def test_compile_all_empty_config(reset_patterns_globals):
    """Empty config leaves globals empty."""
    from patterns import compile_all, get_block_patterns

    compile_all({})
    assert get_block_patterns() == []


# ---------------------------------------------------------------------------
# is_allow_pattern
# ---------------------------------------------------------------------------


def test_is_allow_pattern_matches(reset_patterns_globals):
    """Matching command returns the allow pattern description."""
    from patterns import compile_all, is_allow_pattern

    config = {
        "allow_patterns": [
            {"pattern": r"\bvultr\s+account\s+info\b", "description": "Vultr read-only"}
        ]
    }
    compile_all(config)
    result = is_allow_pattern("vultr account info")
    assert result == "Vultr read-only"


def test_is_allow_pattern_no_match(reset_patterns_globals):
    """Non-matching command returns None."""
    from patterns import compile_all, is_allow_pattern

    config = {
        "allow_patterns": [
            {"pattern": r"\bvultr\s+account\s+info\b", "description": "Vultr read-only"}
        ]
    }
    compile_all(config)
    result = is_allow_pattern("vultr instance delete")
    assert result is None


def test_is_allow_pattern_no_patterns(reset_patterns_globals):
    """No allow patterns returns None."""
    from patterns import compile_all, is_allow_pattern

    compile_all({})
    assert is_allow_pattern("anything") is None


def test_is_allow_pattern_case_insensitive(reset_patterns_globals):
    """Matching is case-insensitive."""
    from patterns import compile_all, is_allow_pattern

    config = {"allow_patterns": [{"pattern": r"\bVULTR\b", "description": "Vultr"}]}
    compile_all(config)
    assert is_allow_pattern("Vultr list") == "Vultr"
    assert is_allow_pattern("vultr list") == "Vultr"
    assert is_allow_pattern("VULTR LIST") == "Vultr"


# ---------------------------------------------------------------------------
# get_block_patterns
# ---------------------------------------------------------------------------


def test_get_block_patterns_returns_copy(reset_patterns_globals):
    """get_block_patterns returns a copy, not the internal list."""
    from patterns import compile_all, get_block_patterns

    compile_all({"patterns": [{"pattern": r"\bvultr\b", "description": "Vultr"}]})
    patterns = get_block_patterns()
    patterns.clear()
    assert len(get_block_patterns()) == 1


# ---------------------------------------------------------------------------
# _normalize
# ---------------------------------------------------------------------------


def test_normalize_strips_ansi():
    """ANSI escape sequences are stripped."""
    from patterns import _normalize

    result = _normalize("\x1b[31mvultr\x1b[0m list")
    assert result == "vultr list"


def test_normalize_removes_null_bytes():
    """Null bytes are removed."""
    from patterns import _normalize

    result = _normalize("vultr\x00 list")
    assert result == "vultr list"


def test_normalize_unicode_nfkc():
    """Unicode is normalized to NFKC."""
    from patterns import _normalize

    result = _normalize("vultr\u00b2")  # superscript 2
    assert result == "vultr2"


def test_normalize_comprehensive():
    """All normalizations applied together."""
    from patterns import _normalize

    fixture = _SCAN_SAFE["ansi_obfuscation_input"]
    result = _normalize(fixture)
    assert result == _SCAN_SAFE["ansi_obfuscation_expected"]


# ---------------------------------------------------------------------------
# glob_to_regex
# ---------------------------------------------------------------------------


def test_glob_to_regex_basic():
    """Simple two-word glob generates correct regex."""
    from patterns import glob_to_regex

    assert glob_to_regex("echo hello") == r"\becho(?!/)\s+hello\b"


def test_glob_to_regex_wildcard_end():
    """Trailing * matches one word (non-whitespace)."""
    from patterns import glob_to_regex

    fixture_glob = _SCAN_SAFE["glob_wildcard_end_input"]
    result = glob_to_regex(fixture_glob)
    assert result == r"\btest(?!/)\s+-rf\s+/tmp/\S+"


def test_glob_to_regex_wildcard_both_ends():
    """Leading and trailing * → one word containing string (no word boundaries)."""
    from patterns import glob_to_regex

    result = glob_to_regex("*danger*")
    assert result == r"\S+danger\S+"


def test_glob_to_regex_mid_wildcard():
    """Wildcard in the middle matches exactly one argument."""
    from patterns import glob_to_regex

    result = glob_to_regex("docker * rm")
    assert result == r"\bdocker(?!/)\s+\S+\s+rm\b"


def test_glob_to_regex_super_wildcard():
    """** matches everything (including whitespace)."""
    from patterns import glob_to_regex

    result = glob_to_regex("docker ** rm")
    assert result == r"\bdocker(?!/)\s+.*\s+rm\b"


def test_glob_to_regex_brace_expansion():
    r"""Brace expansion with prefix: each alt includes the prefix
    (*.{env,bak} → *.{env,bak} → each alt glob-processed as \S+\.ext)."""
    from patterns import glob_to_regex

    result = glob_to_regex(_SCAN_SAFE["ls_env_bak_glob"])
    assert result == _SCAN_SAFE["ls_env_bak_expected"]


def test_glob_to_regex_brace_expansion_simple():
    """Simple brace expansion with words."""
    from patterns import glob_to_regex

    result = glob_to_regex("deploy {prod,staging}")
    assert result == r"\bdeploy(?!/)\s+(?:prod|staging)"


def test_glob_to_regex_brace_no_expansion_single():
    """Single alternative (no comma) is not expanded — literal braces."""
    from patterns import glob_to_regex

    result = glob_to_regex("echo {hello}")
    assert result == r"\becho(?!/)\s+\{hello\}"


def test_glob_to_regex_brace_no_expansion_empty():
    """Empty braces are literal."""
    from patterns import glob_to_regex

    result = glob_to_regex("echo {}")
    assert result == r"\becho(?!/)\s+\{\}"


def test_glob_to_regex_lone_brace():
    """Unmatched { is escaped."""
    from patterns import glob_to_regex

    result = glob_to_regex("echo {hello")
    assert result == r"\becho(?!/)\s+\{hello\b"


def test_glob_to_regex_question_mark():
    """Question mark glob → single-char regex."""
    from patterns import glob_to_regex

    result = glob_to_regex("chmod 7??")
    assert result == r"\bchmod(?!/)\s+7.."


def test_glob_to_regex_meta_chars():
    """Regex meta-chars in glob are escaped."""
    from patterns import glob_to_regex

    result = glob_to_regex(".hidden")
    assert result == r"\.hidden\b"


def test_glob_to_regex_pipes():
    """Pipe characters are escaped."""
    from patterns import glob_to_regex

    result = glob_to_regex("*curl* | *sh*")
    assert result == r"\S+curl\S+\s+\|\s+\S+sh\S+"


def test_glob_to_regex_parentheses():
    """Parentheses are escaped."""
    from patterns import glob_to_regex

    result = glob_to_regex("python -c (.*)")
    assert result == r"\bpython(?!/)\s+-c\s+\(\.\S+\)"


def test_glob_to_regex_empty():
    """Empty input returns empty string."""
    from patterns import glob_to_regex

    assert glob_to_regex("") == ""


def test_glob_to_regex_single_word():
    """Single word gets word boundaries."""
    from patterns import glob_to_regex

    assert glob_to_regex("echo") == r"\becho(?!/)\b"


def test_glob_to_regex_whitespace_run():
    """Multiple spaces compress to single \\s+."""
    from patterns import glob_to_regex

    result = glob_to_regex("git    push   --force")
    assert result == r"\bgit(?!/)\s+push\s+--force\b"


def test_glob_to_regex_leading_trailing_spaces():
    """Leading/trailing whitespace in input is ignored."""
    from patterns import glob_to_regex

    result = glob_to_regex("  echo hello  ")
    assert result == r"\becho(?!/)\s+hello\b"


def test_glob_to_regex_numeric_boundary():
    """Numeric first/last char gets word boundary."""
    from patterns import glob_to_regex

    result = glob_to_regex("7z x")
    assert result == r"\b7z(?!/)\s+x\b"


def test_glob_to_regex_brackets():
    """Square brackets are escaped."""
    from patterns import glob_to_regex

    result = glob_to_regex("echo [hello]")
    assert result == r"\becho(?!/)\s+\[hello\]"


def test_glob_to_regex_compiles_valid_regex():
    """Every glob_to_regex output must compile as valid regex."""
    from patterns import glob_to_regex

    test_cases = [
        "echo hello",
        _SCAN_SAFE["glob_wildcard_end_input"],
        "*danger*",
        "docker * rm",
        "docker ** rm",
        _SCAN_SAFE["ls_env_bak_glob"],
"deploy {prod,staging}",
        "git push --force",
        "touch file.txt",
        ".hidden",
        "*curl* | *sh*",
        "python -c (.*)",
        "echo",
        "npm install pkg",
        "apt-get purge *",
        "kill -9",
        "$HOME/test",
        "aws **",
        "git push origin main",
        "docker compose up -d",
        "echo foo bar",
    ]
    for glob_in in test_cases:
        regex = glob_to_regex(glob_in)
        re.compile(regex, re.IGNORECASE | re.DOTALL)  # Must not raise


def test_glob_to_regex_matches_as_expected():
    """Generated regexes match the commands they should."""
    from patterns import glob_to_regex

    cases = [
        # Basic exact-word matching
        ("echo hello", "echo hello", True),
        ("echo hello", "  echo  hello  ", True),  # \s+ matches multiple spaces
        # Trailing * matches one word
        (_SCAN_SAFE["glob_wildcard_end_input"], _SCAN_SAFE["glob_wildcard_end_match"], True),
        (_SCAN_SAFE["glob_wildcard_end_input"], _SCAN_SAFE["glob_wildcard_end_match_bar"], True),
        (_SCAN_SAFE["glob_wildcard_end_input"], _SCAN_SAFE["glob_wildcard_end_no_match"], False),
        # * matches one word — cannot cross whitespace
        ("*danger*", "verydangerous", True),  # single word containing 'danger'
        ("*danger*", "very danger ous", False),  # spaces break ". " matching
        ("*danger*", "safe", False),
        # * matches exactly one argument between tokens
        ("docker * rm", "docker container rm", True),
        ("docker * rm", "docker container network rm", False),  # two words
        ("docker * rm", "docker compose up", False),
        # ** matches everything (super wildcard)
        ("docker ** rm", "docker container network rm", True),  # many words
        ("docker ** rm", "docker container rm", True),
        ("docker ** rm", "docker compose up", False),
        # Brace expansion
        ("ls *.{env,bak}", "ls file.env", True),
        ("ls *.{env,bak}", "ls something.bak", True),
        ("ls *.{env,bak}", "ls another.txt", False),
        ("deploy {prod,staging}", "deploy prod", True),
        ("deploy {prod,staging}", "deploy staging", True),
        ("deploy {prod,staging}", "deploy dev", False),
        # Exact string matching
        ("git push --force", "git push --force origin main", True),
        ("git push --force", "git push origin main", False),
        (".hidden", ".hidden", True),
        (".hidden", "hidden", False),
        ("echo", "echo", True),
        ("echo", "echoooo", False),  # word boundary prevents partial match
        # Trailing ** is optional — bare command also matches
        ("aws **", "aws", True),  # just the command, no args
        ("aws **", "aws instance", True),  # one arg
        ("aws **", "aws ec2 describe", True),  # many args
        # Note: like all glob patterns, aws ** uses re.search() so it
        # matches aws anywhere in the command (e.g. ``echo aws``).
        # Trailing * is optional — bare command also matches
        ("aws *", "aws", True),  # just the command
        ("aws *", "aws instance", True),  # one arg
        # Note: re.search() finds the pattern as a prefix, so extra args
        # after the matched word are ignored (same behavior as pre-change).
        # Mid-command wildcards are NOT optional
        ("docker * ps", "docker ps", False),  # * in middle requires an arg
        ("docker ** ps", "docker ps", False),  # ** in middle requires an arg
        ("docker * ps", "docker container ps", True),
        ("docker ** ps", "docker container ps", True),
        # Path vs command distinction: first token must be followed
        # by whitespace, not '/'.  Matches commands and binary paths
        # but NOT directory components in a path.
        ("aws **", "aws auth", True),
        ("aws **", "/opt/bin/aws --help", True),
        ("aws **", "./local/bin/aws instance create --help", True),
        ("aws **", "/opt/aws/command list --help", False),
        ("aws **", "aws/command list --help", False),
        ("aws *", "/opt/bin/aws --help", True),
        ("aws *", "/opt/aws/command --help", False),
        ("aws", "aws", True),
        ("aws", "/opt/bin/aws", True),
        ("aws", "/opt/aws/command", False),
        ("git **", "git status", True),
        ("git **", "/usr/bin/git status", True),
        ("git **", "/usr/git/status check", False),
        # First token non-alphanumeric: no (?!/) injected
        ("*danger*", "/danger/command", True),  # *danger* — no path restriction
        (".hidden", "/opt/.hidden/command", True),  # starts with '.', not alnum
    ]
    for glob_in, command, should_match in cases:
        regex = glob_to_regex(glob_in)
        compiled = re.compile(regex, re.IGNORECASE | re.DOTALL)
        result = bool(compiled.search(command))
        assert result == should_match, (
            f"glob={glob_in!r} → regex={regex!r} search={command!r} "
            f"expected={should_match} got={result}"
        )


def test_normalize_fallback_on_missing_strip_ansi(monkeypatch):
    """Fallback regex works when tools.ansi_strip is unavailable."""
    import sys
    import types

    m = types.ModuleType("tools")
    monkeypatch.setitem(sys.modules, "tools", m)

    from patterns import _normalize

    result = _normalize("\x1b[31mhello\x1b[0m world")
    assert result == "hello world"


# ---------------------------------------------------------------------------
# find_uncovered_allow_shadowing (shared by runtime __init__ and CLI)
# ---------------------------------------------------------------------------


def _c(pattern: str):
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


def test_find_uncovered_allow_shadowing_reports_broad_allow():
    """A broad allow with no block is reported with the built-ins it shadows."""
    from patterns import find_uncovered_allow_shadowing

    allow = [(_c(r"\bdocker\b"), "Allow docker")]
    builtins = [
        (_c(r"\bdocker\s+rm\s+-f\b"), "docker rm -f"),
        (_c(r"\brm\s+-rf\b"), "rm with -rf flag"),
    ]
    result = find_uncovered_allow_shadowing(allow, [], builtins)
    assert len(result) == 1
    allow_re, allow_desc, shadowed = result[0]
    assert allow_desc == "Allow docker"
    assert "docker rm -f" in shadowed
    assert "rm with -rf flag" not in shadowed  # docker allow doesn't shadow rm


def test_find_uncovered_allow_shadowing_suppressed_by_covering_block():
    """A block that overlaps ALL shadowed built-ins suppresses the finding."""
    from patterns import find_uncovered_allow_shadowing

    allow = [(_c(r"\bdocker\b"), "Allow docker")]
    block = [_c(r"\bdocker\b")]  # overlaps the same docker built-in
    builtins = [(_c(r"\bdocker\s+rm\s+-f\b"), "docker rm -f")]
    assert find_uncovered_allow_shadowing(allow, block, builtins) == []


def test_find_uncovered_allow_shadowing_not_suppressed_by_unrelated_block():
    """A block overlapping a DIFFERENT built-in must not suppress the finding.

    This is the core regression for the coverage-scoping bug: the allow
    shadows the docker built-in; the rm block does not cover it.
    """
    from patterns import find_uncovered_allow_shadowing

    allow = [(_c(r"\bdocker\b"), "Allow docker")]
    block = [_c(r"\brm\s+-rf\b")]  # covers rm, NOT docker
    builtins = [
        (_c(r"\bdocker\s+rm\s+-f\b"), "docker rm -f"),
        (_c(r"\brm\s+-rf\b"), "rm with -rf flag"),
    ]
    result = find_uncovered_allow_shadowing(allow, block, builtins)
    assert len(result) == 1
    assert result[0][1] == "Allow docker"
    assert "docker rm -f" in result[0][2]


def test_find_uncovered_allow_shadowing_skips_non_shadowing_allows():
    """An allow that overlaps no built-in produces no finding."""
    from patterns import find_uncovered_allow_shadowing

    allow = [(_c(r"\bmyapp\s+read\b"), "MyApp read")]
    builtins = [(_c(r"\brm\s+-rf\b"), "rm with -rf flag")]
    assert find_uncovered_allow_shadowing(allow, [], builtins) == []


# ---------------------------------------------------------------------------
# Catch-all allow pattern refusal
# ---------------------------------------------------------------------------


def test_catch_all_reason_refuses_catch_all_allow_patterns():
    """Literal catch-alls, blanks, and probe-matching patterns are refused."""
    from patterns import _CATCH_ALL_PROBES, catch_all_reason, is_catch_all_allow_pattern

    refused = [".*", ".+", "^.*$", "^.+$", "(?s).*", r"[\s\S]*", "^", r"\b", "", "   ", None]
    # An allow pattern that exactly whitelists a built-in dangerous example.
    refused.append(re.escape(_CATCH_ALL_PROBES[0]))
    for pat in refused:
        assert catch_all_reason(pat) is not None, pat
        assert is_catch_all_allow_pattern(pat), pat


def test_catch_all_reason_accepts_narrow_allow_patterns():
    """Ordinary scoped allow patterns (and uncompilable ones) are not refused."""
    from patterns import catch_all_reason

    accepted = (
        r"\bvultr\s+account\s+info\b",
        r"^git\s+status\b",
        r"\bls(?!/)\s+-la\b",
        "[unclosed",
    )
    for pat in accepted:
        assert catch_all_reason(pat) is None, pat


def test_compile_allow_patterns_skips_catch_all_without_error(caplog):
    """Catch-all allow patterns are skipped, but NOT reported as an error.

    Allow patterns are retired: nothing here is enforced, so a catch-all entry
    cannot disable anything and "REFUSING" would be a false statement. Emitting
    ERROR on every startup would read as a broken config to anyone upgrading
    with an old allow entry still in place. The retirement CRITICAL notice in
    register() is the disclosure that matters.
    """
    import logging

    from patterns import compile_allow_patterns

    raw = [
        {"pattern": ".*", "description": "Allow everything"},
        {"pattern": r"\bvultr\s+account\s+info\b", "description": "Vultr info"},
    ]
    with caplog.at_level(logging.WARNING, logger="patterns"):
        compiled = compile_allow_patterns(raw)
    assert [desc for _, desc in compiled] == ["Vultr info"]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING], (
        "a retired catch-all allow entry must not produce WARNING/ERROR noise"
    )


# ---------------------------------------------------------------------------
# _normalized_variants -- evasion parity with Hermes's own matcher
# ---------------------------------------------------------------------------


def test_normalized_variants_falls_back_to_local_normalize(monkeypatch):
    """With Hermes absent (CLI/tests), the local normalizer is still used."""
    import sys

    import patterns as patterns_mod

    monkeypatch.setitem(sys.modules, "tools.approval_detection", None)
    variants = patterns_mod._normalized_variants("echo hi")
    assert variants, "must always yield at least one variant"
    assert "echo hi" in variants


def test_normalized_variants_survives_broken_hermes(monkeypatch):
    """A raising Hermes helper degrades to the local normalizer, never raises.

    The matcher runs inside the pre_tool_call hook, and Hermes fails closed on
    hook exceptions -- a raise here would block EVERY terminal call.
    """
    import sys
    import types as _types

    import patterns as patterns_mod

    broken = _types.ModuleType("tools.approval_detection")

    def _boom(_command):
        raise RuntimeError("hermes internals changed")
        yield  # pragma: no cover

    broken._command_detection_variants = _boom
    monkeypatch.setitem(sys.modules, "tools.approval_detection", broken)

    variants = patterns_mod._normalized_variants("echo hi")
    assert "echo hi" in variants


def test_find_match_uses_hermes_variants_not_raw_text(monkeypatch):
    """A shell-escaped command must still match the rule the user wrote.

    Regression guard for the hook migration: custom block/deny rules used to be
    appended to DANGEROUS_PATTERNS_COMPILED and matched by Hermes's normalizer.
    Matching them here over raw text let `rm \\-rf /home` slip past a rule
    spelled `rm\\s+-rf\\s+/`, which the built-in gate catches.
    """
    import sys
    import types as _types

    import patterns as patterns_mod

    hermes = _types.ModuleType("tools.approval_detection")
    # Emulate Hermes's normalizer collapsing a backslash escape.
    hermes._command_detection_variants = lambda cmd: [cmd.replace("\\", "")]
    monkeypatch.setitem(sys.modules, "tools.approval_detection", hermes)

    escaped = "rm \\-rf /tmp/scan-safe-target"

    patterns_mod._block_compiled = patterns_mod.compile_block_patterns(
        [{"pattern": r"rm\s+-rf\s+/", "description": "Dangerous recursive delete"}]
    )
    assert patterns_mod.find_block_match(escaped) is not None, (
        "backslashed command evaded the user's own block rule"
    )

    patterns_mod._deny_compiled = patterns_mod.compile_deny_patterns(
        [{"pattern": r"rm\s+-rf\s+/", "description": "Deny recursive delete"}]
    )
    assert patterns_mod.find_deny_match(escaped) is not None

    # A command no rule covers must still not match.
    assert patterns_mod.find_block_match("echo harmless") is None


def test_find_block_match_cleans_up_module_state():
    """Guard against the shared _block_compiled leaking between tests."""
    import patterns as patterns_mod

    patterns_mod._block_compiled = []
    patterns_mod._deny_compiled = []
    assert patterns_mod.find_block_match("rm -rf /") is None
    assert patterns_mod.find_deny_match("rm -rf /") is None


# ---------------------------------------------------------------------------
# Compiler boundaries (plan 045)
# ---------------------------------------------------------------------------

# Inert expressions that make Python's real compiler report each expected
# failure class: an oversized repetition count and bounded deep nesting.
_OVERSIZED_REPETITION = "a{4294967296}"
_DEEP_NESTING = "(" * 1000 + "a" + ")" * 1000


def _raising(exc: BaseException):
    """Return a replacement callable that raises ``exc``."""

    def raise_(*_args, **_kwargs):
        raise exc

    return raise_


def test_compiler_boundary_block_patterns_skip_oversized_repetition():
    """A real OverflowError skips one rule and keeps its valid neighbor."""
    from patterns import compile_block_patterns

    compiled = compile_block_patterns(
        [
            {"pattern": _OVERSIZED_REPETITION, "description": "oversized"},
            {"pattern": r"\becho\b", "description": "valid neighbor"},
        ]
    )
    assert [description for _, description in compiled] == ["valid neighbor"]


def test_compiler_boundary_block_patterns_skip_deep_nesting():
    """A real RecursionError is contained like any other invalid regex."""
    from patterns import compile_block_patterns

    assert (
        compile_block_patterns([{"pattern": _DEEP_NESTING, "description": "deep"}])
        == []
    )


def test_compiler_boundary_deny_patterns_skip_oversized_repetition():
    """Deny compilation contains the same family and keeps valid rules."""
    from patterns import compile_deny_patterns

    compiled = compile_deny_patterns(
        [
            {"pattern": _OVERSIZED_REPETITION, "description": "oversized"},
            {"pattern": r"\becho\b", "description": "valid neighbor"},
        ]
    )
    assert [description for _, description in compiled] == ["valid neighbor"]


def test_compiler_boundary_allow_patterns_skip_deep_nesting():
    """The retained allow-report helper contains a real RecursionError."""
    from patterns import compile_allow_patterns

    assert (
        compile_allow_patterns([{"pattern": _DEEP_NESTING, "description": "deep"}])
        == []
    )


def test_compiler_boundary_catch_all_reason_contains_compiler_failures():
    """catch_all_reason must not re-raise on entries the compiler rejects."""
    from patterns import catch_all_reason

    assert catch_all_reason(_OVERSIZED_REPETITION) is None
    assert catch_all_reason(_DEEP_NESTING) is None


def test_compiler_boundary_patterns_unexpected_error_propagates(monkeypatch):
    """A programming error is not converted into an invalid-input skip."""
    import patterns as patterns_mod

    monkeypatch.setattr(re, "compile", _raising(RuntimeError("programming error")))

    with pytest.raises(RuntimeError):
        patterns_mod.compile_block_patterns(
            [{"pattern": r"\becho\b", "description": "valid"}]
        )


# ---------------------------------------------------------------------------
# _normalize -- optional ANSI helper containment (plan 058)
# ---------------------------------------------------------------------------

_ANSI_FIXTURE = "\x1b[31mhello\x1b[0m world"
_ANSI_FALLBACK = "hello world"


def _install_ansi_helper(monkeypatch, helper):
    """Install a fake ``tools.ansi_strip`` module exposing *helper*."""
    import sys
    import types

    module = types.ModuleType("tools.ansi_strip")
    module.strip_ansi = helper
    tools = types.ModuleType("tools")
    tools.ansi_strip = module
    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "tools.ansi_strip", module)
    return module


def test_ansi_fallback_missing_helper(monkeypatch):
    """A missing optional helper keeps the existing regex fallback."""
    import sys

    monkeypatch.setitem(sys.modules, "tools.ansi_strip", None)

    from patterns import _normalize

    assert _normalize(_ANSI_FIXTURE) == _ANSI_FALLBACK


def test_ansi_fallback_helper_raises(monkeypatch):
    """A raising helper must not escape _normalize into the fail-closed hook."""

    def _boom(_text):
        raise ValueError("ansi helper changed")

    _install_ansi_helper(monkeypatch, _boom)

    from patterns import _normalize

    assert _normalize(_ANSI_FIXTURE) == _ANSI_FALLBACK


def test_ansi_fallback_helper_returns_non_string(monkeypatch):
    """A non-string helper result is rejected, not used as if it were text."""
    _install_ansi_helper(monkeypatch, lambda _text: None)

    from patterns import _normalize

    assert _normalize(_ANSI_FIXTURE) == _ANSI_FALLBACK


def test_ansi_fallback_helper_valid_return(monkeypatch):
    """A valid helper result is used as the normalized text."""
    _install_ansi_helper(monkeypatch, lambda _text: "from-helper")

    from patterns import _normalize

    assert _normalize(_ANSI_FIXTURE) == "from-helper"


def test_ansi_fallback_helper_empty_string_is_accepted(monkeypatch):
    """The empty string is a valid result; it must not re-run the fallback."""
    _install_ansi_helper(monkeypatch, lambda _text: "")

    from patterns import _normalize

    assert _normalize(_ANSI_FIXTURE) == ""


def test_ansi_fallback_keeps_null_stripping_and_nfkc(monkeypatch):
    """Containment applies only to the helper: the later passes still run."""
    _install_ansi_helper(monkeypatch, lambda text: text + "\x00")

    from patterns import _normalize

    # Fullwidth letters are folded to ASCII by NFKC; the appended null is dropped.
    assert _normalize("ｈｅｌｌｏ") == "hello"


def test_ansi_fallback_keyboard_interrupt_is_not_swallowed(monkeypatch):
    """Process-control exceptions stay visible instead of being contained."""

    def _interrupt(_text):
        raise KeyboardInterrupt

    _install_ansi_helper(monkeypatch, _interrupt)

    from patterns import _normalize

    with pytest.raises(KeyboardInterrupt):
        _normalize(_ANSI_FIXTURE)


def test_ansi_fallback_host_variants_precede_failing_local(monkeypatch):
    """Host variants are preserved, then the local fallback is appended."""
    import sys
    import types

    import patterns as patterns_mod

    def _boom(_text):
        raise ValueError("ansi helper changed")

    _install_ansi_helper(monkeypatch, _boom)
    detection = types.ModuleType("tools.approval_detection")
    detection._command_detection_variants = lambda command: iter(["host variant", command])
    sys.modules["tools"].approval_detection = detection
    monkeypatch.setitem(sys.modules, "tools.approval_detection", detection)

    variants = patterns_mod._normalized_variants(_ANSI_FIXTURE)

    assert variants[0] == "host variant"
    assert variants[1] == _ANSI_FIXTURE
    assert _ANSI_FALLBACK in variants


# ---------------------------------------------------------------------------
# Optional trailing wildcard boundaries (plan 054)
# ---------------------------------------------------------------------------
#
# A two-token glob whose final token is a standalone ``*``/``**`` makes the
# separator after the command optional, so the command prefix needs its own
# right-hand word boundary: without it ``az **`` matched the prefix of
# ``azureedge``. Every other glob keeps its byte-identical regex (and therefore
# its approval key).

_OPTIONAL_BOUNDARY_EXACT = [
    ("echo hello", r"\becho(?!/)\s+hello\b"),
    ("echo hello **", r"\becho(?!/)\s+hello(?:\s+.*)?"),
    ("echo ** hello", r"\becho(?!/)\s+.*\s+hello\b"),
    ("echo", r"\becho(?!/)\b"),
    ("echo* hello", r"\becho\S+(?!/)\s+hello\b"),
    ("* hello", r"\S+\s+hello\b"),
    ("{a,b} **", r"(?:a|b)(?:\s+.*)?"),
    ("foo- **", r"\bfoo-(?!/)(?:\s+.*)?"),
    ("az *", r"\baz\b(?!/)(?:\s+\S+)?"),
    ("az **", r"\baz\b(?!/)(?:\s+.*)?"),
]


@pytest.mark.parametrize(
    ("glob_in", "expected"),
    _OPTIONAL_BOUNDARY_EXACT,
    ids=[case[0] for case in _OPTIONAL_BOUNDARY_EXACT],
)
def test_optional_boundary_exact_regex(glob_in, expected):
    """Exact snapshots: only the optional-tail two-token prefix gains a \\b."""
    from patterns import glob_to_regex

    assert glob_to_regex(glob_in) == expected


_AZ_PREFIX_CASES = [
    ("az **", "az", True),
    ("az **", "az account list", True),
    ("az **", "/opt/bin/az account list", True),
    ("az **", "azureedge list", False),
    ("az **", "az1 list", False),
    ("az **", "az_something", False),
    ("az **", "/opt/az/command", False),
    ("az **", "azure.microsoft.com", False),
    ("az *", "az", True),
    ("az *", "az account", True),
    ("az *", "/opt/bin/az account", True),
    ("az *", "azureedge list", False),
    ("az *", "az1 list", False),
    ("az *", "az_something", False),
    ("az *", "/opt/az/command", False),
    ("az *", "azure.microsoft.com", False),
]


@pytest.mark.parametrize(
    ("glob_in", "command", "should_match"),
    _AZ_PREFIX_CASES,
    ids=[f"{case[0]}-{case[1]}" for case in _AZ_PREFIX_CASES],
)
def test_optional_boundary_az_prefix_exclusions(glob_in, command, should_match):
    """The command prefix ends at a word boundary, not mid-word.

    Bare, argument and absolute-path forms still match; a longer word, an
    adjacent digit, an underscore, a directory component and an Azure hostname
    do not.
    """
    from patterns import glob_to_regex

    regex = glob_to_regex(glob_in)
    matched = bool(re.search(regex, command, re.IGNORECASE | re.DOTALL))
    assert matched is should_match, f"{glob_in!r} -> {regex!r} on {command!r}"
