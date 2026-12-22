from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# _resolve_config_path
# ---------------------------------------------------------------------------


def test_resolve_default_path_no_hermes_constants(monkeypatch, tmp_path):
    """Fallback to ~/.hermes/ when hermes_constants is not importable."""
    # Isolate from the user's actual home directory (which may have .d/)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    _mods = {k: v for k, v in sys.modules.items() if k != "hermes_constants"}
    with pytest.MonkeyPatch.context() as mp:
        mp.setitem(sys.modules, "hermes_constants", {})
        mp.delitem(sys.modules, "hermes_constants", raising=False)

        from config import _resolve_config_path

        result = _resolve_config_path()
    assert result == tmp_path / ".hermes" / "custom-dangerous-patterns"


def test_resolve_path_with_hermes_constants(mock_hermes_constants, tmp_hermes_home):
    """Uses hermes_constants.get_hermes_home() when available."""
    from config import _resolve_config_path

    result = _resolve_config_path()
    assert result == tmp_hermes_home / "custom-dangerous-patterns"


def test_resolve_path_env_var(monkeypatch, tmp_path):
    """HERMES_CUSTOM_PATTERNS_PATH env var takes precedence."""
    custom_path = tmp_path / "custom.yaml"
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(custom_path))

    from config import _resolve_config_path

    result = _resolve_config_path()
    # A YAML-shaped override names the legacy file; resolution normalizes it
    # to the suffixless policy directory.
    assert result == custom_path.with_suffix("")


# ---------------------------------------------------------------------------
# _load_yaml
# ---------------------------------------------------------------------------


def test_load_yaml_missing_file(tmp_path):
    """Missing file returns None."""
    from config import _load_yaml

    result = _load_yaml(tmp_path / "nonexistent.yaml")
    assert result is None


def test_load_yaml_valid(config_with_content):
    """Valid YAML file returns parsed dict."""
    from config import _load_yaml

    result = _load_yaml(config_with_content)
    assert isinstance(result, dict)
    assert "patterns" in result
    assert "allow_patterns" in result


def test_load_yaml_invalid_syntax(tmp_path):
    """Invalid YAML returns None."""
    path = tmp_path / "bad.yaml"
    path.write_text("{{{{ invalid: yaml", encoding="utf-8")

    from config import _load_yaml

    result = _load_yaml(path)
    assert result is None


def test_load_yaml_not_a_dict(tmp_path):
    """Non-dict YAML returns None."""
    path = tmp_path / "scalar.yaml"
    path.write_text("just a string", encoding="utf-8")

    from config import _load_yaml

    result = _load_yaml(path)
    assert result is None


# ---------------------------------------------------------------------------
# _validate_pattern
# ---------------------------------------------------------------------------


def test_validate_pattern_valid():
    """Valid pattern dict returns normalized entry."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"pattern": r"\bvultr\b", "description": "Vultr CLI", "examples": ["vultr list"]},
        0,
        "patterns",
    )
    assert result is not None
    assert result["pattern"] == r"\bvultr\b"
    assert result["description"] == "Vultr CLI"
    assert result["examples"] == ["vultr list"]
    assert result["enabled"] is True  # default
    assert result["group"] == ""  # default


def test_validate_pattern_disabled():
    """Pattern with enabled: false is preserved as disabled."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"pattern": r"\bvultr\b", "description": "Vultr CLI", "enabled": False},
        0,
        "patterns",
    )
    assert result is not None
    assert result["enabled"] is False


def test_validate_pattern_with_group():
    """Pattern with group tag preserves the group."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"pattern": r"\bvultr\b", "description": "Vultr CLI", "group": "cloud"},
        0,
        "patterns",
    )
    assert result is not None
    assert result["group"] == "cloud"


def test_validate_pattern_enabled_non_bool_defaults_true():
    """Non-bool enabled value defaults to True."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"pattern": r"\bvultr\b", "description": "Vultr CLI", "enabled": "yes"},
        0,
        "patterns",
    )
    assert result is not None
    assert result["enabled"] is True


def test_validate_pattern_protected():
    """Pattern with protected: true preserves the flag."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"pattern": r"\bvultr\b", "description": "Vultr CLI", "protected": True},
        0,
        "patterns",
    )
    assert result is not None
    assert result["protected"] is True


def test_validate_pattern_protected_defaults_false():
    """Pattern without protected field defaults to False."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"pattern": r"\bvultr\b", "description": "Vultr CLI"},
        0,
        "patterns",
    )
    assert result is not None
    assert result["protected"] is False


def test_validate_pattern_not_a_dict():
    """Non-dict entry returns None."""
    from config import _validate_pattern

    result = _validate_pattern("not a dict", 0, "patterns")
    assert result is None


def test_validate_pattern_missing_pattern():
    """Missing pattern field returns None."""
    from config import _validate_pattern

    result = _validate_pattern({"description": "no pattern here"}, 0, "patterns")
    assert result is None


def test_validate_pattern_empty_pattern():
    """Empty pattern string returns None."""
    from config import _validate_pattern

    result = _validate_pattern({"pattern": ""}, 0, "patterns")
    assert result is None


def test_validate_pattern_invalid_regex():
    """Invalid regex returns None."""
    from config import _validate_pattern

    result = _validate_pattern({"pattern": "[invalid"}, 0, "patterns")
    assert result is None


def test_validate_pattern_glob_only():
    """Glob without pattern auto-generates the regex."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"glob": "echo hello", "description": "Echo hello"},
        0,
        "patterns",
    )
    assert result is not None
    assert result["pattern"] == r"\becho(?!/)\s+hello\b"
    assert result["glob"] == "echo hello"
    assert result["description"] == "Echo hello"


def test_validate_pattern_glob_and_pattern():
    """When both glob and pattern are present, pattern is used as-is."""
    from config import _validate_pattern

    result = _validate_pattern(
        {
            "glob": "echo hello",
            "pattern": r"\banother\s+pattern\b",
            "description": "Custom pattern",
        },
        0,
        "patterns",
    )
    assert result is not None
    # Pattern should be the explicit one, not auto-generated from glob
    assert result["pattern"] == r"\banother\s+pattern\b"
    assert result["glob"] == "echo hello"


def test_validate_pattern_glob_no_pattern_both_missing():
    """Neither glob nor pattern returns None."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"description": "nothing here"},
        0,
        "patterns",
    )
    assert result is None


def test_validate_pattern_glob_empty_string_no_pattern():
    """Glob is empty string, no pattern, returns None."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"glob": "", "description": "empty glob"},
        0,
        "patterns",
    )
    assert result is None


def test_validate_pattern_glob_non_string():
    """Glob non-string value is ignored."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"glob": True, "pattern": r"\bvultr\b", "description": "Vultr"},
        0,
        "patterns",
    )
    assert result is not None
    assert result["pattern"] == r"\bvultr\b"
    # Non-string glob should not be stored
    assert "glob" not in result


def test_validate_pattern_glob_on_allow_patterns():
    """Glob-only entry works for allow patterns too."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"glob": "echo allow", "description": "Allow echo"},
        0,
        "allow_patterns",
    )
    assert result is not None
    assert result["pattern"] == r"\becho(?!/)\s+allow\b"
    assert result["glob"] == "echo allow"


def test_validate_pattern_glob_on_deny_patterns():
    """Glob-only entry works for deny patterns too."""
    from config import _validate_pattern

    result = _validate_pattern(
        {"glob": "echo deny", "description": "Deny echo"},
        0,
        "deny_patterns",
    )
    assert result is not None
    assert result["pattern"] == r"\becho(?!/)\s+deny\b"
    assert result["glob"] == "echo deny"


# ---------------------------------------------------------------------------
# _validate_config
# ---------------------------------------------------------------------------


def test_validate_config_full(sample_config):
    """Full valid config returns all three pattern lists."""
    from config import _validate_config

    result = _validate_config(sample_config)
    assert len(result["patterns"]) == 2
    assert len(result["allow_patterns"]) == 1
    assert len(result["deny_patterns"]) == 0


def test_validate_config_with_deny_patterns():
    """Config with deny_patterns validates correctly."""
    from config import _validate_config

    raw = {
        "deny_patterns": [
            {"pattern": r"\bruby\s+-e\s+.*system\b", "description": "Ruby system exec"},
        ],
    }
    result = _validate_config(raw)
    assert len(result["deny_patterns"]) == 1
    assert result["deny_patterns"][0]["description"] == "Ruby system exec"


def test_validate_config_deny_not_list():
    """deny_patterns field that is not a list logs warning, returns empty."""
    from config import _validate_config

    result = _validate_config({"deny_patterns": "not a list"})
    assert result["deny_patterns"] == []


def test_validate_config_empty():
    """Empty config returns empty lists."""
    from config import _validate_config

    result = _validate_config({})
    assert result == {"patterns": [], "allow_patterns": [], "deny_patterns": []}


def test_validate_config_patterns_not_list():
    """patterns field that is not a list logs warning, returns empty."""
    from config import _validate_config

    result = _validate_config({"patterns": "not a list"})
    assert result["patterns"] == []


def test_validate_config_allow_not_list():
    """allow_patterns field that is not a list logs warning, returns empty."""
    from config import _validate_config

    result = _validate_config({"allow_patterns": "not a list"})
    assert result["allow_patterns"] == []


# ---------------------------------------------------------------------------
# load_config
# ---------------------------------------------------------------------------


def test_load_config_missing_defaults(reset_config_cache, mock_hermes_constants):
    """Missing config file returns empty pattern lists."""
    from config import load_config

    result = load_config()
    assert result == {"patterns": [], "allow_patterns": [], "deny_patterns": []}


def test_load_config_with_valid_config(
    reset_config_cache,
    config_with_content,
    mock_hermes_constants,
):
    """Valid config returns loaded patterns."""
    from config import load_config

    result = load_config()
    assert len(result["patterns"]) == 2
    assert len(result["allow_patterns"]) == 1


def test_load_config_caching(reset_config_cache, mock_hermes_constants, config_with_content):
    """Second call without force=True returns cached result."""
    from config import load_config

    _first = load_config()
    second = load_config()
    assert second is _first


def test_load_config_force_true(reset_config_cache, mock_hermes_constants, config_with_content):
    """force=True bypasses cache."""
    from config import load_config

    _first = load_config()

    import config as cfg

    cfg._config_cache = {"patterns": [], "allow_patterns": []}
    forced = load_config(force=True)
    assert len(forced["patterns"]) == 2


def test_load_config_env_var_override(reset_config_cache, tmp_path, monkeypatch):
    """Config loaded from env var override path."""
    custom_path = tmp_path / "custom.yaml"
    custom_path.write_text(
        """
patterns:
  - pattern: '\\bgcloud\\b'
    description: 'GCP CLI'
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(custom_path))

    from config import load_config

    result = load_config(integrity_check=False)
    assert len(result["patterns"]) == 1
    assert result["patterns"][0]["description"] == "GCP CLI"


# ---------------------------------------------------------------------------
# Hash / integrity (v0.2.0)
# ---------------------------------------------------------------------------


def test_resolve_hash_path():
    """Hash file is alongside config in the same directory."""
    from pathlib import Path

    from config import _resolve_hash_path

    config_path = Path("/home/user/.hermes/custom-dangerous-patterns.yaml")
    result = _resolve_hash_path(config_path)
    assert result == Path("/home/user/.hermes/.custom-patterns-hash")


def test_compute_config_hash():
    """Same text produces same hash, different text produces different hash."""
    from config import _compute_config_hash

    h1 = _compute_config_hash("patterns:\n  - pattern: test")
    h2 = _compute_config_hash("patterns:\n  - pattern: test")
    h3 = _compute_config_hash("patterns:\n  - pattern: other")
    assert h1 == h2
    assert h1 != h3
    assert len(h1) == 64  # SHA-256 hex digest


def test_load_hash_data_missing(tmp_path):
    """Missing hash file returns empty dict."""
    from config import _load_hash_data

    result = _load_hash_data(tmp_path / "nonexistent.json")
    assert result == {}


def test_load_hash_data_valid(tmp_path):
    """Valid hash file returns parsed data."""
    from config import _load_hash_data

    hash_path = tmp_path / "hash.json"
    hash_path.write_text('{"config_hash": "abc123"}', encoding="utf-8")
    result = _load_hash_data(hash_path)
    assert result == {"config_hash": "abc123"}


def test_save_and_load_hash_data_roundtrip(tmp_path):
    """Saved hash data can be loaded back."""
    from config import _load_hash_data, _save_hash_data

    hash_path = tmp_path / "hash.json"
    data = {"config_hash": "def456", "protected": {"key": "hash"}}
    _save_hash_data(hash_path, data)
    loaded = _load_hash_data(hash_path)
    assert loaded == data


def test_check_protected_patterns_missing(caplog):
    """Missing protected pattern logs CRITICAL."""
    from config import _check_protected_patterns

    validated = {"patterns": []}
    previous = {"protected": {"Critical Pattern": "somehash"}}

    with caplog.at_level("CRITICAL"):
        _check_protected_patterns(validated, previous)

    assert any("PROTECTED PATTERN MISSING" in r.message for r in caplog.records)
    assert any("Critical Pattern" in r.message for r in caplog.records)


def test_check_protected_patterns_modified(caplog):
    """Modified protected pattern regex logs CRITICAL."""
    import hashlib

    from config import _check_protected_patterns

    validated = {
        "patterns": [
            {
                "pattern": r"\bnewpattern\b",
                "description": "Critical Pattern",
                "protected": True,
                "enabled": True,
            }
        ]
    }
    previous = {"protected": {"0:Critical Pattern": hashlib.sha256(rb"\bOldPattern\b").hexdigest()}}

    with caplog.at_level("CRITICAL"):
        _check_protected_patterns(validated, previous)

    assert any("PROTECTED PATTERN MODIFIED" in r.message for r in caplog.records)


def test_check_protected_patterns_unchanged(caplog):
    """Unchanged protected pattern logs nothing."""
    import hashlib

    from config import _check_protected_patterns

    validated = {
        "patterns": [
            {
                "pattern": r"\bvultr\b",
                "description": "Vultr CLI",
                "protected": True,
                "enabled": True,
            }
        ]
    }
    previous = {"protected": {"0:Vultr CLI": hashlib.sha256(rb"\bvultr\b").hexdigest()}}

    with caplog.at_level("CRITICAL"):
        _check_protected_patterns(validated, previous)

    assert not any("PROTECTED" in r.message for r in caplog.records)


def test_check_protected_patterns_no_previous(caplog):
    """No previous protected patterns logs nothing."""
    from config import _check_protected_patterns

    validated = {
        "patterns": [
            {
                "pattern": r"\bvultr\b",
                "description": "Vultr CLI",
                "protected": True,
                "enabled": True,
            }
        ]
    }

    with caplog.at_level("CRITICAL"):
        _check_protected_patterns(validated, {})

    assert not any("PROTECTED" in r.message for r in caplog.records)


def _complete_inspection(validated: dict, raw: dict | None = None):
    from config import ConfigInspection

    return ConfigInspection(
        config=validated,
        raw={} if raw is None else raw,
        diagnostics=[],
        complete=True,
    )


def test_check_config_integrity_hash_changed(caplog, tmp_path):
    """Changed config hash logs WARNING on second run."""
    import json

    from config import _check_config_integrity, _compute_config_hash

    config_path = tmp_path / "config.yaml"
    config_path.write_text("patterns: []\n", encoding="utf-8")
    hash_path = tmp_path / ".custom-patterns-hash"
    validated = {"patterns": [{}], "allow_patterns": [], "deny_patterns": []}

    # Simulate a previous session with a different config hash (of other text,
    # not the empty string an unreadable source would produce).
    hash_data = {
        "config_hash": _compute_config_hash("patterns:\n  - pattern: 'old'\n"),
        "pattern_counts": {"patterns": 0, "allow_patterns": 0, "deny_patterns": 0},
    }
    hash_path.write_text(json.dumps(hash_data), encoding="utf-8")

    with caplog.at_level("WARNING"):
        _check_config_integrity(config_path, _complete_inspection(validated), validated, True)

    assert any("CONFIG CHANGED" in r.message for r in caplog.records)


def test_check_config_integrity_hash_reads_file_text(caplog, tmp_path):
    """The stored hash is compared with file text, not the inspection payload."""
    import json

    from config import _check_config_integrity, _compute_config_hash

    config_path = tmp_path / "config.yaml"
    text = "patterns: []\n"
    config_path.write_text(text, encoding="utf-8")
    hash_path = tmp_path / ".custom-patterns-hash"
    validated = {"patterns": [{}], "allow_patterns": [], "deny_patterns": []}
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": _compute_config_hash(text),
                "pattern_counts": {"patterns": 0, "allow_patterns": 0, "deny_patterns": 0},
            }
        ),
        encoding="utf-8",
    )

    # Matching file text must stay quiet even though raw/validated differ:
    # hashing the inspection payload instead of the file would warn here.
    inspection = _complete_inspection(validated, raw={"patterns": [{"pattern": "x"}]})
    with caplog.at_level("WARNING"):
        _check_config_integrity(config_path, inspection, validated, True)

    assert not any("CONFIG CHANGED" in r.message for r in caplog.records)


def test_check_config_integrity_first_run_no_warning(caplog, tmp_path):
    """First run (no previous hash) logs nothing about changes."""
    from config import _check_config_integrity

    config_path = tmp_path / "config.yaml"
    validated = {"patterns": [], "allow_patterns": [], "deny_patterns": []}

    with caplog.at_level("WARNING"):
        _check_config_integrity(config_path, _complete_inspection(validated), validated, True)

    assert not any("CONFIG CHANGED" in r.message for r in caplog.records)


@pytest.mark.parametrize("has_source", [True, False], ids=["empty-source", "no-source"])
def test_check_config_integrity_first_run_baseline_follows_source_presence(tmp_path, has_source):
    """An existing empty source seeds a baseline; no source at all stays quiet.

    A blank/comment-only document loads as {}, exactly like a {} document, so
    it is a real (empty) policy. The first-run guard remains for the case with
    no source at all, such as an empty config directory.
    """
    from config import (
        ConfigInspection,
        _check_config_integrity,
        _compute_config_hash,
        _load_hash_data,
    )

    config_path = tmp_path / "config.yaml"
    text = "# comment only\n"
    if has_source:
        config_path.write_text(text, encoding="utf-8")
    validated = {"patterns": [], "allow_patterns": [], "deny_patterns": []}
    inspection = ConfigInspection(
        config=validated,
        raw={} if has_source else None,
        diagnostics=[],
        complete=True,
    )

    _check_config_integrity(config_path, inspection, validated, True)

    hash_path = tmp_path / ".custom-patterns-hash"
    if has_source:
        assert _load_hash_data(hash_path)["config_hash"] == _compute_config_hash(text)
    else:
        assert not hash_path.exists()


def test_check_config_integrity_disabled(caplog, tmp_path):
    """integrity_check=False skips all checks."""
    from config import _check_config_integrity

    config_path = tmp_path / "config.yaml"
    validated = {"patterns": [], "allow_patterns": [], "deny_patterns": []}

    with caplog.at_level("WARNING"):
        _check_config_integrity(config_path, _complete_inspection(validated), validated, False)

    assert not caplog.records


def test_load_config_with_integrity_check(
    reset_config_cache,
    config_with_content,
    mock_hermes_constants,
):
    """load_config runs integrity checks by default."""
    from config import load_config

    result = load_config()
    assert len(result["patterns"]) == 2


def test_load_config_skip_integrity(reset_config_cache, config_with_content, mock_hermes_constants):
    """load_config skips integrity when integrity_check=False."""
    from config import load_config

    result = load_config(integrity_check=False)
    assert len(result["patterns"]) == 2


def test_load_raw_config_text_single_file(tmp_path):
    from config import _load_raw_config_text

    path = tmp_path / "config.yaml"
    path.write_text("patterns:\n  - pattern: test", encoding="utf-8")
    result = _load_raw_config_text(path)
    assert "test" in result


def test_load_raw_config_text_directory(tmp_path):
    from config import _load_raw_config_text

    d = tmp_path / "config.d"
    d.mkdir()
    (d / "10-cloud.yaml").write_text("patterns:\n  - pattern: aws", encoding="utf-8")
    (d / "00-base.yaml").write_text("patterns:\n  - pattern: base", encoding="utf-8")
    result = _load_raw_config_text(d)
    assert "base" in result
    assert "aws" in result
    assert result.index("base") < result.index("aws")


def test_load_raw_config_text_empty_dir(tmp_path):
    from config import _load_raw_config_text

    d = tmp_path / "empty.d"
    d.mkdir()
    assert _load_raw_config_text(d) == ""


def test_load_raw_config_text_missing(tmp_path):
    from config import _load_raw_config_text

    assert _load_raw_config_text(tmp_path / "nonexistent") == ""


def test_integrity_check_directory_mode(
    reset_config_cache,
    mock_hermes_constants,
    tmp_hermes_home,
    caplog,
):
    import json

    from config import load_config

    config_dir = tmp_hermes_home / "custom-dangerous-patterns"
    config_dir.mkdir()
    (config_dir / "10-test.yaml").write_text(
        "patterns:\n  - pattern: '\\btest\\b'\n    description: 'Test pattern'\n",
        encoding="utf-8",
    )

    hash_path = tmp_hermes_home / ".custom-patterns-hash"
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": "aaaa",
                "pattern_counts": {"patterns": 0, "allow_patterns": 0, "deny_patterns": 0},
            }
        ),
        encoding="utf-8",
    )

    with caplog.at_level("WARNING"):
        result = load_config()

    assert len(result["patterns"]) == 1
    assert any("CONFIG CHANGED" in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# Directory config (v0.2.0)
# ---------------------------------------------------------------------------


def test_load_yaml_directory_mode(tmp_path):
    """Directory with *.yaml files merges them in alphabetical order."""
    from config import _load_yaml

    d = tmp_path / "config.d"
    d.mkdir()
    (d / "00-block.yaml").write_text(
        "patterns:\n  - pattern: '\\\\bvultr\\\\b'\n    description: 'Vultr CLI'",
        encoding="utf-8",
    )
    (d / "10-allow.yaml").write_text(
        "allow_patterns:\n  - pattern: '\\\\bvultr\\\\s+info\\\\b'\n    description: 'Vultr info'",
        encoding="utf-8",
    )

    result = _load_yaml(d)
    assert result is not None
    assert len(result["patterns"]) == 1
    assert len(result["allow_patterns"]) == 1
    assert result["patterns"][0]["description"] == "Vultr CLI"


def test_load_yaml_directory_empty(tmp_path):
    """Empty directory returns None."""
    from config import _load_yaml

    d = tmp_path / "empty.d"
    d.mkdir()
    result = _load_yaml(d)
    assert result is None


def test_load_yaml_directory_merges_lists(tmp_path):
    """Multiple files with the same key append their list entries."""
    from config import _load_yaml

    d = tmp_path / "config.d"
    d.mkdir()
    (d / "00-block.yaml").write_text(
        "patterns:\n  - pattern: '\\\\bvultr\\\\b'\n    description: 'Vultr CLI'",
        encoding="utf-8",
    )
    (d / "10-more.yaml").write_text(
        "patterns:\n  - pattern: '\\\\baws\\\\b'\n    description: 'AWS CLI'",
        encoding="utf-8",
    )

    result = _load_yaml(d)
    assert result is not None
    assert len(result["patterns"]) == 2
    assert result["patterns"][0]["description"] == "Vultr CLI"
    assert result["patterns"][1]["description"] == "AWS CLI"


# ---------------------------------------------------------------------------
# Combined mode: file + sibling .d/ directory)
# ---------------------------------------------------------------------------


def test_load_yaml_combined_sibling_file_and_dir(tmp_path):
    """Directory mode with a sibling .yaml file merges both locations.

    Both ~/.hermes/custom-dangerous-patterns.yaml and
    ~/.hermes/custom-dangerous-patterns/ exist. The sibling file's
    entries form the baseline; directory files are merged on top.
    """
    from config import _load_yaml

    # Create the sibling .yaml file
    sibling = tmp_path / "custom-dangerous-patterns.yaml"
    sibling.write_text(
        "patterns:\n"
        "  - pattern: '\\\\bvultr\\\\b'\n"
        "    description: 'Vultr CLI (from file)'\n"
        "allow_patterns: []\n"
        "deny_patterns: []\n",
        encoding="utf-8",
    )

    # Create the .d/ directory with its own patterns
    d = tmp_path / "custom-dangerous-patterns"
    d.mkdir()
    (d / "10-cloud.yaml").write_text(
        "patterns:\n"
        "  - pattern: '\\\\baws\\\\b'\n"
        "    description: 'AWS CLI (from dir)'\n"
        "allow_patterns:\n"
        "  - pattern: '\\\\baws\\\\s+info\\\\b'\n"
        "    description: 'AWS info (from dir)'\n",
        encoding="utf-8",
    )

    result = _load_yaml(d)
    assert result is not None
    # Should have patterns from both locations
    assert len(result["patterns"]) == 2
    descriptions = {e["description"] for e in result["patterns"]}
    assert "Vultr CLI (from file)" in descriptions
    assert "AWS CLI (from dir)" in descriptions
    # allow_patterns from dir only
    assert len(result["allow_patterns"]) == 1
    assert result["allow_patterns"][0]["description"] == "AWS info (from dir)"


def test_load_yaml_combined_dir_overrides_file_on_dedup(tmp_path):
    """When the same pattern exists in both file and dir, dir wins (last)."""
    from config import _load_yaml

    # Sibling file has the pattern enabled
    sibling = tmp_path / "custom-dangerous-patterns.yaml"
    sibling.write_text(
        "patterns:\n"
        "  - pattern: '\\\\bduplicate\\\\b'\n"
        "    description: 'Duplicate (from file)'\n"
        "    enabled: true\n",
        encoding="utf-8",
    )

    # Directory has the same pattern but disabled
    d = tmp_path / "custom-dangerous-patterns"
    d.mkdir()
    (d / "99-custom.yaml").write_text(
        "patterns:\n"
        "  - pattern: '\\\\bduplicate\\\\b'\n"
        "    description: 'Duplicate (from dir)'\n"
        "    enabled: false\n",
        encoding="utf-8",
    )

    result = _load_yaml(d)
    assert result is not None
    assert len(result["patterns"]) == 1
    # Dir entry wins (last occurrence)
    assert result["patterns"][0]["description"] == "Duplicate (from dir)"
    assert result["patterns"][0]["enabled"] is False


def test_load_yaml_combined_dir_only_no_sibling(tmp_path):
    """Directory mode without a sibling file loads only the directory."""
    from config import _load_yaml

    d = tmp_path / "custom-dangerous-patterns"
    d.mkdir()
    (d / "10-test.yaml").write_text(
        "patterns:\n  - pattern: '\\\\btest\\\\b'\n    description: 'Test pattern'\n",
        encoding="utf-8",
    )

    result = _load_yaml(d)
    assert result is not None
    assert len(result["patterns"]) == 1
    assert result["patterns"][0]["description"] == "Test pattern"


# ---------------------------------------------------------------------------
# _pattern_key / _dedup_entries with glob-only entries
# ---------------------------------------------------------------------------


def test_dedup_entries_glob_only_preserves_all():
    """Glob-only entries are not collapsed during dedup.

    When entries have ``glob`` but no ``pattern``, the fallback in
    ``_pattern_key`` uses the glob string as the key, so all entries
    survive dedup instead of being treated as duplicates with empty
    key.
    """
    from config import _dedup_entries

    entries = [
        {"glob": "echo hello", "description": "Echo hello"},
        {"glob": "echo world", "description": "Echo world"},
        {"glob": "echo foo", "description": "Echo foo"},
    ]
    result = _dedup_entries(entries)
    assert len(result) == 3


def test_dedup_entries_mixed_glob_and_pattern_preserves_all():
    """Mix of glob-only and pattern-only entries are all preserved."""
    from config import _dedup_entries

    entries = [
        {"glob": "echo hello", "description": "From glob"},
        {"pattern": r"\becho\b", "description": "From pattern"},
    ]
    result = _dedup_entries(entries)
    assert len(result) == 2


def test_dedup_entries_glob_only_collapses_identical_globs():
    """Exact same glob string is still deduped (last wins)."""
    from config import _dedup_entries

    entries = [
        {"glob": "echo hello", "description": "First"},
        {"glob": "echo hello", "description": "Second"},
    ]
    result = _dedup_entries(entries)
    assert len(result) == 1
    assert result[0]["description"] == "Second"


def test_resolve_config_path_combined_mode(tmp_path, monkeypatch):
    """When both file and dir exist, resolve_config_path returns the dir."""
    import types

    # Create sibling file
    (tmp_path / "custom-dangerous-patterns.yaml").write_text("patterns: []\n", encoding="utf-8")
    # Create sibling dir
    (tmp_path / "custom-dangerous-patterns").mkdir()
    (tmp_path / "custom-dangerous-patterns" / "test.yaml").write_text(
        "patterns: []\n", encoding="utf-8"
    )

    mock_constants = types.ModuleType("hermes_constants")
    mock_constants.get_hermes_home = lambda: tmp_path
    monkeypatch.setitem(sys.modules, "hermes_constants", mock_constants)

    # Clear cached config path by reimporting
    import config as cfg_mod

    monkeypatch.setitem(sys.modules, "config", cfg_mod)
    from config import _resolve_config_path

    result = _resolve_config_path()
    # In combined mode, directory is returned so writes go to 99-custom.yaml
    assert result == tmp_path / "custom-dangerous-patterns"


def test_validate_config_keeps_retired_allow_patterns(caplog):
    """Retired allow entries stay LOADED so list/remove/enable can still see them.

    They used to be dropped at load time, which made them invisible -- the
    opposite of what retirement needs. Nothing is enforced either way now, so
    keeping them is both safe and necessary for the operator to clean up.
    """
    import logging

    from config import _validate_config

    raw = {
        "allow_patterns": [
            {"pattern": ".*", "description": "Allow everything"},
            {"pattern": r"\bvultr\s+account\s+info\b", "description": "Vultr info"},
        ],
        "deny_patterns": [{"pattern": ".*", "description": "Deny everything"}],
    }
    with caplog.at_level(logging.ERROR, logger="config"):
        result = _validate_config(raw)
    assert [e["description"] for e in result["allow_patterns"]] == [
        "Allow everything",
        "Vultr info",
    ]
    assert len(result["deny_patterns"]) == 1
    assert not any("REFUSING" in rec.getMessage() for rec in caplog.records)


def test_validate_config_catch_all_allow_disabled_entry_is_kept(caplog):
    """A disabled catch-all allow entry is inert, so it stays visible to list/remove/enable."""
    import logging

    from config import _validate_config

    raw = {"allow_patterns": [{"pattern": ".*", "description": "Paused", "enabled": False}]}
    with caplog.at_level(logging.ERROR, logger="config"):
        result = _validate_config(raw)
    assert [e["description"] for e in result["allow_patterns"]] == ["Paused"]
    assert result["allow_patterns"][0]["enabled"] is False
    assert not any("REFUSING" in rec.getMessage() for rec in caplog.records)


def test_validate_config_normalizes_retired_allow_pattern(caplog):
    """Retired allow patterns are still normalized like any other entry."""
    import logging

    from config import _validate_config

    raw = {"allow_patterns": [{"pattern": ".*  ", "description": "Padded"}]}
    with caplog.at_level(logging.ERROR, logger="config"):
        result = _validate_config(raw)
    assert [e["pattern"] for e in result["allow_patterns"]] == [".*"]
    assert not any("REFUSING" in rec.getMessage() for rec in caplog.records)


# ---------------------------------------------------------------------------
# Allow-pattern retirement notice (0.5.0)
# ---------------------------------------------------------------------------


def test_allow_retirement_notice_none_when_absent():
    """No allow patterns -> no notice (the common case must stay quiet)."""
    from config import allow_pattern_retirement_notice

    assert allow_pattern_retirement_notice({"allow_patterns": []}, Path("/tmp/x.yaml")) is None


def test_allow_retirement_notice_counts_active_and_total():
    """The notice must quantify what stopped being enforced, and say what to do."""
    from config import allow_pattern_retirement_notice

    config = {
        "allow_patterns": [
            {"pattern": "a", "description": "A"},
            {"pattern": "b", "description": "B", "enabled": False},
        ]
    }
    notice = allow_pattern_retirement_notice(config, Path("/tmp/my.yaml"))
    assert notice is not None
    assert "1 active of 2 total" in notice
    assert "/tmp/my.yaml" in notice
    assert "command_allowlist" in notice
    assert "remove --type allow" in notice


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


def test_compiler_boundary_glob_config_real_recursion_in_child():
    """A really recursive brace chain is contained at the config boundary.

    Adjacent brace groups recurse in the converter's suffix processing. This
    runs a bounded chain in a disposable child with a finite timeout so the
    real RecursionError is exercised without touching this process's
    recursion limit.
    """
    import os
    import subprocess

    repo_root = Path(__file__).resolve().parent.parent
    deep_glob = "{a,b}" * 1500
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(repo_root)!r})\n"
        "from config import _validate_pattern\n"
        "result = _validate_pattern("
        f"{{'glob': {deep_glob!r}, 'description': 'deep'}}, 0, 'patterns')\n"
        "assert result is None, result\n"
        "print('contained')\n"
    )
    completed = subprocess.run(
        [sys.executable, "-B", "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert completed.returncode == 0, completed.stderr
    assert "contained" in completed.stdout
    assert "Traceback" not in completed.stderr


def test_compiler_boundary_glob_config_rejects_entries_and_keeps_neighbor(monkeypatch):
    """Repeated conversion failures reject only their entries."""
    import patterns

    monkeypatch.setattr(patterns, "glob_to_regex", _raising(RecursionError("bounded test failure")))

    from config import _validate_config

    validated = _validate_config(
        {
            "patterns": [
                {"glob": "{a,b}{a,b}", "description": "bad one"},
                {"glob": "{a,b}{a,b}", "description": "bad two"},
                {"pattern": r"\becho\b", "description": "good"},
            ]
        }
    )
    assert [entry["description"] for entry in validated["patterns"]] == ["good"]


def test_compiler_boundary_glob_config_explicit_pattern_wins(monkeypatch):
    """A stored explicit pattern is used as-is; the glob is not converted."""
    import patterns

    calls: list[str] = []

    def fail(glob: str):
        calls.append(glob)
        raise OverflowError("bounded test failure")

    monkeypatch.setattr(patterns, "glob_to_regex", fail)

    from config import _validate_pattern

    result = _validate_pattern(
        {"glob": "{a,b}{a,b}", "pattern": r"\becho\b", "description": "explicit"},
        0,
        "patterns",
    )
    assert result is not None
    assert result["pattern"] == r"\becho\b"
    assert result["glob"] == "{a,b}{a,b}"
    assert calls == []


def test_compiler_boundary_glob_config_disabled_entry_is_still_rejected(monkeypatch):
    """Disabled entries are validated too, so a bad glob still rejects one."""
    import patterns

    monkeypatch.setattr(patterns, "glob_to_regex", _raising(RecursionError("bounded test failure")))

    from config import _validate_pattern

    result = _validate_pattern({"glob": "{a,b}{a,b}", "enabled": False}, 0, "patterns")
    assert result is None


def test_compiler_boundary_glob_config_unexpected_error_propagates(monkeypatch):
    """A programming error is not converted into an invalid-input skip."""
    import patterns

    monkeypatch.setattr(patterns, "glob_to_regex", _raising(ValueError("programming error")))

    from config import _validate_pattern

    with pytest.raises(ValueError):
        _validate_pattern({"glob": "echo hi"}, 0, "patterns")


def test_compiler_boundary_config_rejects_oversized_repetition():
    """OverflowError from the real compiler rejects just this entry."""
    from config import _validate_pattern

    assert _validate_pattern({"pattern": _OVERSIZED_REPETITION}, 0, "patterns") is None


def test_compiler_boundary_config_rejects_deep_nesting():
    """RecursionError from the real compiler rejects just this entry."""
    from config import _validate_pattern

    assert _validate_pattern({"pattern": _DEEP_NESTING}, 0, "patterns") is None


def test_compiler_boundary_config_keeps_valid_neighbor():
    """A compiler-rejected entry cannot abort its valid sibling."""
    from config import _validate_config

    validated = _validate_config(
        {
            "patterns": [
                {"pattern": _OVERSIZED_REPETITION, "description": "bad"},
                {"pattern": r"\becho\b", "description": "good"},
            ]
        }
    )
    assert [entry["description"] for entry in validated["patterns"]] == ["good"]


def test_compiler_boundary_config_disabled_invalid_entry_is_still_rejected():
    """Disabled entries are validated, and the failure is contained."""
    from config import _validate_pattern

    result = _validate_pattern({"pattern": _OVERSIZED_REPETITION, "enabled": False}, 0, "patterns")
    assert result is None


def test_compiler_boundary_config_unexpected_compile_error_propagates(monkeypatch):
    """An unexpected compiler exception is not swallowed as invalid input."""
    import re

    from config import _validate_pattern

    monkeypatch.setattr(re, "compile", _raising(RuntimeError("programming error")))

    with pytest.raises(RuntimeError):
        _validate_pattern({"pattern": r"\becho\b"}, 0, "patterns")


# ---------------------------------------------------------------------------
# Safe config inspection (plan 019)
# ---------------------------------------------------------------------------


def _write_source(directory: Path, name: str, text: str) -> Path:
    """Write a YAML source file below *directory* and return its path."""
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _empty_policy() -> dict:
    return {"patterns": [], "allow_patterns": [], "deny_patterns": []}


def test_safe_inspection_first_run_empty_directory(tmp_path):
    """An empty directory is a complete empty policy, not a failure."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()

    report = inspect_config(directory)

    assert report.complete is True
    assert report.diagnostics == []
    assert report.raw is None
    assert report.config == _empty_policy()


def test_safe_inspection_empty_mapping_is_complete_empty_policy(tmp_path):
    """An empty YAML mapping is valid empty policy."""
    from config import inspect_config

    path = _write_source(tmp_path, "empty.yaml", "{}\n")

    report = inspect_config(path)

    assert report.complete is True
    assert report.diagnostics == []
    assert report.raw == {}
    assert report.config == _empty_policy()


@pytest.mark.parametrize(
    "text",
    ["", "\n", "# comment only\n", "---\n", "null\n"],
    ids=["empty", "blank", "comment-only", "document-marker", "null"],
)
def test_safe_inspection_empty_document_is_complete_empty_policy(tmp_path, text):
    """An empty or comment-only document is a complete empty policy, like {}."""
    from config import inspect_config

    path = _write_source(tmp_path, "empty.yaml", text)

    report = inspect_config(path)

    assert report.complete is True
    assert report.diagnostics == []
    assert report.raw == {}
    assert report.config == _empty_policy()


def test_safe_inspection_missing_path_is_incomplete(tmp_path):
    """A requested path that does not exist is reported, not guessed at."""
    from config import inspect_config

    path = tmp_path / "absent.yaml"

    report = inspect_config(path)

    assert report.complete is False
    assert report.raw is None
    assert report.config == _empty_policy()
    assert [(d.code, d.source) for d in report.diagnostics] == [("source-missing", str(path))]


def test_safe_inspection_non_mapping_document_is_incomplete(tmp_path):
    """A scalar YAML document is invalid, unlike an empty mapping."""
    from config import inspect_config

    path = _write_source(tmp_path, "scalar.yaml", "just a string\n")

    report = inspect_config(path)

    assert report.complete is False
    assert report.raw is None
    assert [d.code for d in report.diagnostics] == ["root-not-mapping"]


def test_safe_inspection_null_sections_are_absent(tmp_path):
    """Null sections are accepted as absent, matching the validator."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "nulls.yaml",
        "patterns:\nallow_patterns: null\ndeny_patterns: ~\n",
    )

    report = inspect_config(path)

    assert report.complete is True
    assert report.diagnostics == []
    assert report.config == _empty_policy()


def test_safe_inspection_scalar_section_preserves_other_sections(tmp_path):
    """One malformed section cannot erase the other valid sections."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "mixed.yaml",
        "patterns: not-a-list\n"
        "allow_patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'valid neighbor'\n",
    )

    report = inspect_config(path)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["allow_patterns"]] == ["valid neighbor"]
    assert report.config["patterns"] == []
    assert [(d.section, d.index, d.code) for d in report.diagnostics] == [
        ("patterns", None, "section-invalid")
    ]


def test_safe_inspection_scalar_entries_are_skipped(tmp_path):
    """A scalar entry is rejected while its valid neighbor survives."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "entries.yaml",
        "patterns:\n"
        "  - just-a-string\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'valid neighbor'\n",
    )

    report = inspect_config(path)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["patterns"]] == ["valid neighbor"]
    assert [(d.section, d.index, d.code) for d in report.diagnostics] == [
        ("patterns", 0, "entry-invalid")
    ]


def test_safe_inspection_mapping_identity_is_rejected(tmp_path):
    """A mapping-valued identity is rejected without aborting the load."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "identity.yaml",
        "patterns:\n"
        "  - pattern:\n"
        "      nested: value\n"
        "    description: 'mapping identity'\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'valid neighbor'\n",
    )

    report = inspect_config(path)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["patterns"]] == ["valid neighbor"]
    assert [(d.section, d.index, d.code) for d in report.diagnostics] == [
        ("patterns", 0, "pattern-missing")
    ]


def test_safe_inspection_list_identity_never_reaches_dedup_key(tmp_path):
    """A list-valued pattern with a valid glob cannot become a dict key."""
    from config import inspect_config

    directory = tmp_path / "config.d"
    path = _write_source(
        directory,
        "00-glob.yaml",
        "patterns:\n"
        "  - pattern:\n"
        "      - '\\becho\\b'\n"
        "    glob: 'echo hello'\n"
        "    description: 'glob survives'\n",
    )

    report = inspect_config(directory)

    assert path.exists()
    assert report.complete is True
    assert len(report.config["patterns"]) == 1
    assert report.config["patterns"][0]["description"] == "glob survives"
    assert report.config["patterns"][0]["glob"] == "echo hello"


def test_safe_inspection_malformed_file_beside_valid_file(tmp_path):
    """A bad directory member is reported, and the valid file still loads."""
    from config import inspect_config

    directory = tmp_path / "config.d"
    valid = _write_source(
        directory,
        "00-valid.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'valid'\n",
    )
    bad = _write_source(directory, "10-bad.yaml", "{{{{ invalid: yaml\n")

    report = inspect_config(directory)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["patterns"]] == ["valid"]
    assert report.raw is not None
    bad_diagnostics = [d for d in report.diagnostics if d.source == str(bad)]
    assert [d.code for d in bad_diagnostics] == ["yaml-invalid"]
    assert not any(d.source == str(valid) for d in report.diagnostics)


def test_safe_inspection_malformed_later_section_keeps_earlier_rules(tmp_path):
    """A malformed later file cannot erase rules merged from an earlier one."""
    from config import inspect_config

    directory = tmp_path / "config.d"
    _write_source(
        directory,
        "00-good.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'kept'\n",
    )
    bad = _write_source(directory, "99-bad.yaml", "patterns: not-a-list\n")

    report = inspect_config(directory)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["patterns"]] == ["kept"]
    assert [(d.source, d.section, d.index, d.code) for d in report.diagnostics] == [
        (str(bad), "patterns", None, "section-invalid")
    ]


def test_safe_inspection_source_and_index_attribution(tmp_path):
    """Diagnostics keep per-source order and zero-based entry indices."""
    from config import inspect_config

    directory = tmp_path / "config.d"
    first = _write_source(
        directory,
        "00-first.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n  - just-a-string\n",
    )
    second = _write_source(
        directory,
        "10-second.yaml",
        "deny_patterns:\n  - just-a-string\n",
    )

    report = inspect_config(directory)

    assert [(d.source, d.section, d.index, d.code) for d in report.diagnostics] == [
        (str(first), "patterns", 1, "entry-invalid"),
        (str(second), "deny_patterns", 0, "entry-invalid"),
    ]


def test_safe_inspection_reports_each_rejection_once(tmp_path):
    """One rejected entry produces exactly one diagnostic."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "one-bad.yaml",
        "patterns:\n  - just-a-string\n",
    )

    report = inspect_config(path)

    assert len(report.diagnostics) == 1
    assert report.diagnostics[0].code == "entry-invalid"


def test_safe_inspection_glob_conversion_failure_is_attributed(tmp_path, monkeypatch):
    """A failed 045 glob conversion is one attributed diagnostic."""
    import patterns

    def fail(glob):
        raise RecursionError("bounded test failure")

    monkeypatch.setattr(patterns, "glob_to_regex", fail)

    from config import inspect_config

    path = _write_source(
        tmp_path,
        "glob.yaml",
        "patterns:\n"
        "  - glob: '{a,b}{a,b}'\n"
        "    description: 'bad glob'\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'valid neighbor'\n",
    )

    report = inspect_config(path)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["patterns"]] == ["valid neighbor"]
    assert [(d.source, d.section, d.index, d.code) for d in report.diagnostics] == [
        (str(path), "patterns", 0, "glob-invalid")
    ]


def test_safe_inspection_combined_failures_in_one_fixture(tmp_path, monkeypatch):
    """Failed glob, scalar entry, and malformed section in one source file."""
    import patterns

    def fail(glob):
        raise RecursionError("bounded test failure")

    monkeypatch.setattr(patterns, "glob_to_regex", fail)

    from config import inspect_config

    directory = tmp_path / "config.d"
    _write_source(
        directory,
        "00-valid.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'valid'\n",
    )
    bad = _write_source(
        directory,
        "10-bad.yaml",
        "patterns:\n"
        "  - glob: '{a,b}{a,b}'\n"
        "    description: 'bad glob'\n"
        "  - just-a-string\n"
        "allow_patterns: not-a-list\n",
    )

    report = inspect_config(directory)

    assert report.complete is False
    assert [entry["description"] for entry in report.config["patterns"]] == ["valid"]
    assert [(d.source, d.section, d.index, d.code) for d in report.diagnostics] == [
        (str(bad), "patterns", 0, "glob-invalid"),
        (str(bad), "patterns", 1, "entry-invalid"),
        (str(bad), "allow_patterns", None, "section-invalid"),
    ]


@pytest.mark.parametrize("section", ["patterns", "allow_patterns", "deny_patterns"])
def test_safe_inspection_each_section_rejects_scalar(tmp_path, section):
    """Every known section reports a scalar value instead of aborting."""
    from config import inspect_config

    path = _write_source(tmp_path, f"{section}.yaml", f"{section}: not-a-list\n")

    report = inspect_config(path)

    assert report.complete is False
    assert report.config == _empty_policy()
    assert [(d.section, d.index, d.code) for d in report.diagnostics] == [
        (section, None, "section-invalid")
    ]


def test_safe_inspection_writes_nothing(tmp_path):
    """Inspection never writes config, hash state, or new files."""
    from config import inspect_config

    directory = tmp_path / "config.d"
    path = _write_source(
        directory,
        "00-valid.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'valid'\n",
    )
    before = path.read_text(encoding="utf-8")

    inspect_config(directory)

    assert path.read_text(encoding="utf-8") == before
    assert list(directory.glob("*")) == [path]
    assert not (directory / ".custom-patterns-hash").exists()


def test_safe_inspection_does_not_refresh_runtime_cache(tmp_path, monkeypatch):
    """Inspection leaves the per-process runtime cache untouched."""
    import config as config_module

    sentinel = {"patterns": ["sentinel"], "allow_patterns": [], "deny_patterns": []}
    monkeypatch.setattr(config_module, "_config_cache", sentinel)
    path = _write_source(
        tmp_path,
        "valid.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'valid'\n",
    )

    config_module.inspect_config(path)

    assert config_module._config_cache is sentinel


def test_safe_inspection_direct_dedup_invalid_container():
    """A direct dedup call with a non-list returns [] plus one diagnostic."""
    from config import _dedup_entries

    diagnostics = []

    result = _dedup_entries("not-a-list", diagnostics=diagnostics)

    assert result == []
    assert [d.code for d in diagnostics] == ["entries-invalid"]


def test_safe_inspection_direct_dedup_skips_invalid_entries():
    """Direct dedup never uses a collection-valued identity as a dict key."""
    from config import _dedup_entries

    diagnostics = []

    result = _dedup_entries(
        [
            "scalar",
            {"pattern": {"nested": "value"}},
            {"pattern": "\\becho\\b", "description": "valid"},
        ],
        diagnostics=diagnostics,
    )

    assert [entry["description"] for entry in result] == ["valid"]
    assert [d.code for d in diagnostics] == ["entry-invalid", "identity-invalid"]


def test_safe_inspection_load_config_keeps_valid_survivors(
    reset_config_cache, mock_hermes_constants, tmp_hermes_home
):
    """Runtime loading consumes the report's config, not just its raw mapping."""
    from config import load_config

    directory = tmp_hermes_home / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-valid.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'valid'\n",
    )
    _write_source(directory, "10-bad.yaml", "{{{{ invalid: yaml\n")

    result = load_config(integrity_check=False)

    assert [entry["description"] for entry in result["patterns"]] == ["valid"]


# ---------------------------------------------------------------------------
# Strict validation report (plan 014)
# ---------------------------------------------------------------------------


def test_validate_report_typed_optional_fields_are_errors(tmp_path):
    """Malformed typed optional fields are errors while the entry survives."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "typed.yaml",
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 3\n"
        "    examples: not-a-list\n"
        "    enabled: 'yes'\n"
        "    group: [a, b]\n"
        "    protected: 1\n"
        "    glob: 5\n",
    )

    report = inspect_config(path)

    assert report.complete is False
    # Runtime coercion keeps the entry; only the report is strict.
    assert len(report.config["patterns"]) == 1
    assert [d.code for d in report.diagnostics] == ["field-invalid"] * 6
    assert {d.section for d in report.diagnostics} == {"patterns"}
    assert {d.index for d in report.diagnostics} == {0}
    assert {d.source for d in report.diagnostics} == {str(path)}


def test_validate_report_missing_optional_fields_are_valid(tmp_path):
    """Absent optional fields (and unknown metadata) are not errors."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "minimal.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    future_metadata: anything\n",
    )

    report = inspect_config(path)

    assert report.complete is True
    assert report.diagnostics == []
    assert len(report.config["patterns"]) == 1


def test_validate_report_warnings_do_not_make_inspection_incomplete(tmp_path):
    """Match-everything and glob disagreement stay warning-level."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "warnings.yaml",
        "patterns:\n"
        "  - pattern: '.*'\n"
        "    description: 'matches everything'\n"
        "  - pattern: '\\becho\\s+world\\b'\n"
        "    glob: 'echo hello'\n"
        "    description: 'mismatch'\n",
    )

    report = inspect_config(path)

    assert report.complete is True
    assert [(d.severity, d.code) for d in report.diagnostics] == [
        ("warning", "regex-match-everything"),
        ("warning", "glob-mismatch"),
    ]
    assert [entry["description"] for entry in report.config["patterns"]] == [
        "matches everything",
        "mismatch",
    ]


# ---------------------------------------------------------------------------
# Normalized rule identity (plan 015)
# ---------------------------------------------------------------------------


def _validated_entry(raw: dict, section: str = "patterns") -> dict:
    """Return *raw* through the production validator (asserting acceptance)."""
    from config import _validate_pattern

    entry = _validate_pattern(raw, 0, section)
    assert entry is not None, raw
    return entry


@pytest.mark.parametrize(
    "raw",
    [
        {"pattern": r"\becho\b"},
        {"glob": "echo *"},
        {"pattern": r"\becho\b", "glob": "echo *"},
        {"pattern": "  " + r"\becho\b" + "  "},
    ],
    ids=["explicit", "glob-only", "explicit-wins-over-glob", "surrounding-space"],
)
def test_identity_roundtrip_key_matches_validation(raw):
    """The canonical key is exactly the regex validation stores."""
    from config import _pattern_key

    validated = _validated_entry(raw)
    assert _pattern_key(raw) == validated["pattern"]


@pytest.mark.parametrize(
    "raw",
    [
        "not-a-mapping",
        {"description": "no pattern or glob"},
        {"pattern": ["unhashable"]},
        {"pattern": "[invalid"},
    ],
    ids=["non-mapping", "missing", "collection-valued", "uncompilable"],
)
def test_identity_roundtrip_invalid_entry_has_no_key(raw):
    """Invalid entries never produce a lookup key."""
    from config import _pattern_key

    assert _pattern_key(raw) == ""


@pytest.mark.parametrize("glob_first", [True, False], ids=["glob-first", "regex-first"])
def test_identity_roundtrip_glob_and_equivalent_regex_collapse(glob_first):
    """A glob entry and its regenerated regex are one identity; last wins."""
    from config import _dedup_entries
    from patterns import glob_to_regex

    glob_entry = {"glob": "echo *", "description": "glob form"}
    regex_entry = {
        "pattern": glob_to_regex("echo *"),
        "description": "regex form",
        "enabled": False,
    }
    entries = [glob_entry, regex_entry] if glob_first else [regex_entry, glob_entry]

    result = _dedup_entries(entries)

    assert len(result) == 1
    # The winning entry keeps its own metadata, including glob when present.
    assert result[0] is entries[-1]


def test_identity_roundtrip_identical_text_glob_versus_regex_stays_distinct():
    """The same raw text as glob and as regex keeps two identities."""
    from config import _dedup_entries

    entries = [
        {"glob": "echo *", "description": "as glob"},
        {"pattern": "echo *", "description": "as regex"},
    ]

    result = _dedup_entries(entries)

    assert [e["description"] for e in result] == ["as glob", "as regex"]


def test_identity_roundtrip_invalid_duplicate_keeps_predecessor():
    """An unkeyable later entry is skipped with a diagnostic, not a crash."""
    from config import _dedup_entries

    entries = [
        {"pattern": r"\becho\b", "description": "good"},
        {"pattern": ["bad"], "description": "bad"},
    ]
    diagnostics = []

    result = _dedup_entries(entries, diagnostics=diagnostics, section="patterns")

    assert [e["description"] for e in result] == ["good"]
    assert [d.code for d in diagnostics] == ["identity-invalid"]


def test_identity_roundtrip_earlier_duplicate_diagnostic_survives(tmp_path):
    """A rejected entry's diagnostic survives a later valid duplicate."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-malformed.yaml",
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'first'\n"
        "    enabled: not-a-boolean\n",
    )
    _write_source(
        directory,
        "10-good.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'second'\n",
    )

    report = inspect_config(directory)

    assert [e["description"] for e in report.config["patterns"]] == ["second"]
    assert [(d.severity, d.code) for d in report.diagnostics] == [("error", "field-invalid")]


@pytest.mark.parametrize(
    "text",
    [
        "patterns: not-a-list\n",
        "patterns:\n  - description: no identity\n",
        "patterns:\n  - pattern: '[invalid'\n",
        "patterns: [unclosed\n",
        "just a scalar\n",
    ],
    ids=[
        "section-not-list",
        "entry-without-identity",
        "invalid-regex",
        "invalid-yaml",
        "non-mapping-root",
    ],
)
def test_identity_roundtrip_save_refuses_malformed_cli_source(tmp_path, text):
    """A malformed 99-custom.yaml is never silently rewritten."""
    from config import save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(text, encoding="utf-8")
    before = cli_file.read_bytes()

    with pytest.raises(OSError):
        save_config(_empty_policy(), directory)

    assert cli_file.read_bytes() == before


@pytest.mark.parametrize("section", ["patterns", "allow_patterns", "deny_patterns"])
def test_identity_roundtrip_save_normalizes_glob_only_cli_entry(tmp_path, section):
    """A legacy glob-only CLI entry is normalized once and stays stable."""
    from config import _load_single_yaml, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(
        f"{section}:\n  - glob: 'echo *'\n    description: 'legacy glob'\n",
        encoding="utf-8",
    )
    entry = _validated_entry({"glob": "echo *", "description": "legacy glob"}, section)
    config = _empty_policy()
    config[section] = [entry]

    save_config(config, directory)
    first_bytes = cli_file.read_bytes()
    saved = _load_single_yaml(cli_file)

    assert len(saved[section]) == 1
    assert saved[section][0]["pattern"] == entry["pattern"]
    assert saved[section][0]["glob"] == "echo *"
    assert saved[section][0]["description"] == "legacy glob"

    save_config(config, directory)
    assert cli_file.read_bytes() == first_bytes


def test_identity_roundtrip_sections_stay_independent(tmp_path):
    """The same regex in two sections is two entries, never one."""
    from config import _load_single_yaml, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'block echo'\n"
        "deny_patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'deny echo'\n",
        encoding="utf-8",
    )
    config = _empty_policy()
    config["patterns"] = [_validated_entry({"pattern": r"\becho\b", "description": "block echo"})]
    config["deny_patterns"] = [
        _validated_entry({"pattern": r"\becho\b", "description": "deny echo"}, "deny_patterns")
    ]

    save_config(config, directory)
    saved = _load_single_yaml(cli_file)

    assert [e["description"] for e in saved["patterns"]] == ["block echo"]
    assert [e["description"] for e in saved["deny_patterns"]] == ["deny echo"]

    # Equal identities across sections stay separate through a reload too.
    from config import inspect_config

    report = inspect_config(directory)
    assert [e["description"] for e in report.config["patterns"]] == ["block echo"]
    assert [e["description"] for e in report.config["deny_patterns"]] == ["deny echo"]


def test_identity_roundtrip_description_change_replaces_same_key(tmp_path):
    """A description-only edit updates the entry instead of adding one."""
    from config import _load_single_yaml, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: 'old label'\n",
        encoding="utf-8",
    )
    config = _empty_policy()
    config["patterns"] = [_validated_entry({"pattern": r"\becho\b", "description": "new label"})]

    save_config(config, directory)
    saved = _load_single_yaml(cli_file)

    assert len(saved["patterns"]) == 1
    assert saved["patterns"][0]["description"] == "new label"


def test_identity_roundtrip_dedup_keeps_first_seen_order():
    """Last-wins replacement must not move an entry to the end."""
    from config import _dedup_entries

    entries = [
        {"pattern": r"\bfirst\b", "description": "first v1"},
        {"pattern": r"\bsecond\b", "description": "second"},
        {"pattern": r"\bfirst\b", "description": "first v2"},
    ]

    result = _dedup_entries(entries)

    assert [e["description"] for e in result] == ["first v2", "second"]


@pytest.mark.parametrize(
    "text",
    ["", "\n", "# comment only\n", "---\n", "null\n"],
    ids=["empty", "blank", "comment-only", "document-marker", "null"],
)
def test_identity_roundtrip_save_tolerates_empty_cli_document(tmp_path, text):
    """A comment-only or null 99-custom.yaml carries no entries to preserve."""
    from config import _load_single_yaml, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(text, encoding="utf-8")
    entry = _validated_entry({"pattern": r"\becho\b", "description": "echo"})

    save_config({"patterns": [entry], "allow_patterns": [], "deny_patterns": []}, directory)

    saved = _load_single_yaml(cli_file)
    assert [e["description"] for e in saved["patterns"]] == ["echo"]


# Frozen compiler outputs from before plan 054, recorded independently of the
# current glob_to_regex: never recompute these literals with the function under
# test or a compiler change becomes invisible.
_PRE_054_GLOB_REGEXES = {
    "az *": r"\baz(?!/)(?:\s+\S+)?",
    "az **": r"\baz(?!/)(?:\s+.*)?",
}

# The post-054 regenerated literals for the same globs, pinned independently
# so a compiler change cannot silently satisfy both sides of a comparison.
_POST_054_GLOB_REGEXES = {
    "az *": r"\baz\b(?!/)(?:\s+\S+)?",
    "az **": r"\baz\b(?!/)(?:\s+.*)?",
}


@pytest.mark.parametrize("glob_str", sorted(_PRE_054_GLOB_REGEXES))
def test_identity_roundtrip_pre_054_stored_pair_keeps_its_identity(
    tmp_path,
    glob_str,
):
    """A stored pre-054 pattern+glob pair is reviewed, not migrated.

    Plan 054 changed the regex regenerated for affected globs. The stored pair
    keeps the frozen pattern as its identity (explicit precedence), while a
    glob-only source regenerates the new one, so the pair no longer collapses
    and the source rule is active alongside the disabled overlay.

    Reviewed 2026-12-19 when plan 054 landed. The recorded migration decision
    stands: stored patterns stay authoritative, approvals are never transferred
    automatically, and the divergence is documented for operators (plans 054,
    010, 028). This test now pins that reviewed outcome -- if a future
    migration changes it, update this test and the documentation together.
    """
    from config import inspect_config

    frozen = _PRE_054_GLOB_REGEXES[glob_str]
    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-source.yaml",
        f"patterns:\n  - glob: '{glob_str}'\n    description: 'source rule'\n",
    )
    _write_source(
        directory,
        "99-custom.yaml",
        "patterns:\n"
        f"  - pattern: '{frozen}'\n"
        f"    glob: '{glob_str}'\n"
        "    description: 'disabled overlay'\n"
        "    enabled: false\n",
    )

    report = inspect_config(directory)

    assert report.complete is True
    by_description = {e["description"]: e for e in report.config["patterns"]}
    assert len(report.config["patterns"]) == 2, (
        "the regenerated glob identity no longer matches the stored pre-054 "
        "pattern, as reviewed for plan 054"
    )
    source = by_description["source rule"]
    overlay = by_description["disabled overlay"]
    assert source["pattern"] == _POST_054_GLOB_REGEXES[glob_str]
    assert source.get("enabled", True) is True
    assert overlay["pattern"] == frozen
    assert overlay["enabled"] is False


def test_identity_roundtrip_protected_collision_observation():
    """Observation for 057: a later duplicate can shadow a protected entry.

    This records current behavior only. Which duplicate-edit policy is right
    is 057's product decision; this test deliberately does not choose one.
    """
    from config import _dedup_entries

    entries = [
        {"pattern": r"\becho\b", "description": "protected", "protected": True},
        {"pattern": r"\becho\b", "description": "later duplicate", "enabled": False},
    ]

    result = _dedup_entries(entries)

    assert len(result) == 1  # one effective-regex identity...
    assert result[0]["description"] == "later duplicate"
    assert result[0].get("protected") is not True  # ...protection is not carried


# ---------------------------------------------------------------------------
# Config source precedence (plan 021)
# ---------------------------------------------------------------------------


def _cli_file(directory: Path) -> Path:
    return directory / "99-custom.yaml"


def _source_entry(pattern: str, description: str, enabled: bool | None = None) -> str:
    """Render one YAML list entry for a source file."""
    text = f"  - pattern: '{pattern}'\n    description: '{description}'\n"
    if enabled is not None:
        text += f"    enabled: {'true' if enabled else 'false'}\n"
    return text


def test_precedence_roundtrip_overlapping_sibling_and_directory(tmp_path):
    """The directory member wins over the sibling, and no-op save stays quiet."""
    from config import inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    sibling = tmp_path / "custom-dangerous-patterns.yaml"
    sibling.write_text(
        "patterns:\n" + _source_entry(r"\becho\b", "sibling"),
        encoding="utf-8",
    )
    source = _write_source(
        directory,
        "00-source.yaml",
        "patterns:\n" + _source_entry(r"\becho\b", "directory"),
    )
    sibling_bytes, source_bytes = sibling.read_bytes(), source.read_bytes()

    report = inspect_config(directory)
    assert [e["description"] for e in report.config["patterns"]] == ["directory"]

    save_config(report.config, directory)

    assert sibling.read_bytes() == sibling_bytes
    assert source.read_bytes() == source_bytes
    assert not _cli_file(directory).exists(), "no-op save manufactured a CLI override"


def test_precedence_roundtrip_reserved_file_beats_later_filename(tmp_path):
    """99-custom.yaml wins even when another member sorts after it."""
    from config import _load_single_yaml, inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    source = _write_source(
        directory,
        "zz-user.yaml",
        "patterns:\n" + _source_entry(r"\becho\b", "user source", enabled=True),
    )
    cli = _write_source(
        directory,
        "99-custom.yaml",
        "patterns:\n" + _source_entry(r"\becho\b", "cli override", enabled=False),
    )
    source_bytes = source.read_bytes()

    report = inspect_config(directory)
    winner = report.config["patterns"][0]
    assert winner["description"] == "cli override"
    assert winner["enabled"] is False

    save_config(report.config, directory)

    assert source.read_bytes() == source_bytes
    saved = _load_single_yaml(cli)["patterns"]
    assert [e["description"] for e in saved] == ["cli override"]
    assert saved[0]["enabled"] is False


def test_precedence_roundtrip_no_cli_file_writes_only_delta(tmp_path):
    """Without a CLI file, only genuinely new entries are written."""
    from config import _load_single_yaml, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    source = _write_source(
        directory,
        "00-source.yaml",
        "patterns:\n" + _source_entry(r"\bvultr\b", "Vultr CLI"),
    )
    source_bytes = source.read_bytes()
    requested = _empty_policy()
    requested["patterns"] = [
        _validated_entry({"pattern": r"\bvultr\b", "description": "Vultr CLI"}),
        _validated_entry({"pattern": r"\bgcloud\b", "description": "GCP CLI"}),
    ]

    save_config(requested, directory)

    assert source.read_bytes() == source_bytes
    saved = _load_single_yaml(_cli_file(directory))["patterns"]
    assert [e["description"] for e in saved] == ["GCP CLI"]


def test_precedence_roundtrip_no_sibling(tmp_path):
    """A directory-only config needs no sibling and no CLI file for a no-op."""
    from config import inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    source = _write_source(
        directory,
        "10-source.yaml",
        "patterns:\n" + _source_entry(r"\becho\b", "echo"),
    )
    source_bytes = source.read_bytes()

    save_config(inspect_config(directory).config, directory)

    assert source.read_bytes() == source_bytes
    assert not _cli_file(directory).exists()


def test_precedence_roundtrip_scalar_metadata_order(tmp_path):
    """Scalar metadata from later sources wins, with the reserved file last."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    (tmp_path / "custom-dangerous-patterns.yaml").write_text("version: 1\n", encoding="utf-8")
    _write_source(directory, "00-source.yaml", "version: 2\n")
    _write_source(directory, "zz-source.yaml", "version: 3\n")
    _write_source(directory, "99-custom.yaml", "version: 4\n")

    assert inspect_config(directory).raw["version"] == 4


def test_precedence_roundtrip_unchanged_save_writes_nothing(tmp_path):
    """Saving the effective config unchanged creates no CLI file."""
    from config import inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-source.yaml",
        "patterns:\n"
        + _source_entry(r"\becho\b", "echo")
        + _source_entry(r"\bvultr\b", "Vultr CLI"),
    )

    save_config(inspect_config(directory).config, directory)

    assert not _cli_file(directory).exists()


def test_precedence_roundtrip_cli_disable_remove_reenable(tmp_path):
    """CLI overrides round-trip through disable, remove and re-enable."""
    from config import _load_single_yaml, inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    source = _write_source(
        directory,
        "00-source.yaml",
        "patterns:\n" + _source_entry(r"\becho\b", "echo"),
    )
    source_bytes = source.read_bytes()

    disabled = _empty_policy()
    disabled["patterns"] = [
        _validated_entry({"pattern": r"\becho\b", "description": "echo", "enabled": False})
    ]
    save_config(disabled, directory)
    saved = _load_single_yaml(_cli_file(directory))["patterns"]
    assert len(saved) == 1 and saved[0]["enabled"] is False

    save_config(_empty_policy(), directory)
    saved = _load_single_yaml(_cli_file(directory))["patterns"]
    assert len(saved) == 1 and saved[0]["enabled"] is False

    enabled = _empty_policy()
    enabled["patterns"] = [
        _validated_entry({"pattern": r"\becho\b", "description": "echo", "enabled": True})
    ]
    save_config(enabled, directory)
    saved = _load_single_yaml(_cli_file(directory))["patterns"]
    assert len(saved) == 1 and saved[0].get("enabled", True) is True

    assert source.read_bytes() == source_bytes
    assert inspect_config(directory).config["patterns"][0].get("enabled", True) is True


def test_precedence_roundtrip_unrelated_source_edit_after_save(tmp_path):
    """A later source edit is not frozen into CLI overrides by an earlier save."""
    from config import _load_single_yaml, inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    source = _write_source(
        directory,
        "00-source.yaml",
        "patterns:\n"
        + _source_entry(r"\becho\b", "echo")
        + _source_entry(r"\bvultr\b", "Vultr CLI"),
    )

    # Remove Vultr through the CLI model: one disabled tombstone.
    removed = _empty_policy()
    removed["patterns"] = [_validated_entry({"pattern": r"\becho\b", "description": "echo"})]
    save_config(removed, directory)
    assert [e.get("enabled") for e in _load_single_yaml(_cli_file(directory))["patterns"]] == [
        False
    ]

    # An unrelated source edit (description only) must not become a CLI entry.
    source.write_text(
        "patterns:\n"
        + _source_entry(r"\becho\b", "echo renamed")
        + _source_entry(r"\bvultr\b", "Vultr CLI"),
        encoding="utf-8",
    )
    save_config(inspect_config(directory).config, directory)

    saved = _load_single_yaml(_cli_file(directory))["patterns"]
    assert [e["description"] for e in saved] == ["Vultr CLI"]
    assert saved[0]["enabled"] is False
    assert "echo renamed" not in {e["description"] for e in saved}


def test_precedence_roundtrip_repeated_saves_are_stable(tmp_path):
    """Saving the same delta twice leaves the CLI document byte-identical."""
    from config import save_config

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-source.yaml",
        "patterns:\n" + _source_entry(r"\becho\b", "echo"),
    )
    requested = _empty_policy()
    requested["patterns"] = [
        _validated_entry({"pattern": r"\becho\b", "description": "echo"}),
        _validated_entry({"pattern": r"\bgcloud\b", "description": "GCP CLI"}),
    ]

    save_config(requested, directory)
    first_bytes = _cli_file(directory).read_bytes()
    save_config(requested, directory)

    assert _cli_file(directory).read_bytes() == first_bytes


def test_precedence_roundtrip_raw_hash_source_order(tmp_path):
    """The hashed raw text follows the same source order as loading."""
    from config import _load_raw_config_text

    directory = tmp_path / "custom-dangerous-patterns"
    (tmp_path / "custom-dangerous-patterns.yaml").write_text("# marker-sibling\n", encoding="utf-8")
    _write_source(directory, "00-source.yaml", "# marker-00\n")
    _write_source(directory, "zz-source.yaml", "# marker-zz\n")
    _write_source(directory, "99-custom.yaml", "# marker-cli\n")

    text = _load_raw_config_text(directory)

    positions = [
        text.index(marker) for marker in ("marker-sibling", "marker-00", "marker-zz", "marker-cli")
    ]
    assert positions == sorted(positions)


def test_precedence_roundtrip_load_yaml_excluding_source_order(tmp_path):
    """The excluding loader sees the sibling, skips the reserved file, keeps order."""
    from config import _load_yaml_excluding

    directory = tmp_path / "custom-dangerous-patterns"
    (tmp_path / "custom-dangerous-patterns.yaml").write_text(
        "patterns:\n" + _source_entry(r"\bsibling\b", "sibling"),
        encoding="utf-8",
    )
    _write_source(directory, "00-source.yaml", "patterns:\n" + _source_entry(r"\buser\b", "user"))
    _write_source(directory, "99-custom.yaml", "patterns:\n" + _source_entry(r"\bcli\b", "cli"))

    merged = _load_yaml_excluding(directory, "99-custom.yaml")

    assert [e["description"] for e in merged["patterns"]] == ["sibling", "user"]


@pytest.mark.parametrize("section", ["patterns", "allow_patterns", "deny_patterns"])
def test_precedence_roundtrip_sections_keep_source_order(tmp_path, section):
    """Every section merges in the same order, reserved file last."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(directory, "zz-user.yaml", f"{section}:\n" + _source_entry(r"\becho\b", "user"))
    _write_source(
        directory,
        "99-custom.yaml",
        f"{section}:\n" + _source_entry(r"\becho\b", "override", enabled=False),
    )

    entries = inspect_config(directory).config[section]

    assert [e["description"] for e in entries] == ["override"]
    assert entries[0]["enabled"] is False


# ---------------------------------------------------------------------------
# Integrity boundary hardening (plan 025)
# ---------------------------------------------------------------------------


def _seed_hash(
    config_path: Path,
    protected: dict[str, str] | None = None,
) -> Path:
    """Write a previous-session integrity baseline next to *config_path*."""
    hash_path = config_path.parent / ".custom-patterns-hash"
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": "legacyhash",
                "pattern_counts": {
                    "patterns": 1,
                    "allow_patterns": 0,
                    "deny_patterns": 0,
                },
                "protected": ({"0:Protected rule": "deadbeef"} if protected is None else protected),
            }
        ),
        encoding="utf-8",
    )
    return hash_path


def _load_with_override(monkeypatch, config_path: Path):
    """Point the plugin at *config_path* and force one uncached load."""
    from config import load_config

    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(config_path))
    return load_config(force=True)


@pytest.mark.parametrize(
    "text", ["[]", "null", '"text"', "42"], ids=["list", "null", "string", "number"]
)
def test_integrity_boundary_hash_root_shapes(tmp_path, caplog, text):
    """A non-mapping metadata root is discarded without raising."""
    from config import _load_hash_data

    hash_path = tmp_path / ".custom-patterns-hash"
    hash_path.write_text(text, encoding="utf-8")

    with caplog.at_level("WARNING"):
        assert _load_hash_data(hash_path) == {}

    assert any("not a JSON object" in record.message for record in caplog.records)


@pytest.mark.parametrize(
    "payload, kept",
    [
        ({"config_hash": 5, "protected": {"a": "b"}}, {"protected": {"a": "b"}}),
        ({"config_hash": "abc", "pattern_counts": {"patterns": True}}, {"config_hash": "abc"}),
        ({"config_hash": "abc", "pattern_counts": {"patterns": -1}}, {"config_hash": "abc"}),
        ({"config_hash": "abc", "pattern_counts": {"mystery": 1}}, {"config_hash": "abc"}),
        ({"config_hash": "abc", "protected": {"a": 1}}, {"config_hash": "abc"}),
        ({"config_hash": "abc", "protected": ["a"]}, {"config_hash": "abc"}),
    ],
    ids=[
        "hash-not-string",
        "count-bool",
        "count-negative",
        "count-unknown-section",
        "protected-value-not-string",
        "protected-not-mapping",
    ],
)
def test_integrity_boundary_hash_malformed_fields(tmp_path, caplog, payload, kept):
    """One malformed field is dropped; the valid fields survive."""
    from config import _load_hash_data

    hash_path = tmp_path / ".custom-patterns-hash"
    hash_path.write_text(json.dumps(payload), encoding="utf-8")

    with caplog.at_level("WARNING"):
        assert _load_hash_data(hash_path) == kept

    assert any("ignoring malformed" in record.message for record in caplog.records)


def test_integrity_boundary_hash_accepts_legacy_short_digest(tmp_path):
    """Field types are validated, not 64-character digest length."""
    from config import _load_hash_data

    payload = {
        "config_hash": "abc123",
        "pattern_counts": {"patterns": 1, "allow_patterns": 0, "deny_patterns": 0},
        "protected": {"0:legacy": "deadbeef"},
    }
    hash_path = tmp_path / ".custom-patterns-hash"
    hash_path.write_text(json.dumps(payload), encoding="utf-8")

    assert _load_hash_data(hash_path) == payload


def test_integrity_boundary_hash_invalid_utf8(tmp_path, caplog):
    """Undecodable metadata bytes are a warning, not an exception."""
    from config import _load_hash_data

    hash_path = tmp_path / ".custom-patterns-hash"
    hash_path.write_bytes(b"\xff\xfe\x00{")

    with caplog.at_level("WARNING"):
        assert _load_hash_data(hash_path) == {}

    assert any("cannot read hash file" in record.message for record in caplog.records)


@pytest.mark.parametrize(
    "previous",
    [
        {"protected": ["not", "a", "mapping"]},
        {"protected": {"key": 1}},
        {"protected": {"key": "hash"}},
    ],
    ids=["list", "non-string-value", "valid-key"],
)
def test_integrity_boundary_direct_protected_metadata_never_raises(caplog, previous):
    """Direct helper calls tolerate malformed metadata and entries."""
    from config import _check_protected_patterns

    validated = {
        "patterns": [
            "not-a-mapping",
            {"pattern": ["unhashable"], "description": "bad pattern"},
            {"pattern": r"\becho\b", "description": "echo", "protected": True},
        ],
        "allow_patterns": "not-a-list",
        "deny_patterns": [],
    }

    with caplog.at_level("WARNING"):
        _check_protected_patterns(validated, previous)


def test_integrity_boundary_first_run_absence_is_quiet(monkeypatch, tmp_path, caplog):
    """No policy and no metadata stays quiet and writes nothing."""
    config_path = tmp_path / "custom-dangerous-patterns"
    config_path.mkdir()

    with caplog.at_level("WARNING"):
        result = _load_with_override(monkeypatch, config_path)

    assert result == _empty_policy()
    assert not any(
        "CONFIG" in record.message or "PROTECTED" in record.message for record in caplog.records
    )
    assert not (tmp_path / ".custom-patterns-hash").exists()


def test_integrity_boundary_confirmed_disappearance_reports_missing(monkeypatch, tmp_path, caplog):
    """A deleted entire source is confirmed absence, not unverifiable state."""
    config_path = tmp_path / "custom-dangerous-patterns"
    source = _write_source(
        config_path,
        "10-source.yaml",
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'Protected rule'\n"
        "    protected: true\n",
    )
    _load_with_override(monkeypatch, config_path)
    hash_path = tmp_path / ".custom-patterns-hash"
    baseline = hash_path.read_bytes()

    source.unlink()
    caplog.clear()
    with caplog.at_level("WARNING"):
        result = _load_with_override(monkeypatch, config_path)

    from config import _load_hash_data

    assert result == _empty_policy()
    messages = [record.message for record in caplog.records]
    assert any("PROTECTED PATTERN MISSING" in message for message in messages)
    assert not any("UNVERIFIABLE" in message for message in messages)
    # A complete empty directory is a confirmed disappearance: the baseline
    # is updated instead of being kept as unverifiable state.
    assert _load_hash_data(hash_path)["protected"] == {}
    assert hash_path.read_bytes() != baseline


@pytest.mark.parametrize("shape", ["empty-mapping", "empty-directory"])
def test_integrity_boundary_complete_empty_policy_updates_baseline(
    monkeypatch, tmp_path, caplog, shape
):
    """A complete empty policy reports missing protection and reseeds."""
    from config import _load_hash_data

    if shape == "empty-mapping":
        config_path = tmp_path / "custom-dangerous-patterns"
        member = _write_source(
            config_path,
            "10-source.yaml",
            "patterns:\n"
            "  - pattern: '\\becho\\b'\n"
            "    description: 'Protected rule'\n"
            "    protected: true\n",
        )
        _load_with_override(monkeypatch, config_path)
        member.write_text("{}\n", encoding="utf-8")
    else:
        config_path = tmp_path / "custom-dangerous-patterns"
        _write_source(
            config_path,
            "00-source.yaml",
            "patterns:\n"
            "  - pattern: '\\becho\\b'\n"
            "    description: 'Protected rule'\n"
            "    protected: true\n",
        )
        _load_with_override(monkeypatch, config_path)
        for member in config_path.glob("*.yaml"):
            member.unlink()

    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert any("PROTECTED PATTERN MISSING" in r.message for r in caplog.records)
    assert not any("UNVERIFIABLE" in r.message for r in caplog.records)
    assert _load_hash_data(tmp_path / ".custom-patterns-hash")["protected"] == {}


def test_integrity_boundary_unparseable_file_keeps_baseline(monkeypatch, tmp_path, caplog):
    """Invalid policy is unverifiable, never proof of deletion."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text("patterns: []\n", encoding="utf-8")
    hash_path = _seed_hash(config_path)
    baseline = hash_path.read_bytes()

    config_path.write_text("{{{{ not yaml", encoding="utf-8")
    with caplog.at_level("WARNING"):
        result = _load_with_override(monkeypatch, config_path)

    assert result == _empty_policy()
    messages = [record.message for record in caplog.records]
    assert any("CONFIG UNAVAILABLE" in message for message in messages)
    assert any("UNVERIFIABLE" in message for message in messages)
    assert not any("PROTECTED PATTERN MISSING" in message for message in messages)
    assert hash_path.read_bytes() == baseline


def test_integrity_boundary_unreadable_member_with_valid_survivors(monkeypatch, tmp_path, caplog):
    """A rejected member does not hide valid survivors or reset the baseline."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _write_source(
        config_path,
        "00-good.yaml",
        "patterns:\n  - pattern: '\\bvultr\\b'\n    description: 'survivor'\n",
    )
    _write_source(config_path, "10-bad.yaml", "patterns: not-a-list\n")
    hash_path = _seed_hash(config_path)
    baseline = hash_path.read_bytes()

    with caplog.at_level("WARNING"):
        result = _load_with_override(monkeypatch, config_path)

    assert [e["description"] for e in result["patterns"]] == ["survivor"]
    messages = [record.message for record in caplog.records]
    assert any("CONFIG INCOMPLETE" in message for message in messages)
    assert any("UNVERIFIABLE" in message for message in messages)
    assert hash_path.read_bytes() == baseline


def test_integrity_boundary_recovery_after_failed_read(monkeypatch, tmp_path, caplog):
    """A later complete read restores normal baseline updates."""
    from config import _load_hash_data, _parse_protected_record

    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text("{{{{ not yaml", encoding="utf-8")
    hash_path = _seed_hash(config_path, protected={})
    _load_with_override(monkeypatch, config_path)

    caplog.clear()
    config_path.write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: 'Protected rule'\n"
        "    protected: true\n",
        encoding="utf-8",
    )
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert not any("UNVERIFIABLE" in r.message for r in caplog.records)
    metadata = _load_hash_data(hash_path)
    assert metadata["protected_format"] == 2
    assert [_parse_protected_record(key)[:2] for key in metadata["protected"]] == [
        ("patterns", "Protected rule")
    ]


def test_integrity_boundary_repeated_failed_reads_keep_warning(monkeypatch, tmp_path, caplog):
    """Every failed load warns again and never rewrites the baseline."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text("{{{{ not yaml", encoding="utf-8")
    hash_path = _seed_hash(config_path)
    baseline = hash_path.read_bytes()

    for _ in range(2):
        caplog.clear()
        with caplog.at_level("WARNING"):
            _load_with_override(monkeypatch, config_path)
        assert any("UNVERIFIABLE" in r.message for r in caplog.records)
        assert hash_path.read_bytes() == baseline


def test_integrity_boundary_disabled_skips_all_hash_io(monkeypatch, tmp_path):
    """integrity_check=False performs no metadata reads or writes."""
    import config as config_module

    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text("patterns: []\n", encoding="utf-8")
    calls: list[str] = []
    monkeypatch.setattr(config_module, "_load_hash_data", lambda path: calls.append("load"))
    monkeypatch.setattr(config_module, "_save_hash_data", lambda path, data: calls.append("save"))
    monkeypatch.setattr(config_module, "_compute_config_hash", lambda text: calls.append("hash"))

    config_module.load_config(force=True, integrity_check=False)

    assert calls == []


# ---------------------------------------------------------------------------
# Protected pattern identity and migration (plan 010)
# ---------------------------------------------------------------------------


def _protected_entry(
    pattern: str,
    description: str,
    *,
    enabled: bool = True,
    protected: bool = True,
) -> dict:
    entry: dict = {
        "pattern": pattern,
        "description": description,
        "protected": protected,
    }
    if not enabled:
        entry["enabled"] = False
    return entry


def _write_policy(
    path: Path,
    *,
    patterns: list[dict] | None = None,
    allow: list[dict] | None = None,
    deny: list[dict] | None = None,
) -> None:
    """Write a three-section policy as JSON (a YAML subset).

    A YAML path is written directly; any other path is treated as a config
    directory and receives ``10-source.yaml``.
    """
    payload = json.dumps(
        {
            "patterns": patterns or [],
            "allow_patterns": allow or [],
            "deny_patterns": deny or [],
        }
    )
    if path.suffix.lower() in (".yaml", ".yml"):
        path.write_text(payload, encoding="utf-8")
    else:
        path.mkdir(parents=True, exist_ok=True)
        (path / "10-source.yaml").write_text(payload, encoding="utf-8")


def _metadata(tmp_path: Path) -> dict:
    from config import _load_hash_data

    return _load_hash_data(tmp_path / ".custom-patterns-hash")


def _protected_alarms(caplog) -> list[str]:
    return [
        record.message
        for record in caplog.records
        if "PROTECTED PATTERN MISSING" in record.message
        or "PROTECTED PATTERN MODIFIED" in record.message
    ]


def _seed_v2(monkeypatch, tmp_path: Path, config_path: Path, **sections) -> None:
    _write_policy(config_path, **sections)
    _load_with_override(monkeypatch, config_path)
    assert _metadata(tmp_path)["protected_format"] == 2


def test_protected_identity_reorder_and_insertion_stable(monkeypatch, tmp_path, caplog):
    """After a v2 seed, reordering and unrelated insertion cause no alarms."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[
            _protected_entry(r"\balpha\b", "alpha"),
            _protected_entry(r"\bbeta\b", "beta"),
        ],
    )

    _write_policy(
        config_path,
        patterns=[
            _protected_entry(r"\bgamma\b", "gamma"),
            _protected_entry(r"\bbeta\b", "beta"),
            _protected_entry(r"\balpha\b", "alpha"),
        ],
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert _protected_alarms(caplog) == []


def test_protected_identity_cross_section_equal_description_independent(
    monkeypatch, tmp_path, caplog
):
    """Equal descriptions in different sections never overwrite each other."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[_protected_entry(r"\balpha\b", "same")],
        deny=[_protected_entry(r"\bbeta\b", "same")],
    )
    assert len(_metadata(tmp_path)["protected"]) == 2

    _write_policy(
        config_path,
        patterns=[_protected_entry(r"\balpha\b", "same")],
        deny=[],
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "deny_patterns:same" in alarms[0]
    assert "patterns:same" not in alarms[0].replace("deny_patterns:same", "")


def test_protected_identity_duplicate_descriptions_stay_distinct(monkeypatch, tmp_path, caplog):
    """Two rules with one description but different regexes are two records."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[
            _protected_entry(r"\balpha\b", "dup"),
            _protected_entry(r"\bbeta\b", "dup"),
        ],
    )
    assert len(_metadata(tmp_path)["protected"]) == 2

    _write_policy(config_path, patterns=[_protected_entry(r"\balpha\b", "dup")])
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MISSING" in alarms[0]
    assert "PROTECTED PATTERN MODIFIED" not in alarms[0]


def test_protected_identity_unchanged_glob_key_stable(monkeypatch, tmp_path, caplog):
    """An unchanged glob-derived identity survives a reload without alarms."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[{"glob": "az *", "description": "az", "protected": True}],
    )

    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert _protected_alarms(caplog) == []


def test_protected_identity_regenerated_glob_reports_modified(monkeypatch, tmp_path, caplog):
    """A changed generated regex is a MODIFIED protected rule, not a pass."""
    import hashlib

    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _write_policy(
        config_path,
        patterns=[{"glob": "az *", "description": "az", "protected": True}],
    )
    old_digest = hashlib.sha256(rb"\bold-az-regex\b").hexdigest()
    key = json.dumps(
        ["patterns", "az", old_digest],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    (tmp_path / ".custom-patterns-hash").write_text(
        json.dumps(
            {
                "config_hash": "legacy",
                "protected_format": 2,
                "protected": {key: old_digest},
            }
        ),
        encoding="utf-8",
    )

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MODIFIED" in alarms[0]


def test_protected_identity_explicit_pattern_ignores_glob_changes(monkeypatch, tmp_path, caplog):
    """A historical explicit pattern stays authoritative beside a glob."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    historical = r"\baz(?!/)(?:\s+\S+)?"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[
            {
                "pattern": historical,
                "glob": "az *",
                "description": "az",
                "protected": True,
            }
        ],
    )

    _write_policy(
        config_path,
        patterns=[
            {
                "pattern": historical,
                "glob": "az **",
                "description": "az",
                "protected": True,
            }
        ],
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert _protected_alarms(caplog) == []


def test_protected_identity_colon_quote_unicode_labels(monkeypatch, tmp_path, caplog):
    """Descriptions with separators, quotes and unicode round-trip exactly."""
    from config import _parse_protected_record

    labels = ["colon:label", 'quote"label', "unicode-é-⚡"]
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[
            _protected_entry(f"\\bword{index}\\b", label) for index, label in enumerate(labels)
        ],
    )

    stored = _metadata(tmp_path)["protected"]
    assert len(stored) == len(labels)
    decoded = {_parse_protected_record(key)[1] for key in stored}
    assert decoded == set(labels)

    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)
    assert _protected_alarms(caplog) == []


def test_protected_identity_regex_only_edit_is_modified(monkeypatch, tmp_path, caplog):
    """A unique same-description rule with a changed regex is MODIFIED."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[_protected_entry(r"\balpha\b", "alpha rule")],
    )

    _write_policy(config_path, patterns=[_protected_entry(r"\balpha2\b", "alpha rule")])
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MODIFIED" in alarms[0]
    assert "alpha rule" in alarms[0]


def test_protected_identity_description_only_edit_is_modified(monkeypatch, tmp_path, caplog):
    """A unique same-regex rule with a changed description is MODIFIED."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[_protected_entry(r"\balpha\b", "old label")],
    )

    _write_policy(config_path, patterns=[_protected_entry(r"\balpha\b", "new label")])
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MODIFIED" in alarms[0]
    assert "old label" in alarms[0]


@pytest.mark.parametrize(
    "entry",
    [
        _protected_entry(r"\balpha\b", "alpha", enabled=False),
        _protected_entry(r"\balpha\b", "alpha", protected=False),
        None,
    ],
    ids=["disabled", "unprotected", "removed"],
)
def test_protected_identity_disable_unprotect_remove_is_missing(
    monkeypatch, tmp_path, caplog, entry
):
    """Only active protected entries count; everything else is MISSING."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[_protected_entry(r"\balpha\b", "alpha")],
    )

    _write_policy(config_path, patterns=[] if entry is None else [entry])
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MISSING" in alarms[0]
    assert "PROTECTED PATTERN MODIFIED" not in alarms[0]


def test_protected_identity_ambiguous_change_is_missing(monkeypatch, tmp_path, caplog):
    """Two old rules and one new rule can never be guessed into a pair."""
    config_path = tmp_path / "custom-dangerous-patterns"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[
            _protected_entry(r"\balpha\b", "dup"),
            _protected_entry(r"\bbeta\b", "dup"),
        ],
    )

    _write_policy(config_path, patterns=[_protected_entry(r"\bgamma\b", "dup")])
    caplog.clear()
    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MISSING" in alarms[0]
    assert "PROTECTED PATTERN MODIFIED" not in alarms[0]


def test_protected_identity_legacy_unchanged_migrates(monkeypatch, tmp_path, caplog):
    """Legacy metadata is evaluated once, then migrated to v2."""
    import hashlib

    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _write_policy(config_path, patterns=[_protected_entry(r"\balpha\b", "alpha")])
    _seed_hash(
        config_path,
        protected={
            "0:alpha": hashlib.sha256(rb"\balpha\b").hexdigest(),
        },
    )

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert _protected_alarms(caplog) == []
    messages = [record.message for record in caplog.records]
    assert any("migrating legacy protected metadata" in m for m in messages)
    assert _metadata(tmp_path)["protected_format"] == 2


def test_protected_identity_legacy_changed_reports_modified(monkeypatch, tmp_path, caplog):
    """Legacy signal is kept: a changed regex still reports MODIFIED."""
    import hashlib

    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _write_policy(config_path, patterns=[_protected_entry(r"\balpha\b", "alpha")])
    _seed_hash(
        config_path,
        protected={"0:alpha": hashlib.sha256(rb"\bOLD\b").hexdigest()},
    )

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    alarms = _protected_alarms(caplog)
    assert len(alarms) == 1
    assert "PROTECTED PATTERN MODIFIED" in alarms[0]
    messages = [record.message for record in caplog.records]
    assert any("migrating legacy protected metadata" in m for m in messages)


def test_protected_identity_incomplete_migration_keeps_legacy_bytes(monkeypatch, tmp_path, caplog):
    """An incomplete read never rewrites legacy metadata."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    config_path.write_text("{{{{ not yaml", encoding="utf-8")
    hash_path = _seed_hash(config_path, protected={"0:alpha": "deadbeef"})
    baseline = hash_path.read_bytes()

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert any("UNVERIFIABLE" in r.message for r in caplog.records)
    assert hash_path.read_bytes() == baseline


def test_protected_identity_future_format_keeps_metadata(monkeypatch, tmp_path, caplog):
    """An unknown future format is reported, never overwritten."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _write_policy(config_path, patterns=[_protected_entry(r"\balpha\b", "alpha")])
    hash_path = tmp_path / ".custom-patterns-hash"
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": "future",
                "protected_format": 3,
                "protected": {"opaque": "data"},
            }
        ),
        encoding="utf-8",
    )
    baseline = hash_path.read_bytes()

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert any("UNVERIFIABLE" in r.message and "format 3" in r.message for r in caplog.records)
    assert hash_path.read_bytes() == baseline


@pytest.mark.parametrize(
    "key, value",
    [
        ("{not-json", "a" * 64),
        (json.dumps(["patterns", "label"]), "a" * 64),
        (json.dumps(["patterns", 1, "a" * 64]), "a" * 64),
        (json.dumps(["mystery", "label", "a" * 64]), "a" * 64),
        (json.dumps(["patterns", "label", "a" * 64]), "b" * 64),
        (json.dumps(["patterns", "label", "not-a-digest"]), "not-a-digest"),
    ],
    ids=[
        "invalid-json",
        "wrong-length",
        "wrong-type",
        "unknown-section",
        "digest-mismatch",
        "non-hex-digest",
    ],
)
def test_protected_identity_malformed_v2_record_keeps_metadata(
    monkeypatch, tmp_path, caplog, key, value
):
    """Malformed v2 records are unverifiable and preserve the baseline."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _write_policy(config_path, patterns=[_protected_entry(r"\balpha\b", "alpha")])
    hash_path = tmp_path / ".custom-patterns-hash"
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": "legacy",
                "protected_format": 2,
                "protected": {key: value},
            }
        ),
        encoding="utf-8",
    )
    baseline = hash_path.read_bytes()

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert any("UNVERIFIABLE" in r.message for r in caplog.records)
    assert hash_path.read_bytes() == baseline


def test_protected_identity_identical_duplicates_collapse():
    """Equal rules collapse in one section and stay separate across sections."""
    from config import _protected_snapshot

    entry = _protected_entry(r"\balpha\b", "alpha")
    snapshot = _protected_snapshot(
        {
            "patterns": [entry, dict(entry)],
            "allow_patterns": [],
            "deny_patterns": [dict(entry)],
        }
    )

    assert len(snapshot) == 2


# ---------------------------------------------------------------------------
# Atomic persistence (plan 011)
# ---------------------------------------------------------------------------


def _tmp_artifacts(directory: Path) -> list[Path]:
    return [p for p in directory.iterdir() if p.name.endswith(".tmp")]


def test_atomic_persistence_preserves_existing_mode(tmp_path):
    import stat

    from config import _write_yaml

    target = tmp_path / "config.yaml"
    target.write_text("patterns: []\n", encoding="utf-8")
    target.chmod(0o640)

    _write_yaml({"patterns": [{"pattern": r"\becho\b", "description": "Echo"}]}, target)

    assert "echo" in target.read_text(encoding="utf-8")
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_new_file_is_owner_only(tmp_path):
    import stat

    from config import _write_yaml

    target = tmp_path / "config.yaml"
    _write_yaml({"patterns": []}, target)

    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_persistence_encoding_failure_keeps_bytes(tmp_path):
    from config import _atomic_write_text

    target = tmp_path / "config.yaml"
    target.write_text("original\n", encoding="utf-8")

    with pytest.raises(OSError) as excinfo:
        _atomic_write_text(target, "\ud800")

    assert isinstance(excinfo.value.__cause__, UnicodeError)
    assert target.read_text(encoding="utf-8") == "original\n"
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_replace_failure_keeps_bytes(tmp_path, monkeypatch):
    import os
    import stat

    from config import _atomic_write_text

    target = tmp_path / "config.yaml"
    target.write_text("original\n", encoding="utf-8")
    target.chmod(0o640)
    before = target.read_bytes()

    def fail_replace(src, dst):
        raise OSError("replace failed (simulated)")

    monkeypatch.setattr(os, "replace", fail_replace)

    with pytest.raises(OSError, match="replace failed"):
        _atomic_write_text(target, "replacement\n")

    assert target.read_bytes() == before
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_open_failure_cleans_tmp(tmp_path, monkeypatch):
    import os

    from config import _atomic_write_text

    target = tmp_path / "config.yaml"
    target.write_text("original\n", encoding="utf-8")

    def fail_fdopen(fd, *args, **kwargs):
        raise OSError("open failed (simulated)")

    monkeypatch.setattr(os, "fdopen", fail_fdopen)

    with pytest.raises(OSError, match="open failed"):
        _atomic_write_text(target, "replacement\n")

    assert target.read_text(encoding="utf-8") == "original\n"
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_temp_file_is_never_yaml(tmp_path, monkeypatch):
    import os

    from config import _atomic_write_text

    seen: list[str] = []
    real_replace = os.replace

    def spy(src, dst):
        seen.extend(p.name for p in tmp_path.iterdir())
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)
    _atomic_write_text(tmp_path / "config.yaml", "patterns: []\n")

    assert seen
    assert all(not name.endswith((".yaml", ".yml")) for name in seen)
    assert any(name.endswith(".tmp") for name in seen)


def test_atomic_persistence_refuses_symlink(tmp_path):
    from config import _atomic_write_text

    victim = tmp_path / "victim.yaml"
    victim.write_text("original\n", encoding="utf-8")
    link = tmp_path / "config.yaml"
    link.symlink_to(victim)

    with pytest.raises(OSError, match="symlink"):
        _atomic_write_text(link, "replacement\n")

    assert victim.read_text(encoding="utf-8") == "original\n"
    assert link.is_symlink()
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_refuses_non_regular_destination(tmp_path):
    from config import _atomic_write_text

    target = tmp_path / "config.yaml"
    target.mkdir()

    with pytest.raises(OSError, match="non-regular"):
        _atomic_write_text(target, "replacement\n")


def test_atomic_persistence_append_preserves_comments_and_metadata(tmp_path):
    from config import append_to_yaml_file

    target = tmp_path / "99-custom.yaml"
    target.write_text(
        "# keep this comment\n"
        "operator_note: keep-me\n"
        "patterns:\n"
        "  - pattern: '\\bvultr\\b'  # inline note\n"
        "    description: Vultr\n",
        encoding="utf-8",
    )

    append_to_yaml_file({"pattern": r"\baws\b", "description": "AWS"}, target)

    text = target.read_text(encoding="utf-8")
    assert "# keep this comment" in text
    assert "operator_note: keep-me" in text
    assert "# inline note" in text
    assert "aws" in text
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_append_refuses_malformed_document(tmp_path):
    from config import append_to_yaml_file

    target = tmp_path / "99-custom.yaml"
    target.write_text("patterns: [unclosed\n", encoding="utf-8")
    before = target.read_bytes()

    with pytest.raises(OSError):
        append_to_yaml_file({"pattern": r"\baws\b", "description": "AWS"}, target)

    assert target.read_bytes() == before


def test_atomic_persistence_remove_returns_true_after_write(tmp_path):
    from config import remove_entry_from_file

    directory = tmp_path / "policy"
    directory.mkdir()
    target = directory / "10-source.yaml"
    target.write_text(
        "# keep\npatterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )

    assert remove_entry_from_file({"pattern": r"\becho\b"}, directory) is True

    text = target.read_text(encoding="utf-8")
    assert "# keep" in text
    assert "Echo" not in text
    assert _tmp_artifacts(tmp_path) == []


def test_atomic_persistence_remove_returns_false_when_absent(tmp_path):
    from config import remove_entry_from_file

    directory = tmp_path / "policy"
    directory.mkdir()
    (directory / "10-source.yaml").write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )

    assert remove_entry_from_file({"pattern": r"\bnope\b"}, directory) is False


def test_atomic_persistence_remove_write_failure_keeps_bytes(tmp_path, monkeypatch):
    import config

    directory = tmp_path / "policy"
    directory.mkdir()
    target = directory / "10-source.yaml"
    target.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )
    before = target.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("write failed (simulated)")

    monkeypatch.setattr(config, "_atomic_write_text", fail)

    with pytest.raises(OSError, match="write failed"):
        config.remove_entry_from_file({"pattern": r"\becho\b"}, directory)

    assert target.read_bytes() == before


def test_atomic_persistence_remove_refuses_malformed_document(tmp_path):
    from config import remove_entry_from_file

    directory = tmp_path / "policy"
    directory.mkdir()
    target = directory / "10-source.yaml"
    target.write_text("patterns: [unclosed\n", encoding="utf-8")
    before = target.read_bytes()

    with pytest.raises(OSError):
        remove_entry_from_file({"pattern": r"\becho\b"}, directory)

    assert target.read_bytes() == before


def test_atomic_persistence_remove_refuses_legacy_sibling(tmp_path):
    from config import remove_entry_from_file

    directory = tmp_path / "policy"
    directory.mkdir()
    sibling = tmp_path / "policy.yaml"
    sibling.write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
        encoding="utf-8",
    )
    before = sibling.read_bytes()

    # The loader reads the sibling; removal must not claim it is missing,
    # and must not rewrite a legacy source outside the selected directory.
    with pytest.raises(OSError, match="legacy source"):
        remove_entry_from_file({"pattern": r"\becho\b"}, directory)

    assert sibling.read_bytes() == before


def test_atomic_persistence_remove_refuses_ambiguous_identity(tmp_path):
    from config import remove_entry_from_file

    directory = tmp_path / "policy"
    directory.mkdir()
    target = directory / "10-source.yaml"
    target.write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: First\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: Second\n",
        encoding="utf-8",
    )
    before = target.read_bytes()

    with pytest.raises(OSError, match="ambiguous"):
        remove_entry_from_file({"pattern": r"\becho\b"}, directory)

    assert target.read_bytes() == before


def test_atomic_persistence_remove_refuses_unselected_protected(tmp_path):
    from config import remove_entry_from_file

    directory = tmp_path / "policy"
    directory.mkdir()
    target = directory / "10-source.yaml"
    target.write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: Protected echo\n"
        "    protected: true\n",
        encoding="utf-8",
    )
    before = target.read_bytes()

    with pytest.raises(OSError, match="protected"):
        remove_entry_from_file({"pattern": r"\becho\b"}, directory)

    assert target.read_bytes() == before


def test_atomic_persistence_directory_save_preserves_sources_and_metadata(tmp_path, caplog):
    from config import inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    source = directory / "10-source.yaml"
    source.write_text(
        "# source comment\npatterns:\n  - pattern: '\\bvultr\\b'\n    description: Vultr\n",
        encoding="utf-8",
    )
    source_before = source.read_bytes()

    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(
        "# cli comment\n"
        "operator_version: 7\n"
        "patterns:\n"
        "  - pattern: '\\baws\\b'  # aws note\n"
        "    description: AWS\n"
        "    owner: team-a\n",
        encoding="utf-8",
    )

    config = inspect_config(directory).config
    assert config is not None
    for entry in config["patterns"]:
        if entry["description"] == "Vultr":
            entry["enabled"] = False

    with caplog.at_level("INFO"):
        save_config(config, directory)

    assert source.read_bytes() == source_before
    text = cli_file.read_text(encoding="utf-8")
    assert "# cli comment" in text
    assert "operator_version: 7" in text
    assert "# aws note" in text
    assert "owner: team-a" in text

    reloaded = inspect_config(directory)
    assert reloaded.complete
    by_description = {e["description"]: e for e in reloaded.config["patterns"]}
    assert by_description["AWS"]["enabled"] is True
    assert by_description["Vultr"]["enabled"] is False
    assert any("saved 2 changed entries" in record.getMessage() for record in caplog.records)


def test_atomic_persistence_directory_save_without_delta_keeps_bytes(tmp_path):
    from config import inspect_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    (directory / "10-source.yaml").write_text(
        "patterns:\n  - pattern: '\\bvultr\\b'\n    description: Vultr\n",
        encoding="utf-8",
    )
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text(
        "# untouched\npatterns:\n  - pattern: '\\baws\\b'\n    description: AWS\n",
        encoding="utf-8",
    )
    before = cli_file.read_bytes()

    save_config(inspect_config(directory).config, directory)

    assert cli_file.read_bytes() == before


def test_atomic_persistence_directory_save_refuses_malformed_cli(tmp_path):
    from config import _empty_config, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text("patterns: [unclosed\n", encoding="utf-8")
    before = cli_file.read_bytes()

    with pytest.raises(OSError):
        save_config(_empty_config(), directory)

    assert cli_file.read_bytes() == before


def test_protected_identity_repeated_load_is_byte_stable(monkeypatch, tmp_path, caplog):
    """A second complete load rewrites the same baseline bytes."""
    config_path = tmp_path / "custom-dangerous-patterns.yaml"
    _seed_v2(
        monkeypatch,
        tmp_path,
        config_path,
        patterns=[_protected_entry(r"\balpha\b", "alpha")],
    )
    hash_path = tmp_path / ".custom-patterns-hash"
    first = hash_path.read_bytes()

    with caplog.at_level("WARNING"):
        _load_with_override(monkeypatch, config_path)

    assert hash_path.read_bytes() == first


# ---------------------------------------------------------------------------
# Directory-only migration (plan 060)
# ---------------------------------------------------------------------------


def _reset_migration(monkeypatch):
    """Reset the one-shot resolution cache and return the config module."""
    import config

    monkeypatch.setattr(config, "_migration_result", None)
    monkeypatch.setattr(config, "_config_cache", None)
    return config


def _legacy_policy(home: Path, text: str) -> Path:
    path = home / "custom-dangerous-patterns.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_legacy_migration_no_source_creates_nothing(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)

    result = config.resolve_config_path()

    assert result == tmp_hermes_home / "custom-dangerous-patterns"
    assert not result.exists()


def test_legacy_migration_moves_file_and_preserves_metadata(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    import stat

    config = _reset_migration(monkeypatch)
    legacy = _legacy_policy(
        tmp_hermes_home,
        "# operator note\n"
        "operator_meta: keep\n"
        "patterns:\n"
        "  - pattern: '\\balpha\\b'\n"
        "    description: alpha\n"
        "    owner: team-a\n",
    )
    before = legacy.read_bytes()
    legacy.chmod(0o640)

    result = config.resolve_config_path()

    assert result == tmp_hermes_home / "custom-dangerous-patterns"
    target = result / "00-legacy.yaml"
    text = target.read_text(encoding="utf-8")
    assert text.startswith("# custom-dangerous-patterns: migrated from ")
    assert "# operator note" in text
    assert "operator_meta: keep" in text
    assert "owner: team-a" in text

    assert not legacy.exists()
    backup = tmp_hermes_home / "custom-dangerous-patterns.yaml.migrated"
    assert backup.read_bytes() == before
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(backup.stat().st_mode) == 0o640
    # The backup must never be loadable as a config source.
    assert ".migrated" not in [p.name for p in config._config_source_files(result)]


def test_legacy_migration_combined_policy_unchanged(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    directory = tmp_hermes_home / "custom-dangerous-patterns"
    directory.mkdir()
    _legacy_policy(
        tmp_hermes_home,
        "patterns:\n"
        "  - pattern: '\\balpha\\b'\n"
        "    description: legacy alpha\n"
        "  - pattern: '\\bbeta\\b'\n"
        "    description: legacy beta\n",
    )
    user_file = directory / "10-user.yaml"
    user_file.write_text(
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: user alpha\n    enabled: false\n",
        encoding="utf-8",
    )
    user_before = user_file.read_bytes()
    before = config._policy_signature(config.inspect_config(directory).config)

    result = config.resolve_config_path()

    assert result == directory
    after = config._policy_signature(config.inspect_config(directory).config)
    assert after == before
    assert user_file.read_bytes() == user_before
    # The migrated baseline still exists as the first source.
    assert (directory / "00-legacy.yaml").is_file()


def test_legacy_migration_existing_reserved_target_refused(
    monkeypatch, mock_hermes_constants, tmp_hermes_home, caplog
):
    config = _reset_migration(monkeypatch)
    directory = tmp_hermes_home / "custom-dangerous-patterns"
    directory.mkdir()
    target = directory / "00-legacy.yaml"
    target.write_text("patterns: []\n", encoding="utf-8")
    legacy = _legacy_policy(
        tmp_hermes_home,
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
    )

    with caplog.at_level("CRITICAL"):
        result = config.resolve_config_path()

    assert result == directory
    assert target.read_text(encoding="utf-8") == "patterns: []\n"
    assert legacy.is_file()
    assert any("could not migrate" in record.message for record in caplog.records)


def test_legacy_migration_completes_after_simulated_crash(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    source_text = "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n"
    legacy = _legacy_policy(tmp_hermes_home, source_text)
    directory = config.resolve_config_path()
    target = directory / "00-legacy.yaml"
    target_text = target.read_text(encoding="utf-8")

    # Simulate a crash between the atomic write and the source rename.
    legacy.write_text(source_text, encoding="utf-8")
    _reset_migration(monkeypatch)

    result = config.resolve_config_path()

    assert result == directory
    assert target.read_text(encoding="utf-8") == target_text
    assert not legacy.exists()


def test_legacy_migration_malformed_source_keeps_bytes(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    legacy = _legacy_policy(tmp_hermes_home, "patterns: [unclosed\n")
    before = legacy.read_bytes()

    result = config.resolve_config_path()

    assert result == legacy
    assert legacy.read_bytes() == before
    assert not (tmp_hermes_home / "custom-dangerous-patterns").exists()


def test_legacy_migration_unreadable_source_keeps_bytes(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    import os

    config = _reset_migration(monkeypatch)
    legacy = _legacy_policy(
        tmp_hermes_home,
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
    )
    before = legacy.read_bytes()
    legacy.chmod(0)
    try:
        if os.access(legacy, os.R_OK):
            pytest.skip("permissions are not enforced in this environment")
        result = config.resolve_config_path()
    finally:
        legacy.chmod(0o600)

    assert result == legacy
    assert legacy.read_bytes() == before
    assert not (tmp_hermes_home / "custom-dangerous-patterns").exists()


def test_legacy_migration_symlink_source_refused(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    victim = tmp_hermes_home / "victim.yaml"
    victim.write_text("patterns: []\n", encoding="utf-8")
    legacy = tmp_hermes_home / "custom-dangerous-patterns.yaml"
    legacy.symlink_to(victim)

    result = config.resolve_config_path()

    assert result == legacy
    assert legacy.is_symlink()
    assert victim.read_text(encoding="utf-8") == "patterns: []\n"
    assert not (tmp_hermes_home / "custom-dangerous-patterns").exists()


def test_legacy_migration_write_failure_keeps_source(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    legacy = _legacy_policy(
        tmp_hermes_home,
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
    )
    before = legacy.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("write failed (simulated)")

    monkeypatch.setattr(config, "_atomic_write_text", fail)

    result = config.resolve_config_path()

    assert result == legacy
    assert legacy.read_bytes() == before
    assert not (tmp_hermes_home / "custom-dangerous-patterns").exists()


def test_legacy_migration_policy_mismatch_rolls_back(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    legacy = _legacy_policy(
        tmp_hermes_home,
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
    )
    real = config._policy_signature
    calls: list[dict] = []

    def mismatch(policy):
        calls.append(policy)
        if len(calls) == 1:
            return real(policy)
        return {"patterns": ["mismatch"]}

    monkeypatch.setattr(config, "_policy_signature", mismatch)

    result = config.resolve_config_path()

    assert result == legacy
    assert legacy.is_file()
    assert not (tmp_hermes_home / "custom-dangerous-patterns").exists()


def test_legacy_migration_duplicate_collapse_warns(
    monkeypatch, mock_hermes_constants, tmp_hermes_home, caplog
):
    config = _reset_migration(monkeypatch)
    _legacy_policy(
        tmp_hermes_home,
        "patterns:\n"
        "  - pattern: '\\balpha\\b'\n"
        "    description: first\n"
        "  - pattern: '\\balpha\\b'\n"
        "    description: second\n",
    )

    with caplog.at_level("WARNING"):
        result = config.resolve_config_path()

    assert any("collapses 1 duplicate" in record.message for record in caplog.records)
    effective = config.inspect_config(result).config
    assert len(effective["patterns"]) == 1


def test_legacy_migration_env_override_is_normalized(monkeypatch, tmp_path):
    config = _reset_migration(monkeypatch)
    legacy = tmp_path / "cfg.yaml"
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    assert config.resolve_config_path() == tmp_path / "cfg"

    legacy.write_text(
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
        encoding="utf-8",
    )
    _reset_migration(monkeypatch)

    assert config.resolve_config_path() == tmp_path / "cfg"
    assert (tmp_path / "cfg" / "00-legacy.yaml").is_file()
    assert not legacy.exists()


def test_legacy_migration_existing_yaml_named_directory_wins(monkeypatch, tmp_path):
    config = _reset_migration(monkeypatch)
    weird = tmp_path / "cfg.yaml"
    weird.mkdir()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(weird))

    assert config.resolve_config_path() == weird


def test_legacy_migration_extensionless_file_is_read_only_fallback(monkeypatch, tmp_path):
    config = _reset_migration(monkeypatch)
    legacy = tmp_path / "cfg"
    legacy.write_text(
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    assert config.resolve_config_path() == legacy
    assert config.inspect_config(legacy).complete
    with pytest.raises(OSError):
        config.save_config(_empty_policy(), legacy)


def test_legacy_migration_preserves_cli_metadata(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    directory = tmp_hermes_home / "custom-dangerous-patterns"
    directory.mkdir()
    cli_file = directory / "99-custom.yaml"
    cli_file.write_text("operator_version: 7\npatterns: []\n", encoding="utf-8")
    before = cli_file.read_bytes()
    _legacy_policy(
        tmp_hermes_home,
        "patterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n",
    )

    config.resolve_config_path()

    assert cli_file.read_bytes() == before


def test_legacy_migration_empty_source_just_moves(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    legacy = _legacy_policy(tmp_hermes_home, "   \n")

    result = config.resolve_config_path()

    assert result == tmp_hermes_home / "custom-dangerous-patterns"
    assert result.is_dir()
    assert not (result / "00-legacy.yaml").exists()
    assert not legacy.exists()


def test_legacy_migration_yaml_directive_stays_valid(
    monkeypatch, mock_hermes_constants, tmp_hermes_home
):
    config = _reset_migration(monkeypatch)
    source_text = "%YAML 1.2\n---\npatterns:\n  - pattern: '\\balpha\\b'\n    description: alpha\n"
    legacy = _legacy_policy(tmp_hermes_home, source_text)

    directory = config.resolve_config_path()
    target = directory / "00-legacy.yaml"
    text = target.read_text(encoding="utf-8")
    assert text.startswith("%YAML 1.2\n")
    assert "# custom-dangerous-patterns: migrated from " in text

    # Crash recovery recognizes a marker that follows a directive.
    legacy.write_text(source_text, encoding="utf-8")
    _reset_migration(monkeypatch)
    assert config.resolve_config_path() == directory
    assert not legacy.exists()


def test_legacy_migration_integrity_warns_once_then_quiet(
    monkeypatch, mock_hermes_constants, tmp_hermes_home, caplog
):
    import hashlib
    import json

    config = _reset_migration(monkeypatch)
    pattern = r"\balpha\b"
    _legacy_policy(
        tmp_hermes_home,
        f"patterns:\n  - pattern: '{pattern}'\n    description: alpha\n    protected: true\n",
    )
    digest = hashlib.sha256(pattern.encode("utf-8")).hexdigest()
    key = json.dumps(["patterns", "alpha", digest], separators=(",", ":"))
    hash_path = tmp_hermes_home / ".custom-patterns-hash"
    hash_path.write_text(
        json.dumps(
            {
                "config_hash": "stale",
                "pattern_counts": {
                    "patterns": 99,
                    "allow_patterns": 0,
                    "deny_patterns": 0,
                },
                "protected_format": 2,
                "protected": {key: digest},
            }
        ),
        encoding="utf-8",
    )

    with caplog.at_level("WARNING"):
        config.load_config(force=True)
    assert any("CONFIG CHANGED" in record.message for record in caplog.records)
    metadata = config._load_hash_data(hash_path)
    assert metadata["protected"] == {key: digest}

    caplog.clear()
    with caplog.at_level("WARNING"):
        config.load_config(force=True)
    assert not any("CONFIG CHANGED" in record.message for record in caplog.records)


# ---------------------------------------------------------------------------
# Legacy source selection (plan 067)
# ---------------------------------------------------------------------------
#
# Resolution must carry the exact selected legacy source and its intended
# destination through migration, fallback and revisions. ``Path.stem`` used to
# truncate a dotted name (policy.prod -> policy), and a failed migration used
# to prefer any same-named directory even when it did not expose the selected
# file. These tests use the inert [TEST] entries from examples/00-test.yaml.

_TEST_BLOCK_ECHO = (
    "patterns:\n"
    "  - pattern: '\\becho\\b'\n"
    "    description: '[TEST] Block any echo command'\n"
    "    enabled: true\n"
)
_TEST_DENY_ECHO = (
    "deny_patterns:\n"
    "  - pattern: '\\becho\\s+deny\\b'\n"
    "    description: '[TEST] Deny echo deny'\n"
    "    enabled: false\n"
)


@pytest.mark.parametrize(
    ("legacy_name", "target_name"),
    [
        ("policy.yaml", "policy"),
        ("policy.yml", "policy"),
        ("policy.prod.yaml", "policy.prod"),
        ("policy.YAML", "policy"),
    ],
    ids=["yaml", "yml", "dotted", "uppercase"],
)
def test_legacy_migration_selected_file_keeps_policy_and_destination(
    monkeypatch, tmp_path, legacy_name, target_name
):
    """Every YAML spelling migrates to its own suffixless directory, twice."""
    config = _reset_migration(monkeypatch)
    legacy = tmp_path / legacy_name
    legacy.write_text(_TEST_BLOCK_ECHO + _TEST_DENY_ECHO, encoding="utf-8")
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))
    target = tmp_path / target_name

    assert config.resolve_config_path() == target
    assert (target / "00-legacy.yaml").is_file()
    assert not legacy.exists()

    first = config.load_config(force=True)
    assert [e["description"] for e in first["patterns"]] == ["[TEST] Block any echo command"]
    assert [e["description"] for e in first["deny_patterns"]] == ["[TEST] Deny echo deny"]

    # A duplicate identity later in the merge order wins on the next startup.
    (target / "50-override.yaml").write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: '[TEST] Override echo'\n"
        "    enabled: false\n",
        encoding="utf-8",
    )
    _reset_migration(monkeypatch)

    assert config.resolve_config_path() == target
    second = config.load_config(force=True)
    echo = [e for e in second["patterns"] if e["pattern"] == "\\becho\\b"]
    assert len(echo) == 1
    assert echo[0]["description"] == "[TEST] Override echo"
    assert echo[0]["enabled"] is False

    revision = config.inspect_config(target).revision
    assert [source.name for source, _digest in revision] == [
        "00-legacy.yaml",
        "50-override.yaml",
    ]


def test_legacy_migration_dotted_directory_preserves_shared_baseline(monkeypatch, tmp_path):
    """Keep the 0.5.x shared baseline without moving it or redirecting writes."""
    config = _reset_migration(monkeypatch)
    sibling = tmp_path / "policy.yaml"
    sibling.write_text(
        _TEST_BLOCK_ECHO + _TEST_DENY_ECHO.replace("false", "true"), encoding="utf-8"
    )
    sibling_before = sibling.read_bytes()
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    (selected / "10-prod.yaml").write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: '[TEST] Prod policy'\n"
        "    enabled: false\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(selected))

    assert config.resolve_config_path() == selected
    assert sibling.read_bytes() == sibling_before
    assert not (tmp_path / "policy").exists()

    policy = config.load_config(force=True)
    echo = [e for e in policy["patterns"] if e["pattern"] == "\\becho\\b"]
    assert [e["description"] for e in echo] == ["[TEST] Prod policy"]
    assert policy["deny_patterns"][0]["enabled"] is True
    policy, revision = config.load_config_for_write(selected)
    assert [p for p, _ in revision] == [sibling, selected / "10-prod.yaml"]
    policy["deny_patterns"][0]["enabled"] = False
    config.save_config(policy, selected, expected_revision=revision)
    assert (selected / "99-custom.yaml").is_file()
    assert sibling.read_bytes() == sibling_before

    _reset_migration(monkeypatch)
    assert config.resolve_config_path() == selected
    policy, revision = config.load_config_for_write(selected)
    assert policy["deny_patterns"][0]["enabled"] is False
    policy["patterns"][0]["enabled"] = True
    sibling.write_bytes(sibling_before + b"# edited\n")
    with pytest.raises(OSError, match="reload and retry"):
        config.save_config(policy, selected, expected_revision=revision)


@pytest.mark.parametrize("explicit_file", [False, True])
def test_legacy_migration_dotted_directory_and_exact_file(monkeypatch, tmp_path, explicit_file):
    config = _reset_migration(monkeypatch)
    shared = tmp_path / "policy.yaml"
    shared.write_text(_TEST_DENY_ECHO, encoding="utf-8")
    exact = tmp_path / "policy.prod.yaml"
    exact.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")
    directory = tmp_path / "policy.prod"
    directory.mkdir()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(exact if explicit_file else directory))

    for _ in range(2):
        _reset_migration(monkeypatch)
        assert config.resolve_config_path() == directory
        inspection = config.inspect_config(directory)
        expected = [] if explicit_file else [shared]
        assert [p for p, _ in inspection.revision] == [*expected, directory / "00-legacy.yaml"]
        assert len(inspection.config["patterns"]) == 1
        assert len(inspection.config["deny_patterns"]) == len(expected)
        assert shared.read_text() == _TEST_DENY_ECHO


def _mixed_profile_start(monkeypatch, spelling):
    """Simulate one process start selecting *spelling* as the override."""
    config = _reset_migration(monkeypatch)
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(spelling))
    return config


def _marked_legacy(config, text: str, source: Path) -> str:
    """Migration output for *source* with the exact ownership marker."""
    return config._migration_marker(source) + text


def _enabled_deny_descriptions(policy: dict) -> list[str]:
    return [e["description"] for e in policy["deny_patterns"] if e.get("enabled")]


@pytest.mark.parametrize(
    "startups",
    [
        ("directory", "file", "directory"),
        ("file", "directory"),
        ("directory", "file", "directory", "file", "directory"),
    ],
    ids=["directory-file-directory", "file-directory", "alternating"],
)
def test_legacy_migration_mixed_profile_keeps_shared_rules(monkeypatch, tmp_path, startups):
    """Every dotted startup keeps the shared deny after the file migrates."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    (selected / "10-prod.yaml").write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: '[TEST] Prod policy'\n"
        "    enabled: false\n",
        encoding="utf-8",
    )
    shared = tmp_path / "policy.yaml"
    shared.write_text(
        _TEST_BLOCK_ECHO + _TEST_DENY_ECHO.replace("false", "true"),
        encoding="utf-8",
    )

    for spelling in startups:
        config = _mixed_profile_start(monkeypatch, selected if spelling == "directory" else shared)
        expected = selected if spelling == "directory" else tmp_path / "policy"
        assert config.resolve_config_path() == expected
        policy = config.load_config(force=True)
        assert _enabled_deny_descriptions(policy) == ["[TEST] Deny echo deny"]
        if spelling == "directory":
            echo = [e for e in policy["patterns"] if e["pattern"] == "\\becho\\b"]
            assert [e["description"] for e in echo] == ["[TEST] Prod policy"]

    assert not shared.exists()
    assert (tmp_path / "policy" / "00-legacy.yaml").is_file()


@pytest.mark.parametrize("marker_source", ["unrelated", "other-profile"])
def test_legacy_migration_mixed_profile_ignores_wrong_marker(monkeypatch, tmp_path, marker_source):
    """A migration output is a baseline only for the source it names."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    directory = tmp_path / "policy"
    directory.mkdir()
    config = _mixed_profile_start(monkeypatch, selected)
    source = (
        tmp_path / "unrelated.yaml"
        if marker_source == "unrelated"
        else tmp_path / "policy.dev.yaml"
    )
    (directory / "00-legacy.yaml").write_text(
        _marked_legacy(config, _TEST_DENY_ECHO.replace("false", "true"), source),
        encoding="utf-8",
    )

    inspection = config.inspect_config(selected)

    assert inspection.config["deny_patterns"] == []
    assert inspection.revision == ()


def test_legacy_migration_mixed_profile_only_reads_exact_migration_output(monkeypatch, tmp_path):
    """Other files in the stem directory, even marked ones, are not imported."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    directory = tmp_path / "policy"
    directory.mkdir()
    shared = tmp_path / "policy.yaml"
    config = _mixed_profile_start(monkeypatch, selected)
    marked = _marked_legacy(config, _TEST_DENY_ECHO.replace("false", "true"), shared)
    (directory / "99-custom.yaml").write_text(marked, encoding="utf-8")
    (directory / "50-other.yaml").write_text(
        _TEST_DENY_ECHO.replace("false", "true"), encoding="utf-8"
    )

    policy = config.load_config(force=True)

    assert policy["deny_patterns"] == []


def test_legacy_migration_mixed_profile_rejects_symlinked_baseline(monkeypatch, tmp_path):
    """Neither the fallback file nor its parent directory may be a symlink."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    directory = tmp_path / "policy"
    directory.mkdir()
    shared = tmp_path / "policy.yaml"
    config = _mixed_profile_start(monkeypatch, selected)
    real = tmp_path / "elsewhere" / "00-legacy.yaml"
    real.parent.mkdir()
    real.write_text(
        _marked_legacy(config, _TEST_DENY_ECHO.replace("false", "true"), shared),
        encoding="utf-8",
    )

    (directory / "00-legacy.yaml").symlink_to(real)
    assert config.load_config(force=True)["deny_patterns"] == []

    (directory / "00-legacy.yaml").unlink()
    directory.rmdir()
    directory.symlink_to(real.parent, target_is_directory=True)
    assert config.load_config(force=True)["deny_patterns"] == []


def test_legacy_migration_mixed_profile_prefers_recreated_original(monkeypatch, tmp_path):
    """A recreated policy.yaml wins over the older migration output."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    shared = tmp_path / "policy.yaml"
    shared.write_text(_TEST_DENY_ECHO.replace("false", "true"), encoding="utf-8")
    config = _mixed_profile_start(monkeypatch, shared)
    assert config.resolve_config_path() == tmp_path / "policy"
    assert not shared.exists()

    shared.write_text(_TEST_DENY_ECHO, encoding="utf-8")
    config = _mixed_profile_start(monkeypatch, selected)
    inspection = config.inspect_config(selected)

    assert [p for p, _ in inspection.revision] == [shared]
    assert _enabled_deny_descriptions(inspection.config) == []


def test_legacy_migration_mixed_profile_reads_marker_after_directives(monkeypatch, tmp_path):
    """The marker is found after leading YAML directives, as migration writes it."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    directory = tmp_path / "policy"
    directory.mkdir()
    shared = tmp_path / "policy.yaml"
    config = _mixed_profile_start(monkeypatch, selected)
    (directory / "00-legacy.yaml").write_text(
        "%YAML 1.2\n"
        + _marked_legacy(config, "---\n" + _TEST_DENY_ECHO.replace("false", "true"), shared),
        encoding="utf-8",
    )

    policy = config.load_config(force=True)

    assert _enabled_deny_descriptions(policy) == ["[TEST] Deny echo deny"]


def test_legacy_migration_mixed_profile_reports_malformed_baseline(monkeypatch, tmp_path):
    """A marked but malformed fallback stays an incomplete read, never a clean one."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    directory = tmp_path / "policy"
    directory.mkdir()
    shared = tmp_path / "policy.yaml"
    config = _mixed_profile_start(monkeypatch, selected)
    (directory / "00-legacy.yaml").write_text(
        _marked_legacy(config, "deny_patterns: [unclosed\n", shared),
        encoding="utf-8",
    )

    inspection = config.inspect_config(selected)

    assert not inspection.complete
    assert [d.code for d in inspection.diagnostics] == ["yaml-invalid"]


def test_legacy_migration_mixed_profile_reports_undecodable_baseline(monkeypatch, tmp_path):
    """Invalid UTF-8 is surfaced as an unreadable source, never as no baseline."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    directory = tmp_path / "policy"
    directory.mkdir()
    shared = tmp_path / "policy.yaml"
    config = _mixed_profile_start(monkeypatch, selected)
    (directory / "00-legacy.yaml").write_bytes(
        config._migration_marker(shared).encode("utf-8")
        + _TEST_DENY_ECHO.replace("false", "true").encode("utf-8")
        + b"\xff\xfe"
    )

    inspection = config.inspect_config(selected)

    assert not inspection.complete
    assert [d.code for d in inspection.diagnostics] == ["source-unreadable"]
    assert [p for p, _ in inspection.revision] == [directory / "00-legacy.yaml"]
    with pytest.raises(OSError, match="incomplete"):
        config.save_config(config._empty_config(), selected)


def test_legacy_migration_mixed_profile_revision_and_delta(monkeypatch, tmp_path):
    """One baseline in the revision; its edit refuses a save; deltas leave it alone."""
    selected = tmp_path / "policy.prod"
    selected.mkdir()
    (selected / "10-prod.yaml").write_text(
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: '[TEST] Prod policy'\n"
        "    enabled: false\n",
        encoding="utf-8",
    )
    shared = tmp_path / "policy.yaml"
    shared.write_text(_TEST_DENY_ECHO.replace("false", "true"), encoding="utf-8")
    config = _mixed_profile_start(monkeypatch, shared)
    config.resolve_config_path()
    baseline = tmp_path / "policy" / "00-legacy.yaml"

    config = _mixed_profile_start(monkeypatch, selected)
    policy, revision = config.load_config_for_write(selected)

    assert [p for p, _ in revision] == [baseline, selected / "10-prod.yaml"]
    echo = [e for e in policy["patterns"] if e["pattern"] == "\\becho\\b"]
    assert [e["description"] for e in echo] == ["[TEST] Prod policy"]

    policy["deny_patterns"][0]["enabled"] = False
    baseline.write_bytes(baseline.read_bytes() + b"# edited\n")
    with pytest.raises(OSError, match="reload and retry"):
        config.save_config(policy, selected, expected_revision=revision)
    assert not (selected / "99-custom.yaml").exists()

    config = _mixed_profile_start(monkeypatch, selected)
    baseline_before = baseline.read_bytes()
    policy, revision = config.load_config_for_write(selected)
    policy["deny_patterns"][0]["enabled"] = False
    config.save_config(policy, selected, expected_revision=revision)

    assert (selected / "99-custom.yaml").is_file()
    assert baseline.read_bytes() == baseline_before


def test_legacy_migration_mixed_profile_explicit_override_is_independent(monkeypatch, tmp_path):
    """An explicit policy.prod.yaml keeps its own policy after migration."""
    shared = tmp_path / "policy.yaml"
    shared.write_text(_TEST_DENY_ECHO.replace("false", "true"), encoding="utf-8")
    config = _mixed_profile_start(monkeypatch, shared)
    config.resolve_config_path()
    exact = tmp_path / "policy.prod.yaml"
    exact.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")

    config = _mixed_profile_start(monkeypatch, exact)
    directory = config.resolve_config_path()

    assert directory == tmp_path / "policy.prod"
    inspection = config.inspect_config(directory)
    assert [p.name for p, _ in inspection.revision] == ["00-legacy.yaml"]
    assert inspection.config["deny_patterns"] == []


def test_legacy_migration_explicit_yml_with_existing_directory(monkeypatch, tmp_path):
    """An explicit ``policy.yml`` is the baseline even when ``policy/`` exists."""
    config = _reset_migration(monkeypatch)
    directory = tmp_path / "policy"
    directory.mkdir()
    (directory / "10-base.yaml").write_text(_TEST_DENY_ECHO, encoding="utf-8")
    legacy = tmp_path / "policy.yml"
    legacy.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    assert config.resolve_config_path() == directory
    assert (directory / "00-legacy.yaml").is_file()
    assert not legacy.exists()

    policy = config.load_config(force=True)
    assert [e["description"] for e in policy["patterns"]] == ["[TEST] Block any echo command"]
    assert [e["description"] for e in policy["deny_patterns"]] == ["[TEST] Deny echo deny"]


def test_legacy_migration_conflicting_target_keeps_selected_file(monkeypatch, tmp_path):
    """A reserved-file conflict falls back to the selected file, read-only."""
    config = _reset_migration(monkeypatch)
    directory = tmp_path / "policy"
    directory.mkdir()
    reserved = directory / "00-legacy.yaml"
    reserved.write_text("patterns: []\n", encoding="utf-8")
    reserved_before = reserved.read_bytes()
    legacy = tmp_path / "policy.yml"
    legacy.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")
    legacy_before = legacy.read_bytes()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    result = config.resolve_config_path()

    assert result == legacy
    assert legacy.read_bytes() == legacy_before
    assert reserved.read_bytes() == reserved_before
    with pytest.raises(OSError):
        config.save_config(_empty_policy(), result)


def test_legacy_migration_same_basename_child_is_not_excluded(monkeypatch, tmp_path):
    """Excluding the legacy path must not drop a directory child of the same name."""
    config = _reset_migration(monkeypatch)
    directory = tmp_path / "policy"
    directory.mkdir()
    child = directory / "policy.yaml"
    child.write_text(_TEST_DENY_ECHO, encoding="utf-8")
    child_before = child.read_bytes()
    legacy = tmp_path / "policy.yaml"
    legacy.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    assert config.resolve_config_path() == directory
    assert child.read_bytes() == child_before
    assert (directory / "00-legacy.yaml").is_file()

    policy = config.load_config(force=True)
    assert [e["description"] for e in policy["patterns"]] == ["[TEST] Block any echo command"]
    assert [e["description"] for e in policy["deny_patterns"]] == ["[TEST] Deny echo deny"]


def test_legacy_migration_failed_rename_resumes(monkeypatch, tmp_path):
    """A failed source rename leaves both copies readable and resumes later."""
    config = _reset_migration(monkeypatch)
    legacy = tmp_path / "policy.yml"
    legacy.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")
    before = legacy.read_bytes()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))

    def fail_rename(source):
        raise OSError("rename failed (simulated)")

    real_rename = config._rename_legacy_source
    monkeypatch.setattr(config, "_rename_legacy_source", fail_rename)

    result = config.resolve_config_path()

    assert result == legacy
    assert legacy.read_bytes() == before
    assert (tmp_path / "policy" / "00-legacy.yaml").is_file()

    monkeypatch.setattr(config, "_rename_legacy_source", real_rename)
    _reset_migration(monkeypatch)

    assert config.resolve_config_path() == tmp_path / "policy"
    assert not legacy.exists()
    assert (tmp_path / "policy.yml.migrated").read_bytes() == before


def test_legacy_migration_source_edit_before_cli_save_rejects(monkeypatch, tmp_path):
    """The revision covers 00-legacy.yaml, so an edit during the prompt is refused."""
    config = _reset_migration(monkeypatch)
    legacy = tmp_path / "policy.yml"
    legacy.write_text(_TEST_BLOCK_ECHO, encoding="utf-8")
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(legacy))
    directory = config.resolve_config_path()
    policy, revision = config.load_config_for_write(directory)
    _add_gcloud(policy)

    migrated = directory / "00-legacy.yaml"
    migrated.write_text(migrated.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")

    with pytest.raises(OSError, match="reload and retry"):
        config.save_config(policy, directory, expected_revision=revision)
    assert not (directory / "99-custom.yaml").exists()


# ---------------------------------------------------------------------------
# Stale configuration snapshots (plan 056)
# ---------------------------------------------------------------------------
#
# A CLI mutation loads the policy, may wait on a prompt, then writes. These
# tests pin the revision contract: the writer refuses when any source changed
# after the load, and a source rewritten with identical bytes is not a change.


def _revision_source_dir(tmp_path: Path) -> Path:
    """A config directory with one readable source for revision tests."""
    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    (directory / "00-base.yaml").write_text(
        "patterns:\n  - pattern: '\\becho\\b'\n    description: echo\n",
        encoding="utf-8",
    )
    return directory


def _add_gcloud(policy: dict) -> dict:
    """The mutation a stale CLI command submits: one new entry."""
    policy["patterns"].append(_validated_entry({"pattern": r"\bgcloud\b", "description": "gcp"}))
    return policy


def test_stale_snapshot_unchanged_sources_allow_write(tmp_path):
    from config import _load_single_yaml, load_config_for_write, save_config

    directory = _revision_source_dir(tmp_path)
    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    save_config(policy, directory, expected_revision=revision)

    saved = _load_single_yaml(directory / "99-custom.yaml")
    assert [e["description"] for e in saved["patterns"]] == ["gcp"]


@pytest.mark.parametrize(
    "kind", ["content-change", "source-addition", "source-deletion", "source-rename"]
)
def test_stale_snapshot_source_change_rejects(tmp_path, kind):
    from config import load_config_for_write, save_config

    directory = _revision_source_dir(tmp_path)
    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    source = directory / "00-base.yaml"
    if kind == "content-change":
        source.write_text(
            "patterns:\n  - pattern: '\\bfirewall\\b'\n    description: firewall\n",
            encoding="utf-8",
        )
    elif kind == "source-addition":
        (directory / "50-new.yaml").write_text("patterns: []\n", encoding="utf-8")
    elif kind == "source-deletion":
        source.unlink()
    else:
        source.rename(directory / "00-renamed.yaml")

    with pytest.raises(OSError, match="reload and retry"):
        save_config(policy, directory, expected_revision=revision)

    assert not (directory / "99-custom.yaml").exists()


def test_stale_snapshot_identical_bytes_allow_write(tmp_path):
    from config import load_config_for_write, save_config

    directory = _revision_source_dir(tmp_path)
    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    source = directory / "00-base.yaml"
    data = source.read_bytes()
    source.write_bytes(data)  # rewritten, same content

    save_config(policy, directory, expected_revision=revision)
    assert (directory / "99-custom.yaml").is_file()


def test_stale_snapshot_created_cli_overlay_rejects(tmp_path):
    from config import load_config_for_write, save_config

    directory = _revision_source_dir(tmp_path)
    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    overlay = directory / "99-custom.yaml"
    overlay.write_text("patterns: []\n", encoding="utf-8")
    before = overlay.read_bytes()

    with pytest.raises(OSError, match="reload and retry"):
        save_config(policy, directory, expected_revision=revision)

    assert overlay.read_bytes() == before


def test_stale_snapshot_empty_directory_then_source_created_rejects(tmp_path):
    from config import load_config_for_write, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    (directory / "00-base.yaml").write_text("patterns: []\n", encoding="utf-8")

    with pytest.raises(OSError, match="reload and retry"):
        save_config(policy, directory, expected_revision=revision)

    assert not (directory / "99-custom.yaml").exists()


def test_stale_snapshot_combined_sibling_change_rejects(tmp_path):
    from config import load_config_for_write, save_config

    directory = _revision_source_dir(tmp_path)
    sibling = tmp_path / "custom-dangerous-patterns.yaml"
    sibling.write_text("patterns: []\n", encoding="utf-8")

    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    sibling.write_text("patterns: []\n# edited while a prompt was open\n", encoding="utf-8")

    with pytest.raises(OSError, match="reload and retry"):
        save_config(policy, directory, expected_revision=revision)

    assert not (directory / "99-custom.yaml").exists()


def test_stale_snapshot_append_target_created_rejects(tmp_path):
    from config import append_to_yaml_file, load_config_for_write

    directory = _revision_source_dir(tmp_path)
    _policy, revision = load_config_for_write(directory)

    target = directory / "50-target.yaml"
    target.write_text(
        "patterns:\n  - pattern: '\\bkeep\\b'\n    description: keep\n",
        encoding="utf-8",
    )
    before = target.read_bytes()

    with pytest.raises(OSError, match="reload and retry"):
        append_to_yaml_file(
            {"pattern": r"\bnew\b", "description": "new"},
            target,
            expected_revision=revision,
        )

    assert target.read_bytes() == before


def test_stale_snapshot_append_rejects_changed_source(tmp_path):
    from config import append_to_yaml_file, load_config_for_write

    directory = _revision_source_dir(tmp_path)
    _policy, revision = load_config_for_write(directory)
    target = directory / "50-target.yaml"

    (directory / "00-base.yaml").write_text("patterns: []\n", encoding="utf-8")

    with pytest.raises(OSError, match="reload and retry"):
        append_to_yaml_file(
            {"pattern": r"\bnew\b", "description": "new"},
            target,
            expected_revision=revision,
        )

    assert not target.exists()


def test_append_refuses_incomplete_inspection(tmp_path):
    """A malformed neighbor means the protected-rule guard may be blind.

    save_config already refuses to rewrite on an incomplete inspection;
    append_to_yaml_file writes directly, so it must refuse too rather than
    persist an entry that could weaken a rule it could not see.
    """
    from config import append_to_yaml_file, load_config_for_write

    directory = _revision_source_dir(tmp_path)
    (directory / "00-base.yaml").write_text("patterns: [unclosed\n", encoding="utf-8")
    _policy, revision = load_config_for_write(directory)
    target = directory / "50-target.yaml"

    with pytest.raises(OSError, match="inspection is incomplete"):
        append_to_yaml_file(
            {"pattern": r"\bnew\b", "description": "new"},
            target,
            expected_revision=revision,
        )

    assert not target.exists()


def test_stale_snapshot_unreadable_source_rejects(tmp_path):
    import os

    from config import append_to_yaml_file, load_config_for_write

    directory = _revision_source_dir(tmp_path)
    _policy, revision = load_config_for_write(directory)

    source = directory / "00-base.yaml"
    source.chmod(0)
    try:
        if os.access(source, os.R_OK):
            pytest.skip("permissions are not enforced in this environment")
        with pytest.raises(OSError, match="reload and retry"):
            append_to_yaml_file(
                {"pattern": r"\bnew\b", "description": "new"},
                directory / "50-target.yaml",
                expected_revision=revision,
            )
    finally:
        source.chmod(0o600)

    assert not (directory / "50-target.yaml").exists()


def test_stale_snapshot_remove_helper_rejects_changed_source(tmp_path):
    from config import load_config_for_write, remove_entry_from_file

    directory = _revision_source_dir(tmp_path)
    policy, revision = load_config_for_write(directory)
    entry = dict(policy["patterns"][0])

    source = directory / "00-base.yaml"
    changed = (
        "patterns:\n"
        "  - pattern: '\\becho\\b'\n"
        "    description: echo\n"
        "  - pattern: '\\bfirewall\\b'\n"
        "    description: firewall\n"
    )
    source.write_text(changed, encoding="utf-8")

    with pytest.raises(OSError, match="reload and retry"):
        remove_entry_from_file(entry, directory, expected_revision=revision)

    assert source.read_text(encoding="utf-8") == changed


def test_stale_snapshot_conflict_makes_no_write(tmp_path, monkeypatch):
    import config
    from config import load_config_for_write

    directory = _revision_source_dir(tmp_path)
    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)
    (directory / "00-base.yaml").write_text("patterns: []\n", encoding="utf-8")

    writes = []
    monkeypatch.setattr(config, "_atomic_write_text", lambda *a, **k: writes.append(a))

    with pytest.raises(OSError, match="reload and retry"):
        config.save_config(policy, directory, expected_revision=revision)

    assert writes == []


def test_stale_snapshot_success_preserves_comments_and_flags(tmp_path):
    from config import load_config_for_write, save_config

    directory = _revision_source_dir(tmp_path)
    overlay = directory / "99-custom.yaml"
    overlay.write_text(
        "# keep this comment\n"
        "patterns:\n"
        "  - pattern: '\\bmanual\\b'\n"
        "    description: manual\n"
        "    enabled: false\n",
        encoding="utf-8",
    )

    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    save_config(policy, directory, expected_revision=revision)

    text = overlay.read_text(encoding="utf-8")
    assert "# keep this comment" in text
    assert "enabled: false" in text
    assert "gcp" in text


def test_stale_snapshot_revision_stays_out_of_cache_and_yaml(tmp_path, monkeypatch):
    import config

    directory = _revision_source_dir(tmp_path)
    cached = {"patterns": [], "allow_patterns": [], "deny_patterns": []}
    monkeypatch.setattr(config, "_config_cache", cached)

    policy, revision = config.load_config_for_write(directory)
    _add_gcloud(policy)
    config.save_config(policy, directory, expected_revision=revision)

    assert config._config_cache is cached
    assert isinstance(revision, tuple)
    assert "revision" not in (directory / "99-custom.yaml").read_text(encoding="utf-8")


def test_stale_snapshot_crlf_source_is_not_a_false_conflict(tmp_path):
    """Newline translation must not make an unchanged CRLF source look edited."""
    from config import load_config_for_write, save_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    (directory / "00-base.yaml").write_bytes(
        b"patterns:\r\n  - pattern: '\\becho\\b'\r\n    description: echo\r\n"
    )

    policy, revision = load_config_for_write(directory)
    _add_gcloud(policy)

    save_config(policy, directory, expected_revision=revision)

    assert (directory / "99-custom.yaml").is_file()


# ---------------------------------------------------------------------------
# Optional trailing wildcard boundaries: persistence (plan 054)
# ---------------------------------------------------------------------------

_OLD_AZ_DOUBLE = r"\baz(?!/)(?:\s+.*)?"
_NEW_AZ_DOUBLE = r"\baz\b(?!/)(?:\s+.*)?"
_UNAFFECTED_GLOB = "echo hello"
_UNAFFECTED_GLOB_REGEX = r"\becho(?!/)\s+hello\b"


def _optional_boundary_dir(tmp_path: Path, sources: dict[str, str]) -> Path:
    """A config directory with one or more YAML sources written verbatim."""
    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    for name, text in sources.items():
        (directory / name).write_text(text, encoding="utf-8")
    return directory


def test_optional_boundary_glob_only_entry_regenerates(tmp_path):
    """A glob-only source picks up the repaired two-token prefix boundary."""
    from config import inspect_config

    directory = _optional_boundary_dir(
        tmp_path,
        {"00-base.yaml": "patterns:\n  - glob: 'az **'\n    description: Azure\n"},
    )

    report = inspect_config(directory)

    assert report.config["patterns"][0]["pattern"] == _NEW_AZ_DOUBLE
    assert not [d for d in report.diagnostics if d.severity == "error"]


def test_optional_boundary_stored_pattern_wins_and_reports_mismatch(tmp_path):
    """A stored pattern stays authoritative; the disagreement is a warning."""
    from config import inspect_config

    source_text = (
        "patterns:\n"
        "  - glob: 'az **'\n"
        f"    pattern: '{_OLD_AZ_DOUBLE}'\n"
        "    description: Azure pinned\n"
    )
    directory = _optional_boundary_dir(tmp_path, {"00-base.yaml": source_text})

    report = inspect_config(directory)

    assert report.config["patterns"][0]["pattern"] == _OLD_AZ_DOUBLE
    codes = [(d.severity, d.code) for d in report.diagnostics]
    assert ("warning", "glob-mismatch") in codes
    # Inspecting never rewrites the operator's file.
    assert (directory / "00-base.yaml").read_text(encoding="utf-8") == source_text


def test_optional_boundary_explicit_regex_untouched(tmp_path):
    """An explicit custom regex is neither regenerated nor flagged."""
    from config import inspect_config

    directory = _optional_boundary_dir(
        tmp_path,
        {"00-base.yaml": "patterns:\n  - pattern: '\\baz\\b'\n    description: Custom\n"},
    )

    report = inspect_config(directory)

    assert report.config["patterns"][0]["pattern"] == r"\baz\b"
    assert not [d for d in report.diagnostics if d.code == "glob-mismatch"]


def test_optional_boundary_unaffected_glob_identity_unchanged(tmp_path):
    """A glob without an optional trailing wildcard keeps its exact regex."""
    from config import inspect_config

    directory = _optional_boundary_dir(
        tmp_path,
        {"00-base.yaml": f"patterns:\n  - glob: '{_UNAFFECTED_GLOB}'\n    description: Echo\n"},
    )

    report = inspect_config(directory)

    assert report.config["patterns"][0]["pattern"] == _UNAFFECTED_GLOB_REGEX


def test_optional_boundary_unaffected_disabled_overlay_stays_disabled(tmp_path):
    """An override keyed by an unchanged regex still suppresses its source."""
    from config import inspect_config

    directory = _optional_boundary_dir(
        tmp_path,
        {
            "00-base.yaml": (f"patterns:\n  - glob: '{_UNAFFECTED_GLOB}'\n    description: Echo\n"),
            "99-custom.yaml": (
                f"patterns:\n  - glob: '{_UNAFFECTED_GLOB}'\n"
                f"    pattern: '{_UNAFFECTED_GLOB_REGEX}'\n"
                "    description: Echo\n    enabled: false\n"
            ),
        },
    )

    entries = inspect_config(directory).config["patterns"]

    assert len(entries) == 1
    assert entries[0]["enabled"] is False


def test_optional_boundary_combined_overlay_reload_is_stable(tmp_path):
    """Combined mode: the same recorded split, stable across reloads."""
    from config import inspect_config

    directory = _optional_boundary_dir(
        tmp_path,
        {
            "00-base.yaml": "patterns:\n  - glob: 'az **'\n    description: Azure\n",
            "99-custom.yaml": (
                "patterns:\n  - glob: 'az **'\n"
                f"    pattern: '{_OLD_AZ_DOUBLE}'\n"
                "    description: Azure\n    enabled: false\n"
            ),
        },
    )
    sibling = tmp_path / "custom-dangerous-patterns.yaml"
    sibling.write_text(
        "patterns:\n  - glob: 'az **'\n    description: Azure sibling\n",
        encoding="utf-8",
    )

    first = inspect_config(directory).config
    second = inspect_config(directory).config

    assert first == second
    active = [e for e in first["patterns"] if e.get("enabled", True)]
    disabled = [e for e in first["patterns"] if not e.get("enabled", True)]
    # The sibling and the base file regenerate the same identity, so they
    # collapse to one active rule; the old stored pair stays separate and
    # disabled (the recorded finding).
    assert [e["pattern"] for e in active] == [_NEW_AZ_DOUBLE]
    assert [e["pattern"] for e in disabled] == [_OLD_AZ_DOUBLE]


def test_optional_boundary_save_does_not_regenerate_stored_pair(tmp_path):
    """Toggling a stored glob/pattern pair preserves both fields verbatim."""
    from config import _load_single_yaml, load_config_for_write, save_config

    directory = _optional_boundary_dir(
        tmp_path,
        {
            "00-base.yaml": (
                "patterns:\n  - glob: 'az **'\n"
                f"    pattern: '{_OLD_AZ_DOUBLE}'\n    description: Azure pinned\n"
            ),
        },
    )
    policy, revision = load_config_for_write(directory)
    policy["patterns"][0]["enabled"] = False

    save_config(policy, directory, expected_revision=revision)

    overlay = _load_single_yaml(directory / "99-custom.yaml")
    assert overlay["patterns"][0]["pattern"] == _OLD_AZ_DOUBLE
    assert overlay["patterns"][0]["glob"] == "az **"
    assert overlay["patterns"][0]["enabled"] is False


# ---------------------------------------------------------------------------
# Plan 063: unreadable directories and normalized compilation
# ---------------------------------------------------------------------------


def _unreadable_directory(path: Path):
    """Context manager making *path* unreadable, restoring it afterwards."""
    import contextlib
    import os

    @contextlib.contextmanager
    def locked():
        path.chmod(0)
        try:
            if os.access(path, os.R_OK):
                pytest.skip("permissions are not enforced in this environment")
            yield
        finally:
            path.chmod(0o700)

    return locked()


def test_unreadable_directory_inspection_is_incomplete(tmp_path):
    """A directory that cannot be enumerated is unreadable, not empty policy."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()

    with _unreadable_directory(directory):
        report = inspect_config(directory)

    assert report.complete is False
    assert report.raw is None
    assert report.config == _empty_policy()
    assert report.revision == ()
    assert [d.code for d in report.diagnostics] == ["source-unreadable"]
    assert report.diagnostics[0].source == str(directory)


def test_unreadable_directory_keeps_integrity_baseline(monkeypatch, tmp_path):
    """An unreadable directory must never refresh the baseline with empty input."""
    from config import last_inspection_state, load_config

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    _write_source(
        directory,
        "10-source.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
    )
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(directory))
    load_config(force=True)
    assert last_inspection_state() == (True, ())

    hash_path = tmp_path / ".custom-patterns-hash"
    assert hash_path.is_file()
    baseline = hash_path.read_bytes()

    with _unreadable_directory(directory):
        result = load_config(force=True)

    assert result == _empty_policy()
    assert hash_path.read_bytes() == baseline
    complete, diagnostics = last_inspection_state()
    assert complete is False
    assert [d.code for d in diagnostics] == ["source-unreadable"]
    # A cache hit must not overwrite the state of the last real read.
    load_config()
    assert last_inspection_state()[0] is False


def test_unreadable_directory_remove_raises(tmp_path):
    """remove_entry_from_file must raise, never report 'not found', when blind."""
    from config import remove_entry_from_file

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()

    with _unreadable_directory(directory):
        with pytest.raises(OSError):
            remove_entry_from_file({"pattern": r"\becho\b"}, directory)


def test_unreadable_directory_display_does_not_raise(monkeypatch, tmp_path):
    """The path display degrades to 'unreadable' instead of a bogus count."""
    from config import get_config_path_display

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(directory))

    with _unreadable_directory(directory):
        display = get_config_path_display()

    assert str(directory) in display
    assert "unreadable" in display
    assert "files" not in display


def test_validation_normalizes_before_compiling(tmp_path):
    """A padded inline flag is compiled as stored, so it stays valid."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "10-source.yaml",
        "deny_patterns:\n  - pattern: ' (?i)echo'\n    description: Padded\n",
    )

    report = inspect_config(path)

    assert report.complete is True
    assert [e["pattern"] for e in report.config["deny_patterns"]] == ["(?i)echo"]


def test_validation_keeps_escaped_trailing_space(tmp_path):
    """A regex ending in an escaped space is not padding: keep it compilable."""
    from config import inspect_config
    from patterns import compile_block_patterns

    path = _write_source(
        tmp_path,
        "10-source.yaml",
        'patterns:\n  - pattern: "foo\\\\ "\n    description: Escaped space\n',
    )

    report = inspect_config(path)

    assert report.complete is True
    entries = report.config["patterns"]
    assert [e["pattern"] for e in entries] == ["foo\\ "]
    compiled = compile_block_patterns(entries)
    assert [rule.pattern for rule, _description in compiled] == ["foo\\ "]


def test_validation_drops_leading_padding_around_escaped_space(tmp_path):
    """Only leading padding is dropped when the trailing space is escaped."""
    from config import inspect_config

    path = _write_source(
        tmp_path,
        "10-source.yaml",
        'patterns:\n  - pattern: " foo\\\\ "\n    description: Padded\n',
    )

    report = inspect_config(path)

    assert report.complete is True
    assert [e["pattern"] for e in report.config["patterns"]] == ["foo\\ "]


def test_directory_dedup_whitespace_variant_keeps_valid_rule(tmp_path):
    """A whitespace-variant override must not leave an uncompilable survivor."""
    from config import inspect_config
    from patterns import compile_deny_patterns

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-base.yaml",
        'deny_patterns:\n  - pattern: "foo\\\\ "\n    description: Base\n',
    )
    _write_source(
        directory,
        "99-custom.yaml",
        'deny_patterns:\n  - pattern: " foo\\\\ "\n    description: Override\n',
    )

    report = inspect_config(directory)

    entries = report.config["deny_patterns"]
    assert len(entries) == 1
    # The override is the survivor and it is usable: before normalizing before
    # compilation the override replaced the valid base with ``foo\``.
    assert entries[0]["description"] == "Override"
    assert [rule.pattern for rule, _description in compile_deny_patterns(entries)]


# ---------------------------------------------------------------------------
# Plan 064: one source order for reads, writes and guard prediction
# ---------------------------------------------------------------------------


def _create_source(directory: Path, name: str) -> Path:
    """Create an empty YAML source; a name matching the sibling goes beside."""
    path = directory.parent / name if name == f"{directory.name}.yaml" else directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}\n", encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "existing, target",
    [
        ((), "00-legacy.yaml"),
        ((), "99-custom.yaml"),
        ((), "custom-dangerous-patterns.yaml"),
        (("custom-dangerous-patterns.yaml",), "10-ordinary.yaml"),
        (("30-winner.yaml",), "20-before.yaml"),
        (("30-winner.yaml",), "40-after.yaml"),
        (("00-legacy.yaml",), "00-alpha.yaml"),
        (("99-custom.yaml",), "zz-late.yaml"),
        (("00-legacy.yaml", "50-mid.yaml"), "99-custom.yaml"),
    ],
)
def test_source_order_prediction_matches_enumeration(tmp_path, existing, target):
    """A proposed target lands exactly where enumeration later finds it."""
    from config import _config_source_files, _order_config_sources

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()
    for name in existing:
        _create_source(directory, name)
    target_path = (
        directory.parent / target if target == f"{directory.name}.yaml" else directory / target
    )

    predicted = _order_config_sources(directory, [*_config_source_files(directory), target_path])

    target_path.write_text("{}\n", encoding="utf-8")
    assert predicted == _config_source_files(directory)


def test_source_order_reserved_roles_beat_filenames(tmp_path):
    """00-legacy.yaml is first and 99-custom.yaml last, whatever the names."""
    from config import _order_config_sources

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()

    ordered = _order_config_sources(
        directory,
        [
            directory / "zz-late.yaml",
            directory / "99-custom.yaml",
            directory / "00-legacy.yaml",
            directory / "10-ordinary.yaml",
            directory.parent / "custom-dangerous-patterns.yaml",
        ],
    )

    assert [source.name for source in ordered] == [
        "custom-dangerous-patterns.yaml",
        "00-legacy.yaml",
        "10-ordinary.yaml",
        "zz-late.yaml",
        "99-custom.yaml",
    ]


# ---------------------------------------------------------------------------
# Combined-review follow-ups: identity is the stored normalization
# ---------------------------------------------------------------------------


def test_identity_matches_stored_normalization():
    """Identity is exactly the text validation stores, for every fallback."""
    from config import _entry_identity, _validate_pattern

    for raw in (" (?i)echo", "foo\\ ", " *"):
        validated = _validate_pattern({"pattern": raw}, 0, "patterns")
        assert validated is not None, raw
        assert _entry_identity({"pattern": raw}) == validated["pattern"], raw


def test_identity_keeps_significant_trailing_spaces_distinct():
    """Two escaped-space rules are different rules, not one deduplicated pair."""
    from config import _entry_identity

    assert _entry_identity({"pattern": "foo\\ "}) == "foo\\ "
    assert _entry_identity({"pattern": "foo\\  "}) == "foo\\  "


def test_directory_inline_flag_override_is_kept(tmp_path):
    """The study-imac padded inline flag survives directory deduplication."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-base.yaml",
        "deny_patterns:\n  - pattern: '(?i)echo'\n    description: Base\n",
    )
    _write_source(
        directory,
        "99-custom.yaml",
        "deny_patterns:\n  - pattern: ' (?i)echo'\n    description: Override\n",
    )

    report = inspect_config(directory)

    assert report.complete is True
    assert [
        (entry["pattern"], entry["description"]) for entry in report.config["deny_patterns"]
    ] == [("(?i)echo", "Override")]


def test_directory_ordinary_file_wins_over_migration_output(tmp_path):
    """00-legacy.yaml is enumerated first, so an ordinary file overrides it."""
    from config import inspect_config

    directory = tmp_path / "custom-dangerous-patterns"
    _write_source(
        directory,
        "00-legacy.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Legacy\n",
    )
    _write_source(
        directory,
        "00-alpha.yaml",
        "patterns:\n  - pattern: '\\becho\\b'\n    description: Ordinary\n",
    )

    entries = inspect_config(directory).config["patterns"]

    assert [entry["description"] for entry in entries] == ["Ordinary"]


def test_unreadable_directory_source_revision_raises(tmp_path):
    """A blind revision check refuses rather than looking unchanged."""
    from config import _current_source_revision

    directory = tmp_path / "custom-dangerous-patterns"
    directory.mkdir()

    with _unreadable_directory(directory):
        with pytest.raises(OSError):
            _current_source_revision(directory)
