"""Integration tests for CLI commands against real config files on disk.

Tests cmd_add, cmd_remove, cmd_enable, cmd_disable, and cmd_list in
file-only, directory-only, and combined file+directory modes using real
YAML files on disk — not mocked config loading or path resolution.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import types
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SIMPLE_BLOCK_PATTERNS = [
    {
        "pattern": r"\bvultr\b",
        "description": "Vultr CLI",
        "enabled": True,
        "group": "",
        "protected": False,
    },
    {
        "pattern": r"\baws\b",
        "description": "AWS CLI",
        "enabled": True,
        "group": "cloud",
        "protected": False,
    },
]

SIMPLE_ALLOW_PATTERNS = [
    {
        "pattern": r"\bvultr\s+info\b",
        "description": "Vultr info",
        "enabled": True,
        "group": "",
        "protected": False,
    },
]

SIMPLE_DENY_PATTERNS = [
    {
        "pattern": r"\bruby\s+-e\s+.*system\b",
        "description": "Ruby exec",
        "enabled": True,
        "group": "",
        "protected": False,
    },
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_yaml(path: Path, data: dict[str, Any]) -> None:
    """Write a YAML dict to disk for testing."""
    import ruamel.yaml

    path.parent.mkdir(parents=True, exist_ok=True)
    yaml = ruamel.yaml.YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.default_flow_style = False
    with open(path, "w", encoding="utf-8") as f:
        yaml.dump(data, f)


def _read_yaml(path: Path) -> dict[str, Any]:
    """Read a YAML file from disk. Returns empty dict if missing."""
    if not path.is_file():
        return {}
    import ruamel.yaml

    yaml = ruamel.yaml.YAML(typ="safe")
    return yaml.load(path.read_text(encoding="utf-8"))


def _config(patterns=None, allow=None, deny=None) -> dict[str, Any]:
    """Build a minimal config dict with optional sections."""
    return {
        "patterns": patterns or [],
        "allow_patterns": allow or [],
        "deny_patterns": deny or [],
    }


def _sorted_revision(block_keys, deny_keys) -> str:
    """The pre-071 revision formula: block keys sorted like the key set."""
    canonical = [f"block:{key}" for key in sorted(block_keys)]
    canonical.extend(f"deny:{key}" for key in sorted(deny_keys))
    digest = hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()[:12]
    return f"policy:{digest}"


def _pattern_descriptions(
    entries: Sequence[dict[str, Any]],
) -> set[str]:
    """Extract description set from a list of pattern entries."""
    return {e.get("description", "") for e in entries}


def _listed_indices(output: str) -> list[int]:
    """Extract the displayed rule indices from list output, in order."""
    return [int(m.group(1)) for m in re.finditer(r"^\s*\[(\d+)\]", output, re.MULTILINE)]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def cli_module(monkeypatch):
    """Import cli.py under the hermes_plugins package namespace."""
    plugin_dir = Path(__file__).resolve().parent.parent

    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

    for name in ("config", "patterns", "activation"):
        spec = importlib.util.spec_from_file_location(
            f"hermes_plugins.{name}",
            plugin_dir / f"{name}.py",
        )
        mod = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, f"hermes_plugins.{name}", mod)
        spec.loader.exec_module(mod)

    spec = importlib.util.spec_from_file_location(
        "hermes_plugins.cli",
        plugin_dir / "cli.py",
    )
    cli_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "hermes_plugins.cli", cli_mod)
    spec.loader.exec_module(cli_mod)

    return cli_mod


@pytest.fixture
def hermes_home(monkeypatch, tmp_path) -> Path:
    """Point hermes_constants.get_hermes_home() to a tmp_path/.hermes."""
    home = tmp_path / ".hermes"
    home.mkdir()
    assert home.resolve().is_relative_to(tmp_path.resolve())
    mock = types.ModuleType("hermes_constants")
    mock.get_hermes_home = lambda: home
    monkeypatch.setitem(sys.modules, "hermes_constants", mock)
    return home


# ---------------------------------------------------------------------------
# Directory-only mode
# ---------------------------------------------------------------------------


class TestDirMode:
    """Test CLI commands against a directory-mode config (custom-dangerous-patterns/)."""

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    @staticmethod
    def source_file(hermes_home: Path, name: str = "00-test.yaml") -> Path:
        return TestDirMode.dir_path(hermes_home) / name

    @staticmethod
    def cli_file(hermes_home: Path) -> Path:
        return TestDirMode.dir_path(hermes_home) / "99-custom.yaml"

    @staticmethod
    def yaml_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns.yaml"

    def setup_dir(self, hermes_home: Path, config: dict[str, Any]) -> None:
        """Create a source file in the .d/ directory."""
        d = self.dir_path(hermes_home)
        d.mkdir(parents=True, exist_ok=True)
        _write_yaml(self.source_file(hermes_home), config)

    # --- add ---

    def test_add_writes_delta_to_99_custom(self, cli_module, hermes_home):
        """Adding a pattern in dir mode writes to 99-custom.yaml, not the source."""
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=r"\bgcloud\b",
            description="GCP CLI",
        )
        assert exit_code == 0

        # Source file unchanged
        src = _read_yaml(self.source_file(hermes_home))
        assert len(src.get("patterns", [])) == 2
        assert "GCP CLI" not in _pattern_descriptions(src["patterns"])

        # 99-custom.yaml has the delta (only the new pattern)
        cli = _read_yaml(self.cli_file(hermes_home))
        assert "patterns" in cli
        assert "GCP CLI" in _pattern_descriptions(cli["patterns"])
        assert "Vultr CLI" not in _pattern_descriptions(cli["patterns"])

    def test_add_deny_in_dir_mode(self, cli_module, hermes_home):
        """Adding a deny pattern in dir mode writes to 99-custom.yaml."""
        self.setup_dir(hermes_home, _config())

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny",
            pattern=r"\bdanger\b",
            description="Danger",
        )
        assert exit_code == 0

        cli = _read_yaml(self.cli_file(hermes_home))
        assert len(cli.get("deny_patterns", [])) == 1

    # --- remove ---

    def test_remove_writes_disabled_to_99_custom(self, cli_module, hermes_home):
        """Removing a pattern in dir mode writes it as disabled, not deleted."""
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_remove(target="1", force=True)
        assert exit_code == 0

        # 99-custom.yaml has the removed pattern as disabled
        cli = _read_yaml(self.cli_file(hermes_home))
        assert "patterns" in cli
        assert len(cli["patterns"]) == 1
        assert cli["patterns"][0]["description"] == "Vultr CLI"
        assert cli["patterns"][0].get("enabled") is False

        # Source file unchanged (Vultr still there)
        src = _read_yaml(self.source_file(hermes_home))
        assert len(src.get("patterns", [])) == 2

    # --- enable / disable ---

    def test_disable_writes_to_99_custom(self, cli_module, hermes_home):
        """Disabling a pattern in dir mode writes delta to 99-custom.yaml."""
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_disable(target="1")
        assert exit_code == 0

        cli = _read_yaml(self.cli_file(hermes_home))
        assert "patterns" in cli
        assert cli["patterns"][0]["description"] == "Vultr CLI"
        assert cli["patterns"][0].get("enabled") is False

    def test_enable_writes_to_99_custom(self, cli_module, hermes_home):
        """Enabling a disabled pattern in dir mode writes delta."""
        disabled = [dict(SIMPLE_BLOCK_PATTERNS[0], enabled=False)]
        self.setup_dir(hermes_home, _config(disabled))

        output, exit_code = cli_module.cmd_enable(target="1")
        assert exit_code == 0

        # enabled: True is omitted from YAML (it's the default),
        # so absent means enabled
        cli = _read_yaml(self.cli_file(hermes_home))
        assert "patterns" in cli
        assert cli["patterns"][0].get("enabled", True) is True

    # --- list ---

    def test_list_from_dir(self, cli_module, hermes_home):
        """List reads merged config from directory."""
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS, SIMPLE_ALLOW_PATTERNS))

        output, exit_code = cli_module.cmd_list()
        assert exit_code == 0
        assert "BLOCK patterns" in output
        assert "ALLOW patterns" in output
        assert "Vultr CLI" in output
        assert "Vultr info" in output

    # --- 99-custom.yaml persistence ---

    def test_multiple_adds_accumulate(self, cli_module, hermes_home):
        """Multiple add operations accumulate entries in 99-custom.yaml."""
        self.setup_dir(hermes_home, _config())

        cli_module.cmd_add(pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI")
        cli_module.cmd_add(pattern_type="block", pattern=r"\bazure\b", description="Azure CLI")

        cli = _read_yaml(self.cli_file(hermes_home))
        assert len(cli.get("patterns", [])) == 2
        descs = _pattern_descriptions(cli["patterns"])
        assert "GCP CLI" in descs
        assert "Azure CLI" in descs

    def test_remove_then_add_preserves_other_entries(self, cli_module, hermes_home):
        """Removing one pattern then adding another preserves both entries in 99-custom."""
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))

        # Remove Vultr -> writes disabled entry to 99-custom
        cli_module.cmd_remove(target="1", force=True)
        # Add new pattern -> writes new entry alongside existing disabled
        cli_module.cmd_add(
            pattern_type="block",
            pattern=r"\bgcloud\b",
            description="GCP CLI",
        )

        cli = _read_yaml(self.cli_file(hermes_home))
        assert len(cli.get("patterns", [])) == 2
        vultr = [e for e in cli["patterns"] if "Vultr" in e.get("description", "")]
        gcp = [e for e in cli["patterns"] if "GCP" in e.get("description", "")]
        assert len(vultr) == 1
        assert vultr[0].get("enabled") is False
        assert len(gcp) == 1
        # enabled: True is omitted from YAML (default), so absent means enabled
        assert gcp[0].get("enabled", True) is True

    def test_manually_removed_pattern_stays_removed_after_add(
        self,
        cli_module,
        hermes_home,
    ):
        """Pattern manually removed from source file stays removed after a CLI add.

        This is the regression test for the bug where patterns manually
        removed from source files were re-added by the next CLI operation.
        """
        # Setup: source has pattern X, 99-custom has pattern X as disabled (from a prev removal)
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))

        # Simulate: user adds a pattern via CLI (creates 99-custom)
        cli_module.cmd_add(pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI")

        # Simulate: user manually removes pattern from source
        _write_yaml(
            self.source_file(hermes_home),
            _config([SIMPLE_BLOCK_PATTERNS[1]]),  # only AWS, Vultr removed
        )

        # Now user does another CLI operation: a SUPPORTED block/deny addition.
        # The old second action was a refused allow add, which wrote nothing --
        # so "Vultr not re-added" held even if the regression returned. Deny is
        # supported, and its persistence is asserted below before the absence.
        output, exit_code = cli_module.cmd_add(
            pattern_type="deny",
            pattern=r"\bazure\b",
            description="Azure CLI",
        )
        assert exit_code == 0, output

        cli = _read_yaml(self.cli_file(hermes_home))
        deny_descs = _pattern_descriptions(cli.get("deny_patterns", []))
        assert "Azure CLI" in deny_descs, "the supported second write did not persist"
        # Vultr should NOT have been re-added to 99-custom
        descs = _pattern_descriptions(cli.get("patterns", []))
        assert "Vultr CLI" not in descs, (
            "Vultr was re-added to 99-custom after being manually removed from source"
        )


# ---------------------------------------------------------------------------
# Init destination (047): real directories, reload through the normal resolver
# ---------------------------------------------------------------------------


class TestInitDestination:
    """cmd_init writes where the resolver points, and nowhere else."""

    @staticmethod
    def config_module():
        return sys.modules["hermes_plugins.config"]

    @staticmethod
    def assert_starter_policy(config: dict[str, Any]) -> None:
        """The starter policy is present, disabled, and has no allow entries."""
        assert [e["description"] for e in config["patterns"]] == ["[TEST] Block any echo command"]
        assert [e["description"] for e in config["deny_patterns"]] == ["[TEST] Deny echo deny"]
        assert config["allow_patterns"] == []
        for section in ("patterns", "deny_patterns"):
            assert all(e.get("enabled") is False for e in config[section])

    def test_init_destination_reload_from_default_directory(self, cli_module, hermes_home):
        """Success is verifiable by an ordinary fresh load."""
        output, exit_code = cli_module.cmd_init()
        assert exit_code == 0, output

        config = self.config_module().load_config(force=True, integrity_check=False)
        self.assert_starter_policy(config)

    def test_init_destination_custom_directory_reload(
        self, cli_module, hermes_home, monkeypatch, tmp_path
    ):
        """A custom directory override is honored and reloaded exactly."""
        custom = tmp_path / "team-policy"
        monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(custom))

        output, exit_code = cli_module.cmd_init()
        assert exit_code == 0, output
        assert (custom / "00-test.yaml").is_file()
        assert not (hermes_home / "custom-dangerous-patterns").exists()

        config = self.config_module().load_config(force=True, integrity_check=False)
        self.assert_starter_policy(config)

    def test_init_destination_migrates_combined_sibling(self, cli_module, hermes_home):
        """Combined mode migrates the sibling, then init writes the directory."""
        sibling = hermes_home / "custom-dangerous-patterns.yaml"
        _write_yaml(sibling, _config([SIMPLE_BLOCK_PATTERNS[0]]))
        before = sibling.read_text(encoding="utf-8")
        (hermes_home / "custom-dangerous-patterns").mkdir()

        output, exit_code = cli_module.cmd_init(force=True)
        assert exit_code == 0, output
        assert not sibling.exists()
        backups = list(hermes_home.glob("custom-dangerous-patterns.yaml.migrated*"))
        assert len(backups) == 1
        assert backups[0].read_text(encoding="utf-8") == before

        config = self.config_module().load_config(force=True, integrity_check=False)
        descriptions = _pattern_descriptions(config["patterns"])
        assert "Vultr CLI" in descriptions
        assert "[TEST] Block any echo command" in descriptions

    def test_init_destination_migrates_existing_file_with_force(
        self, cli_module, monkeypatch, tmp_path
    ):
        """A file destination is migrated; its bytes survive in the backup."""
        config_path = tmp_path / "policy.yaml"
        config_path.write_text("patterns: []\n", encoding="utf-8")
        before = config_path.read_bytes()
        monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(config_path))

        output, exit_code = cli_module.cmd_init(force=True)
        assert exit_code == 0, output
        assert not config_path.exists()
        assert (tmp_path / "policy.yaml.migrated").read_bytes() == before
        assert (tmp_path / "policy" / "00-legacy.yaml").is_file()


# ---------------------------------------------------------------------------
# Directory-only model (plan 060)
# ---------------------------------------------------------------------------


class TestDirectoryOnlyModel:
    """The directory is the only supported model; a legacy file is a fallback."""

    def test_legacy_migration_combined_fallback_reads_both(self, cli_module, hermes_home):
        """A failed migration still reads the sibling plus the directory."""
        directory = hermes_home / "custom-dangerous-patterns"
        directory.mkdir()
        # No migration marker: migration must refuse this reserved target.
        (directory / "00-legacy.yaml").write_text("patterns: []\n", encoding="utf-8")
        sibling = hermes_home / "custom-dangerous-patterns.yaml"
        _write_yaml(sibling, _config([SIMPLE_BLOCK_PATTERNS[0]]))

        config = sys.modules["hermes_plugins.config"].load_config(force=True, integrity_check=False)

        assert "Vultr CLI" in _pattern_descriptions(config["patterns"])

    def test_legacy_migration_info_reports_directory(self, cli_module, hermes_home):
        """info describes a directory, not a single-file mode."""
        directory = hermes_home / "custom-dangerous-patterns"
        directory.mkdir()
        (directory / "10-source.yaml").write_text(
            "patterns:\n  - pattern: '\\becho\\b'\n    description: Echo\n",
            encoding="utf-8",
        )

        output, exit_code = cli_module.cmd_info()

        assert exit_code == 0, output
        assert "legacy single-file fallback" not in output
        assert str(directory) in output


# ---------------------------------------------------------------------------
# Error handling & edge cases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Test error handling and edge cases across all modes."""

    def test_add_requires_type_pattern_description(self, cli_module, hermes_home):
        """Non-interactive add requires --type, --pattern, --description."""
        output, exit_code = cli_module.cmd_add(pattern="test", description="Test")
        assert exit_code == 1
        assert "required" in output

    def test_remove_no_config(self, cli_module, hermes_home):
        """Remove with no config shows init suggestion."""
        output, exit_code = cli_module.cmd_remove(target="1")
        assert exit_code == 1
        assert "No config found" in output

    def test_enable_no_config(self, cli_module, hermes_home):
        """Enable with no config shows init suggestion."""
        output, exit_code = cli_module.cmd_enable(target="1")
        assert exit_code == 1
        assert "No config found" in output

    def test_add_invalid_regex(self, cli_module, hermes_home):
        """Adding a pattern with invalid regex returns error."""
        yaml_path = hermes_home / "custom-dangerous-patterns.yaml"
        _write_yaml(yaml_path, _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern="[invalid",
            description="Bad regex",
        )
        assert exit_code == 1
        assert "invalid" in output.lower()


# ---------------------------------------------------------------------------
# Strict validation report (plan 014)
# ---------------------------------------------------------------------------


def test_validate_report_bad_directory_member_beside_good_file(cli_module, hermes_home):
    """A bad directory member fails validation while the good file survives."""
    directory = hermes_home / "custom-dangerous-patterns"
    good = directory / "00-good.yaml"
    _write_yaml(good, _config([SIMPLE_BLOCK_PATTERNS[0]]))
    bad = directory / "10-bad.yaml"
    bad.write_text("patterns: not-a-list\n", encoding="utf-8")

    output, exit_code = cli_module.cmd_validate(path=str(directory))

    assert exit_code == 1
    assert "section-invalid" in output
    assert str(bad) in output
    assert "Survivors: 1 block" in output
    assert "Result: VALID" not in output


def test_validate_report_invalid_overridden_source_entry(cli_module, hermes_home):
    """An error in an overridden source still fails strict validation."""
    directory = hermes_home / "custom-dangerous-patterns"
    bad = directory / "00-bad.yaml"
    _write_yaml(
        bad,
        _config([{"pattern": r"\becho\b", "description": "overridden", "enabled": 1}]),
    )
    _write_yaml(
        directory / "99-custom.yaml",
        _config([{"pattern": r"\becho\b", "description": "overridden", "enabled": False}]),
    )

    output, exit_code = cli_module.cmd_validate(path=str(directory))

    assert exit_code == 1
    assert "field-invalid" in output
    assert str(bad) in output
    assert "Result: VALID" not in output

    # The later source still wins in the tolerant runtime view.
    from config import inspect_config

    report = inspect_config(directory)
    assert [entry["enabled"] for entry in report.config["patterns"]] == [False]


# ---------------------------------------------------------------------------
# Normalized rule identity (plan 015)
# ---------------------------------------------------------------------------

_SERIALIZED_FIELDS = {
    "description",
    "enabled",
    "protected",
    "group",
    "glob",
    "pattern",
    "examples",
}


@pytest.mark.parametrize("section", ["patterns", "allow_patterns", "deny_patterns"])
def test_identity_roundtrip_glob_only_toggle_cycle(
    cli_module,
    hermes_home,
    section,
):
    """Glob-only source: disable, remove and enable reload as one entry."""
    from config import inspect_config

    directory = hermes_home / "custom-dangerous-patterns"
    source = directory / "00-source.yaml"
    _write_yaml(source, {section: [{"glob": "echo *", "description": "glob echo"}]})
    source_bytes = source.read_bytes()

    output, exit_code = cli_module.cmd_disable(target="1")
    assert exit_code == 0, output
    entries = inspect_config(directory).config[section]
    assert len(entries) == 1
    assert entries[0]["enabled"] is False
    assert entries[0]["glob"] == "echo *"

    output, exit_code = cli_module.cmd_remove(target="1", force=True)
    assert exit_code == 0, output
    entries = inspect_config(directory).config[section]
    assert len(entries) == 1
    assert entries[0]["enabled"] is False

    output, exit_code = cli_module.cmd_enable(target="1")
    assert exit_code == 0, output
    entries = inspect_config(directory).config[section]
    assert len(entries) == 1
    assert entries[0].get("enabled", True) is True

    # Directory remove is an enabled:false override; the source is untouched.
    assert source.read_bytes() == source_bytes


@pytest.mark.parametrize("section", ["patterns", "allow_patterns", "deny_patterns"])
def test_identity_roundtrip_glob_only_cli_entry_survives_repeated_saves(
    cli_module,
    hermes_home,
    section,
):
    """Legacy glob-only 99-custom entries persist through unrelated writes."""
    directory = hermes_home / "custom-dangerous-patterns"
    _write_yaml(
        directory / "00-source.yaml",
        _config([{"pattern": r"\bvultr\b", "description": "Vultr CLI"}]),
    )
    cli_file = directory / "99-custom.yaml"
    _write_yaml(cli_file, {section: [{"glob": "echo *", "description": "legacy glob"}]})

    output, exit_code = cli_module.cmd_disable(target="1")
    assert exit_code == 0, output

    saved = _read_yaml(cli_file)
    legacy = [e for e in saved[section] if e.get("description") == "legacy glob"]
    assert len(legacy) == 1, "legacy glob entry duplicated or lost"
    assert legacy[0]["glob"] == "echo *"
    assert legacy[0]["pattern"]  # normalized with the generated regex
    assert set(legacy[0]) <= _SERIALIZED_FIELDS
    # The unrelated toggle wrote exactly one delta entry.
    expected_count = 2 if section == "patterns" else 1
    assert len(saved[section]) == expected_count

    output, exit_code = cli_module.cmd_enable(target="1")
    assert exit_code == 0, output

    saved_again = _read_yaml(cli_file)
    legacy_again = [e for e in saved_again[section] if e.get("description") == "legacy glob"]
    assert len(legacy_again) == 1, "repeated save duplicated the entry"
    assert set(legacy_again[0]) <= _SERIALIZED_FIELDS


# ---------------------------------------------------------------------------
# Global rule indices (plan 016)
# ---------------------------------------------------------------------------


class TestGlobalRuleIndices:
    """Displayed indices must identify the same entries mutation targets use."""

    @staticmethod
    def yaml_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns" / "00-source.yaml"

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    @staticmethod
    def _effective(hermes_home: Path) -> dict[str, Any]:
        config_module = sys.modules["hermes_plugins.config"]
        return config_module.inspect_config(hermes_home / "custom-dangerous-patterns").config

    def _full_config(self) -> dict[str, Any]:
        return _config(
            [SIMPLE_BLOCK_PATTERNS[0], dict(SIMPLE_BLOCK_PATTERNS[1], group="cloud")],
            SIMPLE_ALLOW_PATTERNS,
            SIMPLE_DENY_PATTERNS,
        )

    def test_global_index_filtered_list_matches_real_remove(self, cli_module, hermes_home):
        """The index shown under a filter removes exactly that entry."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._full_config())

        listing, _ = cli_module.cmd_list(group="cloud")
        assert _listed_indices(listing) == [2]

        output, exit_code = cli_module.cmd_remove(target="2", force=True)
        assert exit_code == 0, output

        data = self._effective(hermes_home)
        by_desc = {e["description"]: e for e in data["patterns"]}
        # Directory removal writes a disabled override, never a source edit.
        assert by_desc["AWS CLI"].get("enabled") is False
        assert by_desc["Vultr CLI"].get("enabled", True) is True
        assert len(data["allow_patterns"]) == 1
        assert len(data["deny_patterns"]) == 1

    def test_global_index_filtered_list_matches_real_toggle(self, cli_module, hermes_home):
        """The index shown under --disabled toggles exactly that entry."""
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [SIMPLE_BLOCK_PATTERNS[0], dict(SIMPLE_BLOCK_PATTERNS[1], enabled=False)],
                [dict(SIMPLE_ALLOW_PATTERNS[0], enabled=False)],
            ),
        )

        listing, _ = cli_module.cmd_list(disabled=True)
        assert _listed_indices(listing) == [2, 3]

        output, exit_code = cli_module.cmd_enable(target="3")
        assert exit_code == 0, output

        data = self._effective(hermes_home)
        assert data["allow_patterns"][0].get("enabled", True) is True
        # The other disabled entry was not touched.
        assert data["patterns"][1].get("enabled") is False

    def test_global_index_type_filter_matches_dry_run_remove(self, cli_module, hermes_home):
        """A type-filtered index selects the same entry in a dry-run remove."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._full_config())
        before = path.read_text(encoding="utf-8")

        listing, _ = cli_module.cmd_list(pattern_type="deny")
        assert _listed_indices(listing) == [4]

        output, exit_code = cli_module.cmd_remove(target="4", dry_run=True)
        assert exit_code == 0, output
        assert "[4]" in output
        assert "Ruby exec" in output
        assert path.read_text(encoding="utf-8") == before

    def test_global_index_filtered_list_matches_dry_run_toggle(self, cli_module, hermes_home):
        """A type-filtered index selects the same entry in a dry-run toggle."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._full_config())
        before = path.read_text(encoding="utf-8")

        listing, _ = cli_module.cmd_list(pattern_type="allow")
        assert _listed_indices(listing) == [3]

        output, exit_code = cli_module.cmd_disable(target="3", dry_run=True)
        assert exit_code == 0, output
        assert "[3]" in output
        assert "Vultr info" in output
        assert path.read_text(encoding="utf-8") == before

    def test_global_index_gaps_between_sections(self, cli_module, hermes_home):
        """An empty middle section leaves a visible gap in the numbering."""
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(SIMPLE_BLOCK_PATTERNS, [], SIMPLE_DENY_PATTERNS),
        )

        listing, _ = cli_module.cmd_list()
        assert _listed_indices(listing) == [1, 2, 3]

    def test_global_index_add_reports_effective_index_file_mode(self, cli_module, hermes_home):
        """A file-mode addition reports the index a later list actually shows."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, _config(SIMPLE_BLOCK_PATTERNS, SIMPLE_ALLOW_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny",
            pattern=r"\bdanger\b",
            description="Danger command",
        )
        assert exit_code == 0, output
        assert "Index: [4]" in output

        listing, _ = cli_module.cmd_list()
        assert _listed_indices(listing) == [1, 2, 3, 4]
        assert any("[4]" in line and "Danger command" in line for line in listing.splitlines())

    def test_global_index_add_reports_effective_index_dir_mode(self, cli_module, hermes_home):
        """A directory-mode addition reports the merged effective index."""
        directory = self.dir_path(hermes_home)
        _write_yaml(directory / "00-source.yaml", _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny",
            pattern=r"\bdanger\b",
            description="Danger command",
        )
        assert exit_code == 0, output
        assert "Index: [3]" in output

        listing, _ = cli_module.cmd_list()
        assert _listed_indices(listing) == [1, 2, 3]

    def test_global_index_add_target_reports_effective_index(self, cli_module, hermes_home):
        """--target additions also report the reloaded effective index."""
        directory = self.dir_path(hermes_home)
        _write_yaml(directory / "00-source.yaml", _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=r"\bgcloud\b",
            description="GCP CLI",
            target_file="50-extra.yaml",
        )
        assert exit_code == 0, output
        assert "Index: [3]" in output

        listing, _ = cli_module.cmd_list()
        assert _listed_indices(listing) == [1, 2, 3]

    def test_global_index_add_shadowed_override_reports_unavailable(self, cli_module, hermes_home):
        """An addition a later source overrides is reported as shadowed, not indexed."""
        directory = self.dir_path(hermes_home)
        _write_yaml(directory / "00-source.yaml", _config([SIMPLE_BLOCK_PATTERNS[0]]))

        # Remove writes an enabled:false override for the same identity to
        # 99-custom.yaml, which loads last.
        output, exit_code = cli_module.cmd_remove(target="1", force=True)
        assert exit_code == 0, output
        cli_before = (directory / "99-custom.yaml").read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=SIMPLE_BLOCK_PATTERNS[0]["pattern"],
            description=SIMPLE_BLOCK_PATTERNS[0]["description"],
            target_file="50-extra.yaml",
        )
        assert exit_code == 0, output
        assert "Index: unavailable" in output
        assert "shadow" in output.lower()
        assert "Index: [" not in output

        # The write succeeded, and no second write touched the override.
        assert len(_read_yaml(directory / "50-extra.yaml")["patterns"]) == 1
        assert (directory / "99-custom.yaml").read_text(encoding="utf-8") == cli_before

    def test_global_index_allow_add_refused_without_index(self, cli_module, hermes_home):
        """Retired allow additions are refused; no index is ever claimed."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, _config(SIMPLE_BLOCK_PATTERNS))
        before = path.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_add(
            pattern_type="allow",
            pattern=r"\bvultr\s+info\b",
            description="Vultr info",
        )
        assert exit_code == 1
        assert "refusing to add an allow pattern" in output.lower()
        assert "Index:" not in output
        assert path.read_text(encoding="utf-8") == before


# ---------------------------------------------------------------------------
# Group toggles (plan 022)
# ---------------------------------------------------------------------------


class TestGroupToggles:
    """Group toggles change exactly the members whose state changes."""

    @staticmethod
    def yaml_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns" / "00-source.yaml"

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    @staticmethod
    def _effective(hermes_home: Path) -> dict[str, Any]:
        config_module = sys.modules["hermes_plugins.config"]
        return config_module.inspect_config(hermes_home / "custom-dangerous-patterns").config

    @staticmethod
    def _group_config() -> dict[str, Any]:
        return _config(
            [
                {"pattern": r"\bone\b", "description": "One", "group": "ops"},
                {
                    "pattern": r"\btwo\b",
                    "description": "Two",
                    "group": "ops",
                    "enabled": False,
                },
                {"pattern": r"\bthree\b", "description": "Three", "group": "other"},
            ]
        )

    def test_group_toggle_enable_changes_only_disabled_members(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._group_config())

        output, exit_code = cli_module.cmd_enable(group="ops")
        assert exit_code == 0, output
        assert "Enabled 1 pattern(s)" in output
        assert "Already enabled: 1 pattern(s)" in output

        data = self._effective(hermes_home)
        by_desc = {e["description"]: e for e in data["patterns"]}
        assert by_desc["One"].get("enabled", True) is True
        assert by_desc["Two"].get("enabled", True) is True
        assert by_desc["Three"].get("enabled", True) is True

    def test_group_toggle_disable_changes_only_enabled_members(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._group_config())

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 0, output
        assert "Disabled 1 pattern(s)" in output
        assert "Already disabled: 1 pattern(s)" in output

        data = self._effective(hermes_home)
        by_desc = {e["description"]: e for e in data["patterns"]}
        assert by_desc["One"].get("enabled") is False
        assert by_desc["Two"].get("enabled") is False
        # Outside the group: untouched and still enabled.
        assert by_desc["Three"].get("enabled", True) is True

    def test_group_toggle_all_already_enabled_is_noop_without_write(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config([{"pattern": r"\bone\b", "description": "One", "group": "ops"}]),
        )
        before = path.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_enable(group="ops")
        assert exit_code == 0
        assert "already enabled" in output.lower()
        assert path.read_text(encoding="utf-8") == before

    def test_group_toggle_all_already_disabled_is_noop_without_write(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [
                    {
                        "pattern": r"\bone\b",
                        "description": "One",
                        "group": "ops",
                        "enabled": False,
                    }
                ]
            ),
        )
        before = path.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 0
        assert "already disabled" in output.lower()
        assert path.read_text(encoding="utf-8") == before

    def test_group_toggle_dry_run_matches_real_change_set(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._group_config())
        before = path.read_text(encoding="utf-8")

        preview, exit_code = cli_module.cmd_disable(group="ops", dry_run=True)
        assert exit_code == 0, preview
        assert path.read_text(encoding="utf-8") == before
        # Exactly the changing row, with its current status glyph and group.
        assert _listed_indices(preview) == [1]
        preview_row = next(line for line in preview.splitlines() if "[1]" in line)
        assert "✓" in preview_row
        assert "group: ops" in preview_row
        assert "[2]" not in preview

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 0, output
        assert _listed_indices(preview) == _listed_indices(output) == [1]

    def test_group_toggle_all_changeable_changes_every_member(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [
                    {
                        "pattern": r"\bone\b",
                        "description": "One",
                        "group": "ops",
                        "enabled": False,
                    },
                    {
                        "pattern": r"\btwo\b",
                        "description": "Two",
                        "group": "ops",
                        "enabled": False,
                    },
                ]
            ),
        )

        output, exit_code = cli_module.cmd_enable(group="ops")
        assert exit_code == 0, output
        assert "Enabled 2 pattern(s)" in output
        assert "Already enabled" not in output
        assert all(e.get("enabled", True) for e in self._effective(hermes_home)["patterns"])

    def test_group_toggle_protected_changing_member_rejects_atomically(
        self, cli_module, hermes_home
    ):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [
                    {
                        "pattern": r"\bone\b",
                        "description": "One",
                        "group": "ops",
                        "protected": True,
                    },
                    {"pattern": r"\btwo\b", "description": "Two", "group": "ops"},
                ]
            ),
        )
        before = path.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 1
        assert "protected" in output.lower()
        assert path.read_text(encoding="utf-8") == before

    def test_group_toggle_protected_changing_member_rejects_dry_run(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [
                    {
                        "pattern": r"\bone\b",
                        "description": "One",
                        "group": "ops",
                        "protected": True,
                    },
                    {"pattern": r"\btwo\b", "description": "Two", "group": "ops"},
                ]
            ),
        )
        before = path.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_disable(group="ops", dry_run=True)
        assert exit_code == 1
        assert "protected" in output.lower()
        assert "Would disable" not in output
        assert path.read_text(encoding="utf-8") == before

    def test_group_toggle_protected_already_state_member_permits_others(
        self, cli_module, hermes_home
    ):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [
                    {
                        "pattern": r"\bone\b",
                        "description": "One",
                        "group": "ops",
                        "protected": True,
                        "enabled": False,
                    },
                    {"pattern": r"\btwo\b", "description": "Two", "group": "ops"},
                ]
            ),
        )

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 0, output
        assert "Disabled 1 pattern(s)" in output

        by_desc = {e["description"]: e for e in self._effective(hermes_home)["patterns"]}
        assert by_desc["One"].get("enabled") is False
        assert by_desc["Two"].get("enabled") is False

    def test_group_toggle_cross_section_changes_only_intended(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(
            path,
            _config(
                [
                    {"pattern": r"\bone\b", "description": "One", "group": "ops"},
                    {"pattern": r"\bkeep\b", "description": "Keep", "group": "other"},
                ],
                deny=[
                    {
                        "pattern": r"\btwo\b",
                        "description": "Two",
                        "group": "ops",
                        "enabled": False,
                    }
                ],
            ),
        )

        output, exit_code = cli_module.cmd_enable(group="ops")
        assert exit_code == 0, output
        # Block One is already enabled; only deny Two changes, at global index 3.
        assert _listed_indices(output) == [3]

        data = self._effective(hermes_home)
        by_desc = {
            e["description"]: e
            for section in ("patterns", "deny_patterns")
            for e in data.get(section, [])
        }
        assert by_desc["One"].get("enabled", True) is True
        assert by_desc["Two"].get("enabled", True) is True
        assert by_desc["Keep"].get("enabled", True) is True

    def test_group_toggle_repeated_invocation_is_idempotent(self, cli_module, hermes_home):
        path = self.yaml_path(hermes_home)
        _write_yaml(path, self._group_config())

        cli_module.cmd_disable(group="ops")
        after_first = path.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 0
        assert "already disabled" in output.lower()
        assert path.read_text(encoding="utf-8") == after_first

    def test_group_toggle_empty_group_reports_nothing_found(self, cli_module, hermes_home):
        _write_yaml(self.yaml_path(hermes_home), self._group_config())

        output, exit_code = cli_module.cmd_enable(group="missing")
        assert exit_code == 1
        assert "No patterns found in group" in output

    def test_group_toggle_directory_mode_writes_only_changed_delta(self, cli_module, hermes_home):
        directory = self.dir_path(hermes_home)
        source = directory / "00-source.yaml"
        _write_yaml(source, self._group_config())
        before = source.read_text(encoding="utf-8")

        output, exit_code = cli_module.cmd_disable(group="ops")
        assert exit_code == 0, output

        assert source.read_text(encoding="utf-8") == before
        delta = _read_yaml(directory / "99-custom.yaml")
        assert len(delta["patterns"]) == 1
        assert delta["patterns"][0]["description"] == "One"
        assert delta["patterns"][0]["enabled"] is False


# ---------------------------------------------------------------------------
# Stale configuration snapshots (plan 056)
# ---------------------------------------------------------------------------
#
# Plan 056 was written before plan 060 made the config directory the only
# writable model. Single-file mode is now a read-only fallback, so the write
# paths covered here are directory mode and combined mode (directory plus its
# sibling .yaml file). The interleaving is forced through the confirmation
# prompt: a second writer edits a source while the first waits on input.


def _append_independent_rule(path: Path, description: str = "Second rule") -> None:
    """Simulate a second writer adding a rule to *path* between load and save."""
    data = _read_yaml(path)
    data.setdefault("patterns", []).append(
        {
            "pattern": r"\bsecond\b",
            "description": description,
            "enabled": True,
            "group": "",
            "protected": False,
        }
    )
    _write_yaml(path, data)


def _input_with_edit(monkeypatch, answers, edit_at, edit) -> None:
    """Feed *answers* to input(), running *edit* once before answer *edit_at*."""
    state = {"calls": 0}

    def fake_input(prompt=""):
        index = state["calls"]
        state["calls"] += 1
        if index == edit_at:
            edit()
        return answers[index]

    monkeypatch.setattr("builtins.input", fake_input)


class TestStaleSnapshot:
    """A CLI mutation must never erase an edit made while it waited on input."""

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    def setup_dir(self, hermes_home: Path, config: dict[str, Any]) -> Path:
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True, exist_ok=True)
        source = directory / "00-test.yaml"
        _write_yaml(source, config)
        return source

    def test_stale_snapshot_toggle_interactive_rejects_edit_during_confirmation(
        self, cli_module, hermes_home, monkeypatch
    ):
        source = self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))
        _input_with_edit(
            monkeypatch,
            ["1", "y"],
            edit_at=1,
            edit=lambda: _append_independent_rule(source),
        )

        output, exit_code = cli_module.cmd_disable()

        assert exit_code == 1
        assert "reload and retry" in output
        assert "Second rule" in _pattern_descriptions(_read_yaml(source)["patterns"])
        assert not (self.dir_path(hermes_home) / "99-custom.yaml").exists()

    def test_stale_snapshot_remove_interactive_rejects_edit_during_confirmation(
        self, cli_module, hermes_home, monkeypatch
    ):
        source = self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))
        _input_with_edit(
            monkeypatch,
            ["1", "y"],
            edit_at=1,
            edit=lambda: _append_independent_rule(source),
        )

        output, exit_code = cli_module.cmd_remove()

        assert exit_code == 1
        assert "reload and retry" in output
        assert "Second rule" in _pattern_descriptions(_read_yaml(source)["patterns"])
        assert not (self.dir_path(hermes_home) / "99-custom.yaml").exists()

    def test_stale_snapshot_remove_by_target_rejects_edit_during_confirmation(
        self, cli_module, hermes_home, monkeypatch
    ):
        source = self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))
        _input_with_edit(
            monkeypatch,
            ["y"],
            edit_at=0,
            edit=lambda: _append_independent_rule(source),
        )

        output, exit_code = cli_module.cmd_remove(target="1")

        assert exit_code == 1
        assert "reload and retry" in output
        assert "Second rule" in _pattern_descriptions(_read_yaml(source)["patterns"])
        assert not (self.dir_path(hermes_home) / "99-custom.yaml").exists()

    def test_stale_snapshot_add_target_rejects_created_target(self, cli_module, hermes_home):
        config_module = sys.modules["hermes_plugins.config"]
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True)
        _write_yaml(directory / "00-test.yaml", _config())

        policy, revision = config_module.load_config_for_write(directory)

        target = directory / "50-target.yaml"
        _write_yaml(target, _config(SIMPLE_BLOCK_PATTERNS))
        before = target.read_bytes()

        output, exit_code = cli_module._add_noninteractive(
            policy,
            directory,
            "block",
            r"\bnew\b",
            "New rule",
            "",
            [],
            True,
            False,
            False,
            None,
            "50-target.yaml",
            revision,
        )

        assert exit_code == 1
        assert "reload and retry" in output
        assert target.read_bytes() == before

    def test_stale_snapshot_combined_sibling_edit_rejects_add(self, cli_module, hermes_home):
        config_module = sys.modules["hermes_plugins.config"]
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True)
        _write_yaml(directory / "00-test.yaml", _config(SIMPLE_BLOCK_PATTERNS))
        sibling = hermes_home / "custom-dangerous-patterns.yaml"
        _write_yaml(sibling, _config())

        policy, revision = config_module.load_config_for_write(directory)

        sibling.write_text(
            sibling.read_text(encoding="utf-8") + "# edited while a prompt was open\n",
            encoding="utf-8",
        )

        output, exit_code = cli_module._add_noninteractive(
            policy,
            directory,
            "block",
            r"\bnew\b",
            "New rule",
            "",
            [],
            True,
            False,
            False,
            None,
            None,
            revision,
        )

        assert exit_code == 1
        assert "reload and retry" in output
        assert not (directory / "99-custom.yaml").exists()

    def test_stale_snapshot_unchanged_sources_allow_toggle(self, cli_module, hermes_home):
        self.setup_dir(hermes_home, _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_disable(target="1")

        assert exit_code == 0
        overlay = _read_yaml(self.dir_path(hermes_home) / "99-custom.yaml")
        assert overlay["patterns"][0]["description"] == "Vultr CLI"
        assert overlay["patterns"][0]["enabled"] is False


# ---------------------------------------------------------------------------
# Protected-rule guard on add (plans 057/061)
# ---------------------------------------------------------------------------


PROTECTED_ECHO = r"\becho\s+hello\b"


def _protected_rule(
    description: str = "Protected echo",
    enabled: bool = True,
    protected: bool = True,
) -> dict[str, Any]:
    return {
        "pattern": PROTECTED_ECHO,
        "description": description,
        "enabled": enabled,
        "group": "",
        "protected": protected,
    }


class TestAddProtectedGuard:
    """`add` refuses to weaken an effective protected rule unless --force."""

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    def setup_dir(self, hermes_home: Path, config: dict[str, Any]) -> Path:
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True, exist_ok=True)
        _write_yaml(directory / "00-test.yaml", config)
        return directory

    @staticmethod
    def snapshot(directory: Path) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in sorted(directory.glob("*.yaml"))}

    @staticmethod
    def effective(section: str = "patterns") -> list[dict[str, Any]]:
        config_module = sys.modules["hermes_plugins.config"]
        policy = config_module.load_config(force=True, integrity_check=False)
        return policy.get(section, [])

    def test_add_protected_same_identity_unprotected_refused(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Replacement",
        )

        assert exit_code == 1
        assert "Refusing" in output
        assert "Protected echo" in output
        assert self.snapshot(directory) == before

    def test_add_protected_same_identity_disabled_refused(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Disabled replacement",
            enabled_flag=False,
            protected=True,
        )

        assert exit_code == 1
        assert "would disable" in output
        assert self.snapshot(directory) == before

    def test_add_protected_same_identity_disabled_unprotected_refused(
        self, cli_module, hermes_home
    ):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Disabled unprotected replacement",
            enabled_flag=False,
        )

        assert exit_code == 1
        assert self.snapshot(directory) == before

    def test_add_protected_force_overrides_protection_loss(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Forced replacement",
            force=True,
        )

        assert exit_code == 0
        assert "Overriding protected-rule guard" in output
        overlay = _read_yaml(directory / "99-custom.yaml")
        added = overlay["patterns"][-1]
        assert added["description"] == "Forced replacement"
        assert added.get("protected", False) is False

    def test_add_protected_force_overrides_disable(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Forced disabled",
            enabled_flag=False,
            protected=True,
            force=True,
        )

        assert exit_code == 0
        assert "Overriding protected-rule guard" in output
        overlay = _read_yaml(directory / "99-custom.yaml")
        added = overlay["patterns"][-1]
        assert added["enabled"] is False
        assert added["protected"] is True

    def test_add_protected_force_overrides_disabled_unprotected(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Forced disabled unprotected",
            enabled_flag=False,
            force=True,
        )

        assert exit_code == 0
        assert "Overriding protected-rule guard" in output
        added = _read_yaml(directory / "99-custom.yaml")["patterns"][-1]
        assert added["enabled"] is False
        assert added.get("protected", False) is False

    def test_add_protected_metadata_only_rename_allowed(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Renamed protected",
            protected=True,
        )

        assert exit_code == 0
        assert "Overriding" not in output
        overlay = _read_yaml(directory / "99-custom.yaml")
        assert overlay["patterns"][-1]["protected"] is True
        assert overlay["patterns"][-1]["description"] == "Renamed protected"

    def test_add_protected_glob_equivalent_refused(self, cli_module, hermes_home):
        patterns_module = sys.modules["hermes_plugins.patterns"]
        generated = patterns_module.glob_to_regex("echo hello")
        directory = self.setup_dir(
            hermes_home,
            _config(
                [
                    {
                        "pattern": generated,
                        "description": "Protected glob",
                        "enabled": True,
                        "group": "",
                        "protected": True,
                    }
                ]
            ),
        )
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            glob_str="echo hello",
            description="Glob replacement",
        )

        assert exit_code == 1
        assert self.snapshot(directory) == before

    def test_add_protected_sections_are_independent(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config(deny=[_protected_rule("Protected deny")]))
        deny_before = (directory / "00-test.yaml").read_bytes()

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Block twin",
        )
        assert exit_code == 0

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny",
            pattern=PROTECTED_ECHO,
            description="Deny replacement",
        )
        assert exit_code == 1
        assert "Protected deny" in output
        assert (directory / "00-test.yaml").read_bytes() == deny_before

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny",
            pattern=PROTECTED_ECHO,
            description="Deny replacement",
            force=True,
        )
        assert exit_code == 0
        assert "Overriding protected-rule guard" in output
        assert any(entry.get("description") == "Block twin" for entry in self.effective("patterns"))
        deny_overlay = _read_yaml(directory / "99-custom.yaml").get("deny_patterns", [])
        assert any(entry.get("description") == "Deny replacement" for entry in deny_overlay)

    def test_add_protected_shadowed_target_allowed(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule("Base protected")]))
        _write_yaml(directory / "99-custom.yaml", _config([_protected_rule("Later protected")]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Shadowed add",
            target_file="20-mid.yaml",
        )

        assert exit_code == 0
        assert "shadows it" in output
        winners = [
            entry for entry in self.effective() if entry.get("description") == "Later protected"
        ]
        assert winners and winners[0]["protected"] is True

    def test_add_protected_unreadable_later_source_refused(self, cli_module, hermes_home):
        """An unreadable source must not mask a readable protected winner.

        The malformed 99-custom.yaml sorts after the target. Treating it as a
        possible holder would make the target look shadowed and allow a write
        that actually weakens the protected rule in 00-test.yaml.
        """
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        (directory / "99-custom.yaml").write_text("patterns: [unclosed\n", encoding="utf-8")
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Unreadable shadow",
            target_file="20-mid.yaml",
        )

        assert exit_code == 1
        assert "Refusing" in output
        assert not (directory / "20-mid.yaml").exists()
        assert self.snapshot(directory) == before

    @pytest.mark.parametrize("pattern_type", ["block", "deny"])
    @pytest.mark.parametrize("dry_run", [False, True], ids=["write", "dry-run"])
    @pytest.mark.parametrize(
        "enabled_flag, protected",
        [(True, False), (False, True)],
        ids=["drop-protection", "disable"],
    )
    def test_add_protected_migrated_missing_early_target_refused(
        self, cli_module, hermes_home, pattern_type, dry_run, enabled_flag, protected
    ):
        """Migration output precedes ordinary files however their names sort.

        The protected rule lives only in 00-legacy.yaml (migration output);
        the missing target 00-alpha.yaml is ordinary and therefore enumerated
        AFTER it. The guard must see the target as the winner, not as an
        early-inserted file, and refuse before any write.
        """
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True)
        section = "patterns" if pattern_type == "block" else "deny_patterns"
        _write_yaml(directory / "00-legacy.yaml", {section: [_protected_rule()]})
        before = self.snapshot(directory)
        target = directory / "00-alpha.yaml"

        output, exit_code = cli_module.cmd_add(
            pattern_type=pattern_type,
            pattern=PROTECTED_ECHO,
            description="Migrated replacement",
            enabled_flag=enabled_flag,
            protected=protected,
            dry_run=dry_run,
            target_file="00-alpha.yaml",
        )

        assert exit_code == 1, output
        assert "Protected echo" in output
        assert not target.exists()
        assert self.snapshot(directory) == before

    def test_add_protected_missing_earlier_target_shadowed_allowed(self, cli_module, hermes_home):
        """A missing ordinary target that sorts first stays shadowed: allow it."""
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Early shadowed add",
            target_file="00-alpha.yaml",
        )

        assert exit_code == 0, output
        assert (directory / "00-alpha.yaml").is_file()
        winners = [e for e in self.effective() if e.get("protected")]
        assert winners and winners[0]["description"] == "Protected echo"

    def test_add_protected_forced_write_reloads_to_predicted_winner(self, cli_module, hermes_home):
        """After --force the written rule is the effective winner, as predicted."""
        self.setup_dir(hermes_home, _config([_protected_rule()]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Forced ordinary winner",
            target_file="20-mid.yaml",
            force=True,
        )

        assert exit_code == 0, output
        assert "Overriding protected-rule guard" in output
        winners = [
            entry
            for entry in self.effective()
            if entry.get("description") == "Forced ordinary winner"
        ]
        assert winners and winners[0].get("protected") is False

    def test_add_protected_target_winner_refused(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Reserved target",
            target_file="99-custom.yaml",
        )

        assert exit_code == 1
        assert self.snapshot(directory) == before

    def test_add_protected_missing_later_target_wins_refused(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="New later file",
            target_file="50-later.yaml",
        )

        assert exit_code == 1
        assert self.snapshot(directory) == before

    def test_add_protected_same_file_target_refused(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Appended to the winner",
            target_file="00-test.yaml",
        )

        assert exit_code == 1
        assert self.snapshot(directory) == before

    def test_add_protected_dry_run_parity(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Dry refusal",
            dry_run=True,
        )
        assert exit_code == 1
        assert "Refusing" in output
        assert self.snapshot(directory) == before

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Dry forced",
            dry_run=True,
            force=True,
        )
        assert exit_code == 0
        assert "Overriding protected-rule guard" in output
        assert self.snapshot(directory) == before

    def test_add_protected_interactive_refusal_points_to_force(
        self, cli_module, hermes_home, monkeypatch
    ):
        self.setup_dir(hermes_home, _config([_protected_rule()]))
        answers = iter(["1", "", PROTECTED_ECHO, "", "Interactive replacement", "", "", ""])
        monkeypatch.setattr("builtins.input", lambda *args: next(answers))

        output, exit_code = cli_module.cmd_add()

        assert exit_code == 1
        assert "--force" in output

    def test_add_protected_unprotected_control_allowed(self, cli_module, hermes_home):
        directory = self.setup_dir(
            hermes_home, _config([_protected_rule(protected=False, description="Unprotected")])
        )

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Disabled duplicate",
            enabled_flag=False,
        )

        assert exit_code == 0
        assert "Overriding" not in output
        overlay = _read_yaml(directory / "99-custom.yaml")
        assert overlay["patterns"][-1]["enabled"] is False

    def test_add_protected_identical_readd_allowed(self, cli_module, hermes_home):
        directory = self.setup_dir(hermes_home, _config([_protected_rule()]))
        before = self.snapshot(directory)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=PROTECTED_ECHO,
            description="Protected echo",
            protected=True,
        )

        assert exit_code == 0
        assert self.snapshot(directory) == before


# ---------------------------------------------------------------------------
# Optional trailing wildcard boundaries (plan 054)
# ---------------------------------------------------------------------------


class TestOptionalBoundary:
    """The repaired glob flows through the real CLI write and validate paths."""

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    def test_optional_boundary_add_glob_writes_regenerated_pair(self, cli_module, hermes_home):
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True)
        _write_yaml(directory / "00-test.yaml", _config())

        output, exit_code = cli_module.cmd_add(
            pattern_type="block", glob_str="az **", description="Azure CLI"
        )

        assert exit_code == 0
        overlay = _read_yaml(directory / "99-custom.yaml")
        entry = overlay["patterns"][0]
        assert entry["glob"] == "az **"
        assert entry["pattern"] == r"\baz\b(?!/)(?:\s+.*)?"

    def test_optional_boundary_validate_reports_stored_pair_mismatch(self, cli_module, hermes_home):
        directory = self.dir_path(hermes_home)
        directory.mkdir(parents=True)
        _write_yaml(
            directory / "00-test.yaml",
            {
                "patterns": [
                    {
                        "glob": "az **",
                        "pattern": r"\baz(?!/)(?:\s+.*)?",
                        "description": "Azure pinned",
                    }
                ]
            },
        )

        output, _exit_code = cli_module.cmd_validate()

        assert "glob-mismatch" in output


# ---------------------------------------------------------------------------
# Activation freshness (plan 062)
# ---------------------------------------------------------------------------


def _plain(output: Any) -> str:
    """Plain text of a CLI payload (Rich Text with Rich, str otherwise)."""
    return output.plain if hasattr(output, "plain") else str(output)


class TestActivationFreshness:
    """Disk policy vs self-reported per-process activation records."""

    @staticmethod
    def config_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    @staticmethod
    def activation(cli_module):
        return sys.modules["hermes_plugins.activation"]

    @classmethod
    def write_policy(cls, config_path: Path, block=None, deny=None) -> None:
        config_path.mkdir(parents=True, exist_ok=True)
        _write_yaml(config_path / "00-test.yaml", _config(patterns=block, deny=deny))

    @classmethod
    def disk(cls, cli_module) -> dict[str, Any]:
        policy = sys.modules["hermes_plugins.config"].load_config(force=True, integrity_check=False)
        return cls.activation(cli_module).identities_for_config(policy)

    @classmethod
    def record(
        cls,
        cli_module,
        *,
        revision: str,
        block_keys=(),
        deny_keys=(),
        profile: str = "default",
        start_token: str | None = "auto",
        pid: int | None = None,
    ) -> dict[str, Any]:
        act = cls.activation(cli_module)
        pid = os.getpid() if pid is None else pid
        started_at = "2026-12-20T09:58:12Z"
        if start_token == "auto":
            start_token, started_at = act.process_start_info(pid)
        return {
            "schema": 1,
            "pid": pid,
            "profile": profile,
            "plugin_version": "test",
            "revision": revision,
            "block_keys": list(block_keys),
            "deny_keys": list(deny_keys),
            "start_token": start_token,
            "started_at": started_at,
            "recorded_at": "2026-12-20T10:02:44Z",
        }

    @classmethod
    def write_record(cls, cli_module, config_path: Path, record: dict[str, Any]) -> None:
        directory = cls.activation(cli_module).activation_dir(config_path)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"{record['pid']}.json").write_text(json.dumps(record), encoding="utf-8")

    @classmethod
    def compact_record(
        cls,
        cli_module,
        *,
        revision: str,
        profile: str = "default",
        start_token: str | None = "auto",
        pid: int | None = None,
    ) -> dict[str, Any]:
        act = cls.activation(cli_module)
        pid = os.getpid() if pid is None else pid
        started_at = "2026-12-20T09:58:12Z"
        if start_token == "auto":
            start_token, started_at = act.process_start_info(pid)
        return {
            "schema": 2,
            "pid": pid,
            "profile": profile,
            "plugin_version": "test",
            "revision": revision,
            "start_token": start_token,
            "started_at": started_at,
            "recorded_at": "2026-12-20T10:02:44Z",
        }

    @classmethod
    def current_record(cls, cli_module, config_path: Path, **overrides) -> dict[str, Any]:
        disk = cls.disk(cli_module)
        values = {
            "revision": disk["revision"],
            "block_keys": disk["block_keys"],
            "deny_keys": disk["deny_keys"],
        }
        values.update(overrides)
        record = cls.record(cli_module, **values)
        cls.write_record(cli_module, config_path, record)
        return record

    # -- info rendering ---------------------------------------------------

    def test_activation_freshness_info_current(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        record = self.current_record(cli_module, config_path)

        output, exit_code = cli_module.cmd_info()

        assert exit_code == 0
        assert f"✓ pid {record['pid']}" in output
        assert record["revision"] in output
        assert "liveness unverified" not in output
        assert "does not enforce" not in output

    def test_activation_freshness_info_stale_missing(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(
            config_path,
            block=[
                {"pattern": r"\becho\b", "description": "Echo"},
                {"pattern": r"\baws\b", "description": "AWS"},
            ],
        )
        disk = self.disk(cli_module)
        self.write_record(
            cli_module,
            config_path,
            self.record(
                cli_module,
                revision="policy:000000000000",
                block_keys=disk["block_keys"][:1],
            ),
        )

        output, _exit_code = cli_module.cmd_info()

        assert "does not enforce 1 rule(s) present on disk" in output
        assert "still enforces" not in output
        assert "✓ pid" not in output

    def test_activation_freshness_info_stale_extra(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        disk = self.disk(cli_module)
        other = self.activation(cli_module).rule_key_for(r"\baws\b")
        self.write_record(
            cli_module,
            config_path,
            self.record(
                cli_module,
                revision="policy:000000000000",
                block_keys=[*disk["block_keys"], other],
            ),
        )

        output, _exit_code = cli_module.cmd_info()

        assert "still enforces 1 rule(s) removed from disk" in output
        assert "does not enforce" not in output

    def test_activation_freshness_info_stale_both(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        other = self.activation(cli_module).rule_key_for(r"\baws\b")
        self.write_record(
            cli_module,
            config_path,
            self.record(cli_module, revision="policy:000000000000", block_keys=[other]),
        )

        output, _exit_code = cli_module.cmd_info()

        assert "does not enforce 1 rule(s) present on disk" in output
        assert "still enforces 1 rule(s) removed from disk" in output

    def test_activation_freshness_info_unverified(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        record = self.current_record(cli_module, config_path, start_token=None)

        output, _exit_code = cli_module.cmd_info()

        assert "liveness unverified" in output
        assert f"✓ pid {record['pid']}" not in output

    def test_activation_freshness_info_no_records(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])

        output, _exit_code = cli_module.cmd_info()

        assert "Activation: unknown" in output
        assert "No live process has recorded loading this policy." in output

    # -- info disk-state honesty (plan 063) --------------------------------

    @staticmethod
    def revisions(output: Any) -> dict[str, str | None]:
        text = _plain(output)
        found: dict[str, str | None] = {}
        for label, key in (("Disk policy revision", "policy"), ("Disk source revision", "source")):
            match = re.search(rf"{label}: (\S+)", text)
            found[key] = match.group(1) if match else None
        return found

    def test_info_disk_revisions_match_activation_record(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        record = self.current_record(cli_module, config_path)

        output, exit_code = cli_module.cmd_info()

        revisions = self.revisions(output)
        assert exit_code == 0
        assert revisions["policy"] == record["revision"].removeprefix("policy:")
        assert revisions["source"] is not None
        assert _plain(output).count("Last changed:") == 1

    def test_info_comment_edit_changes_source_not_policy(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        before = self.revisions(cli_module.cmd_info()[0])

        with (config_path / "00-test.yaml").open("a", encoding="utf-8") as handle:
            handle.write("# a comment-only edit\n")
        after = self.revisions(cli_module.cmd_info()[0])

        assert after["source"] != before["source"]
        assert after["policy"] == before["policy"]

    def test_info_regex_edit_changes_both_revisions(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        before = self.revisions(cli_module.cmd_info()[0])

        self.write_policy(config_path, block=[{"pattern": r"\becho\s+hi\b", "description": "Echo"}])
        after = self.revisions(cli_module.cmd_info()[0])

        assert after["source"] != before["source"]
        assert after["policy"] != before["policy"]

    def test_info_incomplete_policy_is_unknown_and_check_exits_two(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path)
        (config_path / "00-test.yaml").write_text("patterns: [unclosed\n", encoding="utf-8")

        output, exit_code = cli_module.cmd_info()
        checked = cli_module.cmd_info(check=True)[1]

        assert exit_code == 0
        assert checked == 2
        assert "Disk policy incomplete" in output
        assert "Disk policy revision: unavailable" in output
        assert "Activation: unknown" in output
        assert "cannot compare" in output
        assert "does not enforce" not in output
        assert "still enforces" not in output

    def test_info_unreadable_directory_is_unknown(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        config_path.chmod(0)
        try:
            if os.access(config_path, os.R_OK):
                pytest.skip("permissions are not enforced in this environment")
            output, _exit_code = cli_module.cmd_info()
            checked = cli_module.cmd_info(check=True)[1]
        finally:
            config_path.chmod(0o700)

        assert "unreadable" in output
        assert "Disk policy incomplete" in output
        assert "Disk policy revision: unavailable" in output
        assert "Disk source revision" not in output
        assert "Activation: unknown" in output
        assert checked == 2

    def test_activation_snapshot_unknown_on_incomplete(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        config_path.mkdir(parents=True)
        (config_path / "00-test.yaml").write_text("patterns: [unclosed\n", encoding="utf-8")

        disk, classified = cli_module._activation_snapshot(config_path)

        assert disk is None
        assert classified == []
        assert cli_module._activation_notice(config_path) is None

    def test_info_labels_counts_enabled_not_active(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(
            config_path,
            block=[
                {
                    "pattern": r"\becho\b",
                    "description": "Echo",
                    "protected": True,
                    "group": "shell",
                },
                {
                    "pattern": r"\bfoo\b",
                    "description": "Foo",
                    "enabled": False,
                    "group": "shell",
                },
            ],
            deny=[{"pattern": r"\baws\b", "description": "AWS"}],
        )

        output = _plain(cli_module.cmd_info()[0])

        assert " active" not in output
        assert "1 enabled, 1 disabled" in output
        assert "2 patterns (1 enabled)" in output

    # -- info --check ------------------------------------------------------

    def test_activation_check_current_exits_zero(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path)

        assert cli_module.cmd_info(check=True)[1] == 0

    def test_activation_check_stale_wins_over_unverified(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.write_record(
            cli_module,
            config_path,
            self.record(cli_module, revision="policy:000000000000"),
        )
        # A second, different live process with no start token: unverified.
        self.current_record(cli_module, config_path, start_token=None, pid=os.getppid())

        assert cli_module.cmd_info(check=True)[1] == 1

    def test_activation_check_unverified_exits_two(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path, start_token=None)

        assert cli_module.cmd_info(check=True)[1] == 2

    def test_activation_check_current_plus_unverified_exits_two(self, cli_module, hermes_home):
        """0 requires no unverified record, even beside a current one."""
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path)
        self.current_record(cli_module, config_path, start_token=None, pid=os.getppid())

        assert cli_module.cmd_info(check=True)[1] == 2

    def test_activation_check_unverified_mismatch_is_not_stale(self, cli_module, hermes_home):
        """An unverified record is not attributed to a live process as stale."""
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.write_record(
            cli_module,
            config_path,
            self.record(
                cli_module,
                revision="policy:000000000000",
                start_token=None,
            ),
        )

        assert cli_module.cmd_info(check=True)[1] == 2

    # -- block precedence ------------------------------------------------

    def test_activation_order_old_sorted_record_is_stale(self, cli_module, hermes_home):
        """A pre-071 sorted revision mismatches even with the same key set."""
        config_path = self.config_path(hermes_home)
        self.write_policy(
            config_path,
            block=[
                {"pattern": r"\becho\b", "description": "Broad"},
                {"pattern": r"\becho\s+deny\b", "description": "Narrow"},
            ],
        )
        disk = self.disk(cli_module)
        old_revision = _sorted_revision(disk["block_keys"], disk["deny_keys"])
        assert old_revision != disk["revision"]
        self.write_record(
            cli_module,
            config_path,
            self.record(
                cli_module,
                revision=old_revision,
                block_keys=disk["block_keys"],
                deny_keys=disk["deny_keys"],
            ),
        )

        output, exit_code = cli_module.cmd_info(check=True)
        output = _plain(output)

        assert exit_code == 1
        assert "does not enforce" not in output
        assert "still enforces" not in output
        assert "order" in output or "revision format" in output

    def test_activation_order_reversed_policy_is_stale(self, cli_module, hermes_home):
        """Reversing overlapping block rules changes the revision."""
        config_path = self.config_path(hermes_home)
        broad = {"pattern": r"\becho\b", "description": "Broad"}
        narrow = {"pattern": r"\becho\s+deny\b", "description": "Narrow"}
        self.write_policy(config_path, block=[broad, narrow])
        disk = self.disk(cli_module)
        old_revision = _sorted_revision(disk["block_keys"], disk["deny_keys"])
        self.write_record(
            cli_module,
            config_path,
            self.record(
                cli_module,
                revision=old_revision,
                block_keys=disk["block_keys"],
                deny_keys=disk["deny_keys"],
            ),
        )
        self.write_policy(config_path, block=[narrow, broad])
        assert self.disk(cli_module)["block_keys"] == disk["block_keys"]

        output, exit_code = cli_module.cmd_info(check=True)
        output = _plain(output)

        assert exit_code == 1
        assert "does not enforce" not in output
        assert "still enforces" not in output

    def test_activation_order_fresh_record_is_current(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(
            config_path,
            block=[
                {"pattern": r"\becho\b", "description": "Broad"},
                {"pattern": r"\becho\s+deny\b", "description": "Narrow"},
            ],
        )
        self.current_record(cli_module, config_path)

        assert cli_module.cmd_info(check=True)[1] == 0

    def test_activation_order_unverified_alone_exits_two(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path, start_token=None)

        assert cli_module.cmd_info(check=True)[1] == 2

    # -- compact records -------------------------------------------------

    def test_activation_size_compact_current_exits_zero(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        disk = self.disk(cli_module)
        self.write_record(
            cli_module,
            config_path,
            self.compact_record(cli_module, revision=disk["revision"]),
        )

        assert cli_module.cmd_info(check=True)[1] == 0

    def test_activation_size_compact_unverified_exits_two(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        disk = self.disk(cli_module)
        self.write_record(
            cli_module,
            config_path,
            self.compact_record(cli_module, revision=disk["revision"], start_token=None),
        )

        assert cli_module.cmd_info(check=True)[1] == 2

    def test_activation_size_compact_stale_beside_current_full_exits_one(
        self, cli_module, hermes_home
    ):
        """A compact stale record still yields 1 without invented counts."""
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path, pid=os.getppid())
        self.write_record(
            cli_module,
            config_path,
            self.compact_record(cli_module, revision="policy:000000000000"),
        )

        output, exit_code = cli_module.cmd_info(check=True)
        output = _plain(output)

        assert exit_code == 1
        assert "does not enforce" not in output
        assert "still enforces" not in output
        assert "same rule set as disk" not in output
        assert "unavailable" in output

    def test_activation_check_no_records_exits_two(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])

        assert cli_module.cmd_info(check=True)[1] == 2

    def test_activation_check_parser_dispatch(self, cli_module):
        parser = argparse.ArgumentParser()
        cli_module.register_cli(parser)

        args = parser.parse_args(["info", "--check"])

        assert args.check is True
        assert args.func is cli_module._handle_info

    # -- notices ----------------------------------------------------------

    def test_activation_freshness_list_notice_only_when_stale(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        disk = self.disk(cli_module)

        self.current_record(cli_module, config_path)
        current_output, _ = cli_module.cmd_list()
        assert "differs from" not in current_output

        record = self.record(cli_module, revision="policy:000000000000", pid=os.getppid())
        self.write_record(cli_module, config_path, record)
        stale_output, _ = cli_module.cmd_list()
        short = disk["revision"].removeprefix("policy:")
        assert (
            f"! Policy {short} differs from 1 running process(es). "
            "Restart the gateway and active sessions." in stale_output
        )

    def test_activation_freshness_validate_notice_only_when_stale(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])

        self.current_record(cli_module, config_path)
        current_output, _ = cli_module.cmd_validate()
        assert "differs from" not in current_output

        self.write_record(
            cli_module,
            config_path,
            self.record(cli_module, revision="policy:000000000000"),
        )
        stale_output, _ = cli_module.cmd_validate()
        assert "differs from 1 running process(es)" in stale_output

    def test_activation_freshness_logs_notice_only_when_stale(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        log_dir = hermes_home / "logs"
        log_dir.mkdir()
        (log_dir / "hermes.log").write_text(
            "2026-12-20 10:00:00 INFO custom-dangerous-patterns: loaded patterns\n",
            encoding="utf-8",
        )

        self.current_record(cli_module, config_path)
        _output, footer, _exit_code = cli_module.cmd_logs()
        assert "differs from" not in _plain(footer)

        self.write_record(
            cli_module,
            config_path,
            self.record(cli_module, revision="policy:000000000000", pid=os.getppid()),
        )
        _output, footer, exit_code = cli_module.cmd_logs()

        assert exit_code == 0
        assert "differs from 1 running process(es)" in _plain(footer)

    def test_activation_freshness_test_preview_unknown(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        disk = self.disk(cli_module)
        short = disk["revision"].removeprefix("policy:")

        output, _exit_code = cli_module.cmd_test("echo hi", skip_builtins=True)

        assert (
            f"Preview uses disk policy {short} only; "
            "running processes are not checked." in _plain(output)
        )

    def test_activation_freshness_test_preview_stale_count(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.write_record(
            cli_module,
            config_path,
            self.record(cli_module, revision="policy:000000000000"),
        )

        output, _exit_code = cli_module.cmd_test("echo hi", skip_builtins=True)

        assert "1 running process(es) hold older policy." in _plain(output)

    def test_activation_freshness_write_reminder_names_stale(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.write_record(
            cli_module,
            config_path,
            self.record(cli_module, revision="policy:123456789abc"),
        )

        reminder = str(cli_module._config_update_reminder().render())

        assert "1 running process(es) still hold policy 123456789abc." in reminder

    def test_activation_freshness_profile_label_is_reported(self, cli_module, hermes_home):
        """A record from another profile in the same config path keeps its label."""
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        self.current_record(cli_module, config_path)
        self.write_record(
            cli_module,
            config_path,
            self.record(
                cli_module,
                revision="policy:000000000000",
                profile="work",
                pid=os.getppid(),
            ),
        )

        output, _exit_code = cli_module.cmd_info()

        assert "(work)" in output

    def test_activation_freshness_read_only_commands_do_not_write(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        self.write_policy(config_path, block=[{"pattern": r"\becho\b", "description": "Echo"}])
        log_dir = hermes_home / "logs"
        log_dir.mkdir()
        (log_dir / "hermes.log").write_text(
            "2026-12-20 10:00:00 custom-dangerous-patterns: loaded patterns\n",
            encoding="utf-8",
        )
        act = self.activation(cli_module)
        record = self.record(cli_module, revision="policy:000000000000")
        self.write_record(cli_module, config_path, record)
        target = act.activation_dir(config_path) / f"{record['pid']}.json"
        before_bytes = target.read_bytes()
        before_mtime = target.stat().st_mtime_ns
        before_entries = sorted(p.name for p in act.activation_dir(config_path).iterdir())

        cli_module.cmd_info()
        cli_module.cmd_list()
        cli_module.cmd_validate()
        cli_module.cmd_test("echo hi", skip_builtins=True)
        cli_module.cmd_logs()

        assert target.read_bytes() == before_bytes
        assert target.stat().st_mtime_ns == before_mtime
        assert sorted(p.name for p in act.activation_dir(config_path).iterdir()) == (before_entries)


# ---------------------------------------------------------------------------
# Incomplete-policy surfaces (combined review)
# ---------------------------------------------------------------------------


class TestIncompletePolicySurfaces:
    """An unreadable policy is never presented as an empty one."""

    @staticmethod
    def config_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    def test_list_unreadable_directory_reports_unreadable(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        config_path.mkdir()
        config_path.chmod(0)
        try:
            if os.access(config_path, os.R_OK):
                pytest.skip("permissions are not enforced in this environment")
            output, exit_code = cli_module.cmd_list()
        finally:
            config_path.chmod(0o700)

        text = _plain(output)
        assert exit_code == 0
        assert "unreadable" in text
        assert "(0 files)" not in text
        assert "No custom patterns defined" not in text
        assert "could not be inspected completely" in text

    def test_test_command_warns_when_policy_incomplete(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        config_path.mkdir(parents=True)
        (config_path / "00-test.yaml").write_text("patterns: [unclosed\n", encoding="utf-8")

        output, exit_code = cli_module.cmd_test("echo hi")

        assert exit_code == 0
        assert "could not be inspected completely" in _plain(output)

    def test_test_command_silent_without_config(self, cli_module, hermes_home):
        """A fresh install is idle, not a broken policy: no warning."""
        output, exit_code = cli_module.cmd_test("echo hi", skip_builtins=True)

        assert exit_code == 0
        assert "could not be inspected completely" not in _plain(output)

    def test_add_normalizes_padded_inline_flag(self, cli_module, hermes_home):
        config_path = self.config_path(hermes_home)
        config_path.mkdir(parents=True)

        output, exit_code = cli_module.cmd_add(
            pattern_type="block", pattern=" (?i)echo", description="Padded"
        )

        assert exit_code == 0, output
        policy = sys.modules["hermes_plugins.config"].load_config(force=True, integrity_check=False)
        assert [entry["pattern"] for entry in policy["patterns"]] == ["(?i)echo"]
