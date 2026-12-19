"""Integration tests for CLI commands against real config files on disk.

Tests cmd_add, cmd_remove, cmd_enable, cmd_disable, and cmd_list in
file-only, directory-only, and combined file+directory modes using real
YAML files on disk — not mocked config loading or path resolution.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import types
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SIMPLE_BLOCK_PATTERNS = [
    {"pattern": r"\bvultr\b", "description": "Vultr CLI",
     "enabled": True, "group": "", "protected": False},
    {"pattern": r"\baws\b", "description": "AWS CLI",
     "enabled": True, "group": "cloud", "protected": False},
]

SIMPLE_ALLOW_PATTERNS = [
    {"pattern": r"\bvultr\s+info\b", "description": "Vultr info",
     "enabled": True, "group": "", "protected": False},
]

SIMPLE_DENY_PATTERNS = [
    {"pattern": r"\bruby\s+-e\s+.*system\b", "description": "Ruby exec",
     "enabled": True, "group": "", "protected": False},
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

    for name in ("config", "patterns"):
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
# File-only mode
# ---------------------------------------------------------------------------


class TestFileMode:
    """Test CLI commands against a single-file config."""

    @staticmethod
    def yaml_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns.yaml"

    # --- add ---

    def test_add_block_pattern(self, cli_module, hermes_home):
        """Adding a block pattern to a file-mode config persists to disk."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI",
        )
        assert exit_code == 0
        assert "added" in output.lower()

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("patterns", [])) == 3
        descs = _pattern_descriptions(data["patterns"])
        assert "Vultr CLI" in descs
        assert "GCP CLI" in descs

    def test_add_allow_pattern_refused(self, cli_module, hermes_home):
        """``add --type allow`` is refused outright: allow patterns are retired.

        Writing one would produce a config entry that LOOKS like a security
        exemption but is never enforced, so the refusal is unconditional and
        points at Hermes's own command_allowlist instead.
        """
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="allow", pattern=r"\bgcloud\s+info\b", description="GCP info",
        )
        assert exit_code == 1
        assert "refusing to add an allow pattern" in output.lower()
        assert "command_allowlist" in output.lower()
        assert "nothing was written" in output.lower()

    def test_add_allow_writes_nothing(self, cli_module, hermes_home):
        """The refusal must leave the config byte-identical."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, _config(SIMPLE_BLOCK_PATTERNS))
        before = path.read_text(encoding="utf-8")

        cli_module.cmd_add(
            pattern_type="allow", pattern=r"\bgcloud\s+info\b", description="GCP info",
        )

        assert path.read_text(encoding="utf-8") == before
        assert _read_yaml(path).get("allow_patterns", []) == []

    def test_add_allow_refused_for_every_pattern_shape(self, cli_module, hermes_home):
        """Narrow, catch-all, and padded patterns are all refused identically."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        for pat in (r"\bvultr\s+info\b", ".*", "^.*$", ".*  ", r"\S+", "git|curl|dd|rm"):
            output, exit_code = cli_module.cmd_add(
                pattern_type="allow", pattern=pat, description="Whatever",
            )
            assert exit_code == 1, repr(pat)
            assert "refusing to add an allow pattern" in output.lower()

        assert _read_yaml(self.yaml_path(hermes_home)).get("allow_patterns", []) == []

    def test_interactive_menu_does_not_offer_allow(self, cli_module, hermes_home, capsys):
        """The guided ``add`` flow must not advertise the retired allow type.

        ``add --type allow`` already refuses, but the interactive menu is the
        path a human actually walks. Offering "allow" there would promise a
        security exemption that nothing enforces.
        """
        _write_yaml(self.yaml_path(hermes_home), _config())

        with patch("builtins.input", side_effect=["2", "", "", "", "", "", ""]):
            cli_module.cmd_add()

        out = capsys.readouterr().out.lower()
        assert "[2] allow" not in out
        assert "[3] deny" not in out
        assert "[2] deny" in out
        # It must say why the option is gone rather than silently dropping it.
        assert "allow is retired" in out

    def test_interactive_menu_legacy_3_still_maps_to_deny(self, cli_module, hermes_home):
        """Choice "3" stays an alias for deny so old muscle memory works."""
        _write_yaml(self.yaml_path(hermes_home), _config())

        answers = iter(["3", "rm\\s+-rf\\s+/", "y"])
        # Every remaining prompt (example, description, group, enabled,
        # protected) takes the empty default.
        with patch("builtins.input", side_effect=lambda _p="": next(answers, "")):
            cli_module.cmd_add()

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("deny_patterns", [])) == 1
        assert data.get("allow_patterns", []) == []

    def test_add_deny_pattern(self, cli_module, hermes_home):
        """Adding a deny pattern persists to disk."""
        _write_yaml(self.yaml_path(hermes_home), _config())

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny", pattern=r"\bdanger\b", description="Danger command",
        )
        assert exit_code == 0

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("deny_patterns", [])) == 1
        assert data["deny_patterns"][0]["description"] == "Danger command"

    # --- remove ---

    def test_remove_by_index(self, cli_module, hermes_home):
        """Removing a pattern by index deletes it from the file."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_remove(target="2", force=True)
        assert exit_code == 0
        assert "AWS CLI" in output

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("patterns", [])) == 1
        assert data["patterns"][0]["description"] == "Vultr CLI"

    def test_remove_by_description(self, cli_module, hermes_home):
        """Removing a pattern by description substring works."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_remove(target="Vultr", force=True)
        assert exit_code == 0

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("patterns", [])) == 1
        assert data["patterns"][0]["description"] == "AWS CLI"

    def test_remove_allows(self, cli_module, hermes_home):
        """Removing an allow pattern works."""
        _write_yaml(self.yaml_path(hermes_home), _config(allow=SIMPLE_ALLOW_PATTERNS))

        output, exit_code = cli_module.cmd_remove(target="1", force=True)
        assert exit_code == 0

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("allow_patterns", [])) == 0

    def test_remove_without_force_cancels(self, cli_module, hermes_home, monkeypatch, capsys):
        """Without --force, confirmation prompt shown and pattern not removed on cancel."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        monkeypatch.setattr("builtins.input", lambda _: "n")
        output, exit_code = cli_module.cmd_remove(target="2")

        assert exit_code == 0
        assert "Cancelled" in output
        captured = capsys.readouterr()
        assert "Matched pattern" in captured.out

        data = _read_yaml(self.yaml_path(hermes_home))
        assert len(data.get("patterns", [])) == 2

    # --- enable / disable ---

    def test_enable_pattern(self, cli_module, hermes_home):
        """Enable a disabled pattern."""
        disabled = [dict(SIMPLE_BLOCK_PATTERNS[0], enabled=False)]
        _write_yaml(self.yaml_path(hermes_home), _config(disabled))

        output, exit_code = cli_module.cmd_enable(target="1")
        assert exit_code == 0
        assert "Enabled" in output

        # enabled: True is omitted from YAML (it's the default),
        # so absent means enabled
        data = _read_yaml(self.yaml_path(hermes_home))
        assert data["patterns"][0].get("enabled", True) is True

    def test_disable_pattern(self, cli_module, hermes_home):
        """Disable an enabled pattern."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_disable(target="1")
        assert exit_code == 0
        assert "Disabled" in output

        data = _read_yaml(self.yaml_path(hermes_home))
        assert data["patterns"][0].get("enabled") is False

    def test_enable_already_enabled(self, cli_module, hermes_home):
        """Enabling an already-enabled pattern returns a message."""
        _write_yaml(self.yaml_path(hermes_home), _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_enable(target="1")
        assert exit_code == 0
        assert "already enabled" in output.lower()

    def test_enable_by_group(self, cli_module, hermes_home):
        """Enable all patterns in a group."""
        disabled = dict(SIMPLE_BLOCK_PATTERNS[1], enabled=False)
        _write_yaml(
            self.yaml_path(hermes_home),
            _config([SIMPLE_BLOCK_PATTERNS[0], disabled]),
        )

        output, exit_code = cli_module.cmd_enable(group="cloud")
        assert exit_code == 0
        assert "Enabled" in output

        # enabled: True is omitted (default), so absent means enabled
        data = _read_yaml(self.yaml_path(hermes_home))
        cloud = [e for e in data.get("patterns", []) if e.get("group") == "cloud"]
        assert len(cloud) == 1
        assert cloud[0].get("enabled", True) is True

    # --- list ---

    def test_list_with_patterns(self, cli_module, hermes_home):
        """List shows all pattern types with descriptions."""
        _write_yaml(
            self.yaml_path(hermes_home),
            _config(SIMPLE_BLOCK_PATTERNS, SIMPLE_ALLOW_PATTERNS,
                    SIMPLE_DENY_PATTERNS),
        )

        output, exit_code = cli_module.cmd_list()
        assert exit_code == 0
        assert "BLOCK patterns" in output
        assert "ALLOW patterns" in output
        assert "DENY patterns" in output
        assert "Vultr CLI" in output
        assert "Vultr info" in output
        assert "Ruby exec" in output

    def test_list_no_config(self, cli_module, hermes_home):
        """List with no config shows init suggestion."""
        output, exit_code = cli_module.cmd_list()
        assert exit_code == 0
        assert "No config found" in output
        assert "init" in output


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
            pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI",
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
            pattern_type="deny", pattern=r"\bdanger\b", description="Danger",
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
            pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI",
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
        self, cli_module, hermes_home,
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
            pattern_type="deny", pattern=r"\bazure\b", description="Azure CLI",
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
        assert [e["description"] for e in config["patterns"]] == [
            "[TEST] Block any echo command"
        ]
        assert [e["description"] for e in config["deny_patterns"]] == [
            "[TEST] Deny echo deny"
        ]
        assert config["allow_patterns"] == []
        for section in ("patterns", "deny_patterns"):
            assert all(e.get("enabled") is False for e in config[section])

    def test_init_destination_reload_from_default_directory(
        self, cli_module, hermes_home
    ):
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

    def test_init_destination_combined_mode_keeps_sibling(
        self, cli_module, hermes_home
    ):
        """Combined mode resolves to the directory; a forced init leaves the sibling."""
        sibling = hermes_home / "custom-dangerous-patterns.yaml"
        _write_yaml(sibling, _config([SIMPLE_BLOCK_PATTERNS[0]]))
        before = sibling.read_text(encoding="utf-8")
        (hermes_home / "custom-dangerous-patterns").mkdir()

        output, exit_code = cli_module.cmd_init(force=True)
        assert exit_code == 0, output
        assert sibling.read_text(encoding="utf-8") == before

        config = self.config_module().load_config(force=True, integrity_check=False)
        descriptions = _pattern_descriptions(config["patterns"])
        assert "Vultr CLI" in descriptions
        assert "[TEST] Block any echo command" in descriptions

    def test_init_destination_existing_file_preserved_with_force(
        self, cli_module, monkeypatch, tmp_path
    ):
        """A file destination is refused even with force; its bytes survive."""
        config_path = tmp_path / "policy.yaml"
        config_path.write_text("patterns: []\n", encoding="utf-8")
        before = config_path.read_bytes()
        monkeypatch.setenv("HERMES_CUSTOM_PATTERNS_PATH", str(config_path))

        output, exit_code = cli_module.cmd_init(force=True)
        assert exit_code == 1
        assert str(config_path) in output
        assert config_path.read_bytes() == before
        assert not (tmp_path / "custom-dangerous-patterns").exists()


# ---------------------------------------------------------------------------
# Combined mode: both .yaml and .d/ exist
# ---------------------------------------------------------------------------


class TestCombinedMode:
    """Test CLI commands when both .yaml file and directory exist."""

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

    @staticmethod
    def yaml_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns.yaml"

    @staticmethod
    def cli_file(hermes_home: Path) -> Path:
        return TestCombinedMode.dir_path(hermes_home) / "99-custom.yaml"

    def setup_combined(
        self, hermes_home: Path,
        yaml_config: dict[str, Any],
        dir_files: dict[str, dict[str, Any]],
    ) -> None:
        """Set up both a .yaml file and a directory with files."""
        _write_yaml(self.yaml_path(hermes_home), yaml_config)
        d = self.dir_path(hermes_home)
        d.mkdir(parents=True, exist_ok=True)
        for filename, config in dir_files.items():
            _write_yaml(d / filename, config)

    # --- resolve_config_path returns dir in combined mode ---

    def test_add_in_combined_mode(self, cli_module, hermes_home):
        """Adding in combined mode writes delta to 99-custom.yaml."""
        self.setup_combined(
            hermes_home,
            _config([SIMPLE_BLOCK_PATTERNS[0]]),  # Vultr in .yaml
            {"00-test.yaml": _config([SIMPLE_BLOCK_PATTERNS[1]])},  # AWS in .d/
        )

        output, exit_code = cli_module.cmd_add(
            pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI",
        )
        assert exit_code == 0

        # Write goes to 99-custom.yaml
        cli = _read_yaml(self.cli_file(hermes_home))
        assert "GCP CLI" in _pattern_descriptions(cli.get("patterns", []))

    def test_list_in_combined_mode_merges_both(self, cli_module, hermes_home):
        """List in combined mode shows patterns from both .yaml and .d/."""
        self.setup_combined(
            hermes_home,
            _config([SIMPLE_BLOCK_PATTERNS[0]]),  # Vultr in .yaml
            {"00-test.yaml": _config([SIMPLE_BLOCK_PATTERNS[1]])},  # AWS in .d/
        )

        output, exit_code = cli_module.cmd_list()
        assert exit_code == 0
        assert "Vultr CLI" in output
        assert "AWS CLI" in output

    def test_remove_in_combined_mode(self, cli_module, hermes_home):
        """Removing in combined mode writes disabled entry to 99-custom."""
        self.setup_combined(
            hermes_home,
            _config([SIMPLE_BLOCK_PATTERNS[0]]),  # Vultr in .yaml
            {"00-test.yaml": _config([SIMPLE_BLOCK_PATTERNS[1]])},  # AWS in .d/
        )

        output, exit_code = cli_module.cmd_remove(target="1", force=True)
        assert exit_code == 0

        cli = _read_yaml(self.cli_file(hermes_home))
        assert len(cli.get("patterns", [])) == 1
        assert cli["patterns"][0]["description"] == "Vultr CLI"
        assert cli["patterns"][0].get("enabled") is False

    def test_disable_then_reload_shows_disabled(
        self, cli_module, hermes_home,
    ):
        """After disable+reload, the merged config shows pattern as disabled."""
        self.setup_combined(
            hermes_home,
            _config([SIMPLE_BLOCK_PATTERNS[0]]),  # Vultr enabled in .yaml
            {},
        )

        # Disable via CLI
        cli_module.cmd_disable(target="1")

        # Reload and verify merged config sees it as disabled
        from config import load_config
        config = load_config(force=True)
        vultr = [e for e in config.get("patterns", []) if "Vultr" in e.get("description", "")]
        assert len(vultr) == 1
        assert vultr[0].get("enabled") is False

    def test_sibling_yaml_preserved_after_cli_operations(
        self, cli_module, hermes_home,
    ):
        """The sibling .yaml file is never modified by CLI operations."""
        yaml_content = _config([SIMPLE_BLOCK_PATTERNS[0]])
        self.setup_combined(hermes_home, yaml_content, {})

        # Run several CLI operations
        cli_module.cmd_add(pattern_type="block", pattern=r"\bgcloud\b", description="GCP CLI")
        cli_module.cmd_disable(target="1")

        # .yaml file should be untouched
        yaml_on_disk = _read_yaml(self.yaml_path(hermes_home))
        assert yaml_on_disk == yaml_content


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
            pattern_type="block", pattern="[invalid", description="Bad regex",
        )
        assert exit_code == 1
        assert "invalid" in output.lower()


# ---------------------------------------------------------------------------
# Strict validation report (plan 014)
# ---------------------------------------------------------------------------


def test_validate_report_bad_directory_member_beside_good_file(
    cli_module, hermes_home
):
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
        _config(
            [{"pattern": r"\becho\b", "description": "overridden", "enabled": 1}]
        ),
    )
    _write_yaml(
        directory / "99-custom.yaml",
        _config(
            [{"pattern": r"\becho\b", "description": "overridden", "enabled": False}]
        ),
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
    cli_module, hermes_home, section,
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
    cli_module, hermes_home, section,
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
    legacy_again = [
        e for e in saved_again[section] if e.get("description") == "legacy glob"
    ]
    assert len(legacy_again) == 1, "repeated save duplicated the entry"
    assert set(legacy_again[0]) <= _SERIALIZED_FIELDS


# ---------------------------------------------------------------------------
# Global rule indices (plan 016)
# ---------------------------------------------------------------------------


class TestGlobalRuleIndices:
    """Displayed indices must identify the same entries mutation targets use."""

    @staticmethod
    def yaml_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns.yaml"

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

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

        data = _read_yaml(path)
        assert "AWS CLI" not in _pattern_descriptions(data["patterns"])
        assert "Vultr CLI" in _pattern_descriptions(data["patterns"])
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

        data = _read_yaml(path)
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
            pattern_type="deny", pattern=r"\bdanger\b", description="Danger command",
        )
        assert exit_code == 0, output
        assert "Index: [4]" in output

        listing, _ = cli_module.cmd_list()
        assert _listed_indices(listing) == [1, 2, 3, 4]
        assert any(
            "[4]" in line and "Danger command" in line for line in listing.splitlines()
        )

    def test_global_index_add_reports_effective_index_dir_mode(self, cli_module, hermes_home):
        """A directory-mode addition reports the merged effective index."""
        directory = self.dir_path(hermes_home)
        _write_yaml(directory / "00-source.yaml", _config(SIMPLE_BLOCK_PATTERNS))

        output, exit_code = cli_module.cmd_add(
            pattern_type="deny", pattern=r"\bdanger\b", description="Danger command",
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

    def test_global_index_add_shadowed_override_reports_unavailable(
        self, cli_module, hermes_home
    ):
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

    def test_global_index_add_duplicate_single_file_keeps_distinct_index(
        self, cli_module, hermes_home
    ):
        """Single-file duplicates stay distinct: the addition gets its own index."""
        path = self.yaml_path(hermes_home)
        _write_yaml(path, _config([SIMPLE_BLOCK_PATTERNS[0], SIMPLE_BLOCK_PATTERNS[0]]))

        output, exit_code = cli_module.cmd_add(
            pattern_type="block",
            pattern=SIMPLE_BLOCK_PATTERNS[0]["pattern"],
            description=SIMPLE_BLOCK_PATTERNS[0]["description"],
        )
        assert exit_code == 0, output
        assert "Index: [3]" in output

        data = _read_yaml(path)
        assert len(data["patterns"]) == 3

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
        return hermes_home / "custom-dangerous-patterns.yaml"

    @staticmethod
    def dir_path(hermes_home: Path) -> Path:
        return hermes_home / "custom-dangerous-patterns"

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

        data = _read_yaml(path)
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

        data = _read_yaml(path)
        by_desc = {e["description"]: e for e in data["patterns"]}
        assert by_desc["One"].get("enabled") is False
        assert by_desc["Two"].get("enabled") is False
        # Outside the group: untouched and still enabled.
        assert by_desc["Three"].get("enabled", True) is True

    def test_group_toggle_all_already_enabled_is_noop_without_write(
        self, cli_module, hermes_home
    ):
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

    def test_group_toggle_all_already_disabled_is_noop_without_write(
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
        assert all(e.get("enabled", True) for e in _read_yaml(path)["patterns"])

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

    def test_group_toggle_protected_changing_member_rejects_dry_run(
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

        by_desc = {e["description"]: e for e in _read_yaml(path)["patterns"]}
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

        data = _read_yaml(path)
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

    def test_group_toggle_directory_mode_writes_only_changed_delta(
        self, cli_module, hermes_home
    ):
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
