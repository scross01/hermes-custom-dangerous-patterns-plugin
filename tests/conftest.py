from __future__ import annotations

import importlib
import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path
from typing import Any

import pytest

SAMPLE_CONFIG = {
    "patterns": [
        {
            "pattern": r"\bvultr\b",
            "description": "Vultr CLI command",
            "examples": ["vultr account info", "vultr instance list"],
        },
        {
            "pattern": r"\bterraform\s+(destroy|apply)\b",
            "description": "Terraform destroy/apply",
        },
    ],
    "allow_patterns": [
        {
            "pattern": r"\bvultr\s+account\s+info\b",
            "description": "Read-only Vultr account info",
        },
    ],
    "deny_patterns": [],
}

SAMPLE_YAML = """
patterns:
  - pattern: '\\bvultr\\b'
    description: 'Vultr CLI command'
    examples:
      - 'vultr account info'
      - 'vultr instance list'
  - pattern: '\\bterraform\\s+(destroy|apply)\\b'
    description: 'Terraform destroy/apply'

allow_patterns:
  - pattern: '\\bvultr\\s+account\\s+info\\b'
    description: 'Read-only Vultr account info'

deny_patterns: []
"""


@pytest.fixture(autouse=True)
def isolated_home(monkeypatch, tmp_path: Path) -> Path:
    """Keep every test off the operator's real home, config and log paths.

    Runs before any write-capable import, so modules that resolve paths at
    import time (``logfile._LOG_DIR``, ``logs._DEFAULT_LOG_PATH``, config's
    default config path) see the per-test HOME instead of the real one. Tests
    that need their own override set one afterwards; monkeypatch restores all
    of this at teardown.
    """
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.delenv("HERMES_CUSTOM_PATTERNS_PATH", raising=False)
    monkeypatch.delenv("HERMES_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    # POSIX expanduser reads HOME, but Path.home is patched directly so the
    # isolation also holds on platforms that consult another variable.
    monkeypatch.setattr(Path, "home", lambda: home)
    assert Path.home() == home
    assert home.resolve().is_relative_to(tmp_path.resolve())

    # Path resolution is one-shot per process in production. Tests share a
    # process, so reset the cached migration result (and the policy cache)
    # whenever the isolated HOME changes.
    if "config" in sys.modules:
        config_module = sys.modules["config"]
        config_module._migration_result = None
        config_module._config_cache = None
        config_module._last_inspection = None

    return home


@pytest.fixture
def blocked_hermes_constants(monkeypatch):
    """Make ``import hermes_constants`` fail, to exercise fallback paths.

    A ``None`` entry in sys.modules is Python's own way to halt an import
    (it raises ImportError), so this blocks the module without touching
    builtins or the import machinery.
    """
    monkeypatch.setitem(sys.modules, "hermes_constants", None)


@pytest.fixture
def tmp_hermes_home(tmp_path: Path) -> Path:
    home = tmp_path / ".hermes"
    home.mkdir()
    return home


@pytest.fixture
def config_dir(tmp_hermes_home: Path) -> Path:
    """The supported policy directory (not created until a test writes)."""
    return tmp_hermes_home / "custom-dangerous-patterns"


@pytest.fixture
def legacy_config_file(tmp_hermes_home: Path) -> Path:
    """The legacy single-file location used by migration tests."""
    return tmp_hermes_home / "custom-dangerous-patterns.yaml"


@pytest.fixture
def config_with_content(config_dir: Path) -> Path:
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "10-sample.yaml").write_text(SAMPLE_YAML, encoding="utf-8")
    return config_dir


@pytest.fixture
def sample_config() -> dict[str, Any]:
    return dict(SAMPLE_CONFIG)


@pytest.fixture
def reset_config_cache(monkeypatch):
    import config as config_module

    monkeypatch.setattr(config_module, "_config_cache", None)
    monkeypatch.setattr(config_module, "_last_inspection", None)


@pytest.fixture
def reset_patterns_globals(monkeypatch):
    import patterns as patterns_module

    monkeypatch.setattr(patterns_module, "_block_compiled", [])
    monkeypatch.setattr(patterns_module, "_allow_compiled", [])
    monkeypatch.setattr(patterns_module, "_deny_compiled", [])


@pytest.fixture
def mock_hermes_constants(monkeypatch, tmp_hermes_home: Path):
    mock = types.ModuleType("hermes_constants")
    mock.get_hermes_home = lambda: tmp_hermes_home
    monkeypatch.setitem(sys.modules, "hermes_constants", mock)
    return mock


@pytest.fixture
def mock_tools(monkeypatch):
    tools = types.ModuleType("tools")
    monkeypatch.setitem(sys.modules, "tools", tools)
    return tools


@pytest.fixture
def mock_tools_approval(monkeypatch, mock_tools):
    approval = types.ModuleType("tools.approval")
    approval.DANGEROUS_PATTERNS = []
    approval.DANGEROUS_PATTERNS_COMPILED = []
    approval.detect_dangerous_command = lambda cmd: (False, None, None)
    mock_tools.approval = approval
    monkeypatch.setitem(sys.modules, "tools.approval", approval)
    return approval


@pytest.fixture
def mock_tools_ansi_strip(monkeypatch):
    m = types.ModuleType("tools.ansi_strip")
    m.strip_ansi = lambda s: s
    tools_inner = types.ModuleType("tools")
    tools_inner.ansi_strip = m
    monkeypatch.setitem(sys.modules, "tools", tools_inner)
    monkeypatch.setitem(sys.modules, "tools.ansi_strip", m)
    return m


@pytest.fixture
def init_register(monkeypatch, tmp_path):
    """Import __init__ under a package namespace so relative imports work.

    Hermes plugins use ``from .config import load_config`` relative imports.
    When pytest imports ``__init__`` as a top-level module, those relative
    imports fail at call time.  This fixture loads ``__init__`` as
    ``hermes_plugins._init_`` so that ``from .config`` resolves correctly.
    Also resets module-level caches to give each test a clean slate.
    """
    plugin_dir = Path(__file__).resolve().parent.parent

    pkg = types.ModuleType("hermes_plugins")
    pkg.__path__ = [str(plugin_dir)]
    monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

    modules = {}
    for name in ("config", "patterns"):
        spec = importlib.util.spec_from_file_location(
            f"hermes_plugins.{name}",
            plugin_dir / f"{name}.py",
        )
        mod = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, f"hermes_plugins.{name}", mod)
        spec.loader.exec_module(mod)
        modules[name] = mod

    loader = importlib.machinery.SourceFileLoader(
        "hermes_plugins._init_",
        str(plugin_dir / "__init__.py"),
    )
    spec = importlib.machinery.ModuleSpec("hermes_plugins._init_", loader)
    # spec_from_file_location on __init__.py (Python 3.14+) would auto-detect
    # __init__.py as a package and set parent to "hermes_plugins._init_", making
    # "from .config" resolve to hermes_plugins._init_.config instead of
    # hermes_plugins.config.  Using ModuleSpec directly avoids this heuristic
    # — parent defaults to "hermes_plugins" via rpartition.
    init_mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "hermes_plugins._init_", init_mod)
    spec.loader.exec_module(init_mod)

    # Attach sibling modules so tests can monkeypatch them
    init_mod.config = modules["config"]
    init_mod.patterns = modules["patterns"]

    # Redirect the match log before any hook runs: importing __init__ pulls in
    # logfile, whose _LOG_DIR is resolved at import time from HOME.
    logfile_mod = sys.modules.get("hermes_plugins.logfile")
    if logfile_mod is not None:
        log_dir = tmp_path / "logs"
        monkeypatch.setattr(logfile_mod, "_LOG_DIR", log_dir)
        monkeypatch.setattr(
            logfile_mod, "_LOG_FILE", log_dir / "custom-dangerous-patterns.log"
        )
        assert Path(logfile_mod._LOG_DIR).resolve().is_relative_to(tmp_path.resolve())

    # Reset module-level caches so each test starts fresh
    modules["config"]._config_cache = None
    modules["config"]._last_inspection = None
    modules["patterns"]._block_compiled = []
    modules["patterns"]._allow_compiled = []

    return init_mod


@pytest.fixture
def plugin_package(monkeypatch, tmp_path: Path):
    """Load the plugin in its production shape: ``hermes_plugins.audit_plugin``.

    Unlike ``init_register`` (which loads ``__init__`` as a non-package module),
    this imports ``__init__.py`` as a real package with the repo root on its
    ``__path__``, so ``from .config import ...`` resolves to the actual sibling
    files under the same package -- the shape Hermes uses
    (``hermes_plugins.<slug>``).

    Host modules (``tools``, ``tools.approval``, ``tools.approval_detection``,
    ``tools.terminal_tool``, ``hermes_constants``) are doubled BEFORE
    registration and restored by monkeypatch. The approval_detection double
    answers both calls the plugin makes: ``_command_detection_variants`` for
    normalized matching and ``detect_dangerous_command`` for the overlap probe
    (configurable via ``detect_state``, default not dangerous). Nothing here
    executes a command.
    """
    plugin_dir = Path(__file__).resolve().parent.parent
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)

    # --- host doubles ------------------------------------------------------
    detect_state: dict[str, tuple] = {"result": (False, None, None)}

    def detect_dangerous_command(command):
        return detect_state["result"]

    detection = types.ModuleType("tools.approval_detection")
    detection.DANGEROUS_PATTERNS = [
        (r"\brm\s+-rf\b", "Recursive delete (test double)"),
        (r"\becho\b", "Echo (test double)"),
    ]
    detection.DANGEROUS_PATTERNS_COMPILED = []
    # Benign, observable normalizer: returns the command unchanged and records
    # the call. The hook is driven by a real answer here, never a constant
    # false that would hide normalization regressions.
    variant_calls: list[str] = []

    def _command_detection_variants(command):
        variant_calls.append(command)
        return [command]

    detection._command_detection_variants = _command_detection_variants
    detection.detect_dangerous_command = detect_dangerous_command

    tools = types.ModuleType("tools")
    tools.approval_detection = detection
    approval = types.ModuleType("tools.approval")
    approval.detect_dangerous_command = detect_dangerous_command
    approval.check_all_command_guards = lambda *a, **k: {"approved": True}
    tools.approval = approval
    tools.terminal_tool = types.ModuleType("tools.terminal_tool")

    monkeypatch.setitem(sys.modules, "tools", tools)
    monkeypatch.setitem(sys.modules, "tools.approval_detection", detection)
    monkeypatch.setitem(sys.modules, "tools.approval", approval)
    monkeypatch.setitem(sys.modules, "tools.terminal_tool", tools.terminal_tool)

    constants = types.ModuleType("hermes_constants")
    constants.get_hermes_home = lambda: home / ".hermes"
    monkeypatch.setitem(sys.modules, "hermes_constants", constants)

    # --- production-shaped package import ----------------------------------
    before = set(sys.modules)
    try:
        pkg = types.ModuleType("hermes_plugins")
        pkg.__path__ = [str(plugin_dir)]
        monkeypatch.setitem(sys.modules, "hermes_plugins", pkg)

        spec = importlib.util.spec_from_file_location(
            "hermes_plugins.audit_plugin",
            plugin_dir / "__init__.py",
            submodule_search_locations=[str(plugin_dir)],
        )
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, "hermes_plugins.audit_plugin", module)
        spec.loader.exec_module(module)

        # Import the siblings THROUGH the package so tests can monkeypatch them
        # and the relative-import contract is exercised rather than simulated.
        config_mod = importlib.import_module("hermes_plugins.audit_plugin.config")
        patterns_mod = importlib.import_module("hermes_plugins.audit_plugin.patterns")

        log_calls: list[tuple[tuple, dict]] = []
        monkeypatch.setattr(module, "log_match", lambda *a, **k: log_calls.append((a, k)))

        class RecordingContext:
            """Minimal ctx that records what the plugin registers."""

            def __init__(self):
                self.hooks: list[tuple[str, Any]] = []
                self.cli_commands: list[dict[str, Any]] = []

            def register_hook(self, name, fn):
                self.hooks.append((name, fn))

            def register_cli_command(self, **kwargs):
                self.cli_commands.append(kwargs)

        context = RecordingContext()

        def register(config: dict[str, Any]):
            """Run register() against ``config``; return the registered hook."""
            monkeypatch.setattr(config_mod, "load_config", lambda: config)
            module.register(context)
            return context.hooks[-1][1]

        yield types.SimpleNamespace(
            module=module,
            package=pkg,
            config=config_mod,
            patterns=patterns_mod,
            context=context,
            detection=detection,
            detect_state=detect_state,
            variant_calls=variant_calls,
            log_calls=log_calls,
            home=home,
            register=register,
        )
    finally:
        # Submodules imported through the package are not tracked by
        # monkeypatch; remove them so nothing leaks into the next test. The
        # explicitly managed entries are left to monkeypatch's own teardown.
        for name in set(sys.modules) - before:
            if name.startswith("hermes_plugins.") and name != "hermes_plugins.audit_plugin":
                del sys.modules[name]
