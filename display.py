"""Terminal display formatting using Rich.

Provides consistent styled output for all CLI commands, matching the
visual style of Hermes's built-in commands (status, doctor). Uses Rich
for color, panels, and layout.

Auto-degrades to plain text when stdout is not a TTY (tests, pipes) by
stripping Rich markup tags. This ensures tests get clean output without
needing to call _emit().

Structured output (:class:`Output`) carries styles separately from the
text, so literal user data is never markup-parsed in the first place. Its
plain form is an already-plain :class:`PlainText` that the emitter writes
verbatim, bypassing markup removal even when Rich is unavailable.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any

# ── Rich availability check ──────────────────────────────────────────────

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    from rich.theme import Theme

    _has_rich = True
except ImportError:
    Console = None  # type: ignore
    Panel = None  # type: ignore
    Text = None  # type: ignore
    Theme = None  # type: ignore
    box = None  # type: ignore
    _has_rich = False

# ── Theme & Console (only if Rich available) ─────────────────────────────

if _has_rich:
    _HERMES_THEME = Theme(
        {
            "heading": "bold cyan",
            "subheading": "bold cyan",
            "section": "bold cyan",
            "info": "dim cyan",
            "success": "bold green",
            "error": "bold red",
            "warning": "bold yellow",
            "match": "green",
            "no_match": "dim",
            "label": "bold",
            "value": "white",
            "index": "dim cyan",
            "path": "dim",
            "muted": "dim",
            "highlight": "bold white",
        }
    )
    _console = Console(theme=_HERMES_THEME, highlight=False)
else:
    _HERMES_THEME = None  # type: ignore
    _console = None  # type: ignore

# ── Markup stripping ─────────────────────────────────────────────────────

_MARKUP_RE = re.compile(r"\[/?[a-z_ ]+(?: [^\]]*)?\]")


def _strip_markup(text: str) -> str:
    """Strip all Rich markup tags from a string.

    Handles Rich's [[ escape syntax (literal opening bracket) before
    stripping markup tags, so escaped content like [[o]nce survives.
    """
    # First, resolve Rich escapes: [[ → [
    text = text.replace("[[", "[")
    # Then strip remaining markup tags
    return _MARKUP_RE.sub("", text)


def should_strip() -> bool:
    """Return True if markup should be stripped (non-TTY or no Rich)."""
    if not _has_rich:
        return True
    # Honor the de-facto NO_COLOR convention and dumb terminals.
    if os.environ.get("NO_COLOR"):
        return True
    term = os.environ.get("TERM", "")
    if term in ("", "dumb"):
        return True
    return not _console.is_terminal


# Backward-compatible alias
_should_strip = should_strip


def styled(text: str, fallback: str | None = None) -> str:
    """Return Rich markup when TTY, stripped text otherwise.

    Args:
        text: The Rich-markup string.
        fallback: Optional separate plain-text version. If None,
                  strips markup from `text`.
    """
    if should_strip():
        return fallback if fallback is not None else _strip_markup(text)
    return text


# Backward-compatible alias
_s = styled


# ── Structured output (literal transport) ───────────────────────────────


class PlainText(str):
    """Already-plain output: written verbatim, never markup-stripped.

    Signals that every fragment was appended as literal data, so a second
    markup-removal pass would only damage it (``[prod]`` is data, not a tag).
    """


class Output:
    """Ordered ``(literal text, style)`` fragments for one CLI payload.

    Styles are attached structurally instead of being encoded as Rich
    markup, so bracketed user data (descriptions, groups, regexes, paths)
    is never parsed as a tag. ``render()`` returns a Rich ``Text`` when
    styling can be shown (Rich available and stdout is a styled terminal)
    and an already-plain :class:`PlainText` otherwise; the emitter writes
    the latter verbatim.
    """

    def __init__(self) -> None:
        self._fragments: list[tuple[str, str | None]] = []

    def add(self, text: str, style: str | None = None) -> Output:
        """Append *text* as literal data, optionally carrying a style."""
        if text:
            self._fragments.append((text, style))
        return self

    def extend(self, other: Output) -> Output:
        """Append every fragment of *other*, preserving order."""
        self._fragments.extend(other._fragments)
        return self

    def extend_lines(self, lines: list[Output]) -> Output:
        """Join rendered lines with newlines and end with one, as str.join did."""
        for position, line in enumerate(lines):
            if position:
                self.add("\n")
            self.extend(line)
        self.add("\n")
        return self

    def render(self) -> Any:
        """Return a Rich ``Text`` or an already-plain :class:`PlainText`."""
        if _has_rich and not should_strip():
            rendered = Text()
            for text, style in self._fragments:
                rendered.append(text, style=style)
            return rendered
        return PlainText("".join(text for text, _style in self._fragments))


def write_output(output: Any, plain: bool = False) -> None:
    """Write a CLI payload without re-parsing or stripping literal text.

    ``PlainText`` goes straight to stdout; a Rich ``Text`` is printed through
    the themed Console; *plain* strings are written verbatim; anything else
    keeps the legacy markup-rendering path.
    """
    if isinstance(output, PlainText):
        sys.stdout.write(str(output))
    elif _has_rich and isinstance(output, Text):
        _console.print(output)
    elif plain:
        sys.stdout.write(output)
    else:
        render_and_print(output)


def print_output(output: Output) -> None:
    """Print a structured payload with exactly one trailing newline."""
    rendered = output.render()
    if isinstance(rendered, PlainText):
        write_output(PlainText(str(rendered).rstrip("\n") + "\n"))
    else:
        # Text.rstrip() mutates in place (it returns None) and removes all
        # trailing whitespace, including newlines. Console.print then appends
        # exactly one newline, which is this function's contract.
        rendered.rstrip()
        write_output(rendered)


# ── Headings ─────────────────────────────────────────────────────────────


def heading(title: str, subtitle: str | None = None) -> str:
    """Return a boxed heading panel string.

    Uses Rich Panel when available and TTY. Falls back to a simple
    text heading with separator lines.
    """
    if should_strip():
        width = len(title) + 4
        line = "━" * width
        lines = [line, f"  {title}", line]
        if subtitle:
            lines.insert(2, f"  {_strip_markup(subtitle)}")
        return "\n".join(lines)

    content = Text()
    content.append(title, style="heading")
    if subtitle:
        content.append("\n")
        content.append(subtitle, style="info")

    panel = Panel(
        content,
        box=box.SQUARE,
        border_style="cyan",
        padding=(0, 1),
        expand=False,
    )
    return _render(panel)


def subheading(text: str) -> str:
    """Return a section subheading."""
    return _s(
        f"\n[subheading]◆ {text}[/subheading]",
        f"\n◆ {text}",
    )


def section(text: str) -> str:
    """Return a bold section label."""
    return _s(f"[section]{text}[/section]", text)


# ── Status indicators ────────────────────────────────────────────────────


def success(text: str) -> Output:
    return Output().add("  ✓ ", "success").add(text)


def error(text: str) -> Output:
    return Output().add("  ✗ ", "error").add(text)


def warning(text: str) -> Output:
    return Output().add("  ⚠ ", "warning").add(text)


def check(text: str) -> Output:
    return Output().add("✓ ", "success").add(text)


def cross(text: str) -> Output:
    return Output().add("✗ ", "error").add(text)


def warn_mark(text: str) -> Output:
    return Output().add("⚠ ", "warning").add(text)


# ── Content formatting ───────────────────────────────────────────────────


def key_value(key: str, value: str, indent: int = 2) -> Output:
    space = " " * indent
    return Output().add(f"{space}{key}: ", "label").add(value)


def pattern_entry(
    index: int,
    enabled: bool,
    description: str,
    group: str = "",
    type_label: str = "",
    indent: int = 2,
) -> Output:
    """Return a formatted pattern entry line as literal fragments."""
    space = " " * indent
    entry = Output().add(f"{space}[{index}] ")
    if enabled:
        entry.add("✓", "success")
    else:
        entry.add("✗", "error")
    entry.add(f" {description}")
    if type_label:
        entry.add(f" ({type_label})", "dim")
    if group:
        entry.add(f" group: {group}", "muted")
    return entry


def muted(text: str) -> Output:
    return Output().add(text, "muted")


def bold(text: str) -> Output:
    return Output().add(text, "bold")


def dim(text: str) -> Output:
    return Output().add(text, "dim")


def path(text: str) -> Output:
    return Output().add(text, "path")


def label(text: str) -> Output:
    return Output().add(text, "label")


def literal(text: str) -> str:
    """Escape dynamic text for a Rich-markup string sink (legacy helper).

    Escapes only on a styled terminal; the plain path still runs markup
    removal, so a markup string sink cannot carry literal brackets. Prefer
    :class:`Output`, which appends literals as data and needs no escaping.
    """
    if _has_rich and not should_strip():
        from rich.markup import escape as _rich_escape

        return _rich_escape(text)
    return text


# ── Result panels ────────────────────────────────────────────────────────


def result_panel(title: str, subtitle: str, colour: str) -> str:
    """Return a colored result panel for the test command.

    On TTY: Rich Panel with colored border. On non-TTY: plain text.
    """
    if should_strip():
        # No leading/trailing newlines: the caller owns the spacing between
        # blocks, and a baked-in newline doubled every gap when joined.
        return f"{'─' * (len(title) + 6)}\n  {title}\n  {subtitle}\n{'─' * (len(title) + 6)}"

    content = Text()
    content.append(title, style=f"bold {colour}")
    content.append("\n")
    content.append(subtitle, style="dim")

    panel = Panel(
        content,
        box=box.SQUARE,
        border_style=colour,
        padding=(0, 1),
        expand=False,
    )
    return _render(panel)


# ── Divider ──────────────────────────────────────────────────────────────


def divider() -> str:
    width = 60
    try:
        if _console is not None:
            cw = getattr(_console, "width", None)
            if isinstance(cw, int) and cw > 0:
                width = max(20, min(60, cw))
    except Exception:
        pass
    return _s("[dim]" + "─" * width + "[/dim]", "─" * width)


# ── Config path display ──────────────────────────────────────────────────


def path_info(label: str, path: str) -> Output:
    return Output().add(f"  {label}: ", "label").add(path, "path")


# ── Internal rendering ───────────────────────────────────────────────────


def _render(renderable: Any) -> str:
    """Render a Rich renderable to a string."""
    if not _has_rich or _console is None:
        if hasattr(renderable, "renderable"):
            return str(getattr(renderable, "renderable", renderable))
        return str(renderable)

    with _console.capture() as capture:
        _console.print(renderable)
    return capture.get().rstrip("\n")


def render_and_print(text: str) -> None:
    """Render a Rich-markup string to stdout.

    On TTY: processes Rich markup with colors/styles via Console.
    On non-TTY or no Rich: strips markup and prints plain text.

    Prints the whole text at once so multiline markup (e.g. [dim]...
    spanning multiple lines ...[/dim]) is parsed correctly.
    """
    if not text:
        return

    if should_strip():
        for line in text.split("\n"):
            sys.stdout.write(_strip_markup(line) + "\n")
        return

    _console.print(text)
