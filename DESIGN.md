---
name: Custom Dangerous Patterns
description: Terminal CLI visual system for the Hermes custom-dangerous-patterns plugin
colors:
  primary: "cyan"
  success: "green"
  error: "red"
  warning: "yellow"
  neutral-text: "white"
  neutral-muted: "gray"
  neutral-bg: "black"
  highlight: "white"
typography:
  body:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.4
  heading:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "1rem"
    fontWeight: 700
    lineHeight: 1.2
  label:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: "0.875rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "0em"
rounded:
  sm: "0px"
spacing:
  xs: "1ch"
  sm: "2ch"
  md: "4ch"
  lg: "8ch"
components:
  panel:
    backgroundColor: "{colors.neutral-bg}"
    textColor: "{colors.neutral-text}"
    rounded: "{rounded.sm}"
    padding: "0ch 1ch"
  result-panel:
    backgroundColor: "{colors.neutral-bg}"
    textColor: "{colors.neutral-text}"
    rounded: "{rounded.sm}"
    padding: "0ch 1ch"
  pattern-entry:
    backgroundColor: "{colors.neutral-bg}"
    textColor: "{colors.neutral-text}"
    rounded: "{rounded.sm}"
    padding: "0ch 2ch"
---

# Design System: Custom Dangerous Patterns

## Overview

**Creative North Star: "The Native CLI Voice"**

This plugin's visual system is inherited, not invented. It mirrors Hermes's own built-in command output (`status`, `doctor`) so that `hermes custom-dangerous-patterns …` reads as a first-party command rather than a third-party add-on: cyan headings, square-bordered panels, colored status glyphs, and dim secondary text. The aesthetic is informative and restrained — color carries meaning (status, severity, section), never decoration. Every surface degrades to plain text when stdout is not a TTY, so pipes and tests receive clean, markup-free output.

**Key Characteristics:**

- Cyan (`primary`) is the single brand/structural color; it marks headings, sections, and borders, never status.
- Status is encoded by glyph + color: `✓` green (success), `✗` red (error/fail), `⚠` yellow (warning), `◆` cyan (section marker).
- All corners are square (`box.SQUARE`); no rounding anywhere.
- Panels are the only containers; everything else is indented text.
- Auto-degrades to plain text on non-TTY (no Rich markup leaks into pipes/tests).

## Colors

The palette is Hermes's terminal palette: named ANSI colors rendered by the user's terminal, not fixed hex. Exact rendering depends on the terminal's color profile; the names below are the normative source.

### Primary

- **Hermes Cyan** (terminal ANSI cyan): headings, subheadings, section labels, panel borders, index numbers, and info text. Used for structure and navigation, never for status or success.

### Status (semantic)

- **Success Green** (terminal ANSI green): `✓` glyphs, active/enabled state, `PASS` result panels, check marks.
- **Error Red** (terminal ANSI red): `✗` glyphs, disabled state, `DENY` result panels, cross marks, invalid results.
- **Warning Yellow** (terminal ANSI yellow): `⚠` glyphs, `APPROVAL PROMPT`/`UNKNOWN` result panels, protected-pattern locks, retired/inert markers.

### Neutral

- **Terminal White** (terminal ANSI white): primary body text, values, highlighted content.
- **Terminal Gray** (terminal ANSI dim/bright-black): muted text, paths, secondary counts, dividers, inactive markers.

### Named Rules

**The One Voice Rule.** Cyan is the only structural color. Status colors (green/red/yellow) appear only on glyphs and result panels, never on headings or borders. If a screen has more than a few colored glyphs, the output is probably too noisy.

**The Plain-Text Parity Rule.** Every styled string has a plain equivalent. No information may exist only in color or markup; non-TTY output must be fully intelligible.

**The Literal Transport Rule.** User-supplied data (descriptions, regexes, paths, commands) travels as literal text segments — a Rich `Text` payload, or an already-plain string when Rich is unavailable — and is never re-parsed as markup. Markup is reserved for fixed, plugin-authored fragments. Verification happens at the final sink: tests assert emitted output, not handler return strings.

## Typography

**Display/Body/Label Font:** the terminal's configured monospace (inherited; the plugin sets no font). Recommended stack: `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace`.

**Character:** Terminal-native. All output is monospace character-cell text; alignment relies on fixed-width glyphs. No proportional fonts, no custom web fonts, no font-size variation beyond bold/dim weight shifts.

### Hierarchy

- **Heading** (bold, terminal default size, tight line-height): command titles inside `Panel` boxes with cyan borders.
- **Subheading** (bold cyan, prefixed `◆`): section labels within a command's output.
- **Section** (bold cyan): inline labels and result-panel titles.
- **Body** (regular weight, terminal default size): command output, pattern entries, key/value lines.
- **Label** (bold, terminal default size): keys in key/value rows (e.g. `Config:`, `Checks:`).
- **Muted** (dim, terminal default size): counts, paths, secondary notes, dividers.

### Named Rules

**The Weight-Only Emphasis Rule.** Emphasis is expressed through weight (bold) and intensity (dim), never through size changes or alternate fonts. The terminal fixes the size.

## Layout

The layout is a character-cell grid, not a pixel grid.

- **Container:** panels are the only boxed containers (`box.SQUARE`, cyan border, padding `(0, 1)`). Panels do not expand to full width (`expand=False`).
- **Indent:** 2 spaces for content rows; 4 spaces for nested detail (pattern entries use 2).
- **Dividers:** 60-character `─` (dim) for separation; `━` for heading underlines in plain-text fallback.
- **Alignment:** key/value rows pad the label to 9 characters so values line up (`Checks:`, `Config:`).
- **Density:** compact. One blank line separates major blocks; no trailing blank lines inside panels.
- **Responsive:** terminal width is respected by Rich; panels never exceed the terminal width. No horizontal scrolling is introduced.

## Elevation & Depth

Flat by design. Terminals have no z-axis; depth is conveyed through borders, color, and indentation only.

- No shadows, no blur, no backdrop effects.
- Panels gain presence through their cyan `box.SQUARE` border, not through elevation.
- State changes (hover is not applicable) are expressed via color/glyph swaps, never via lift or shadow.

### Named Rules

**The Flat-By-Default Rule.** Nothing floats. If an element needs emphasis, change its border color or glyph, not its elevation.

## Shapes

Square everywhere. Terminal character cells are inherently rectangular and `box.SQUARE` enforces sharp 90° corners on every panel.

- **Panels:** `box.SQUARE` (sharp corners, single-line borders).
- **Glyphs:** `◆` (section), `✓` (success), `✗` (error), `⚠` (warning), `━`/`─` (rules).
- **No rounding, no clipping, no custom silhouettes.** The form language is the terminal grid itself.

## Components

### Panels (Headings)

- **Shape:** `box.SQUARE`, cyan border, padding `(0, 1)`, `expand=False`.
- **Content:** title in `heading` style (bold cyan), optional subtitle in `info` (dim cyan).
- **Plain-text fallback:** `━` underline + indented title.

### Subheadings

- **Style:** bold cyan, prefixed `◆ ` with a leading blank line.
- **Usage:** section labels within a command's output (e.g. "Pattern Counts", "Groups").

### Result Panels

- **Shape:** `box.SQUARE`, colored border (`red`/`yellow`/`green`), padding `(0, 1)`, `expand=False`.
- **Content:** title in `bold <colour>`, subtitle in `dim`. Console-rendered panel strings are converted ANSI-aware into `Text`, so captured colour codes become styles rather than literal escape text.
- **Usage:** verdicts (`DENY`, `APPROVAL PROMPT`, `PASS`, `UNKNOWN`).
- **Plain-text fallback:** `─` rule + indented title/subtitle.

### Pattern Entries

- **Shape:** flat text line, 2-space indent.
- **Content:** `[index]` (dim cyan), status glyph (`✓` green / `✗` red), description (literal text; escaped only when embedded in a fixed markup fragment), optional type label (dim), optional group (muted).
- **Usage:** `list`, interactive `enable`/`disable`/`remove` menus.

### Status Glyphs

- **`✓` (success/green):** enabled, valid, pass.
- **`✗` (error/red):** disabled, invalid, fail.
- **`⚠` (warning/yellow):** warnings, protected, retired/inert.
- **`◆` (cyan):** section marker.

### Key/Value Rows

- **Style:** 2-space indent, bold label padded to 9 chars, value in default color (or `path` style for paths).
- **Usage:** `Checks:`, `Config:`, `Config:` path display.

### Dividers

- **Style:** 60 `─` characters, dim. Used to separate major output blocks.

### Path Info

- **Style:** 2-space indent, bold label + dim path value.
- **Usage:** displaying config file paths.

## Do's and Don'ts

### Do:

- **Do** match Hermes's built-in command vocabulary (cyan headings, `box.SQUARE` panels, status glyphs) so the plugin feels first-party.
- **Do** provide a stripped plain-text fallback for every styled string (`_s`/`styled`).
- **Do** use color only for meaning: status (green/red/yellow), structure (cyan), or muted secondary (dim).
- **Do** keep output compact and aligned; pad labels to fixed widths.
- **Do** escape user-supplied text only inside fixed markup fragments; otherwise pass it as literal segments.

### Don't:

- **Don't** introduce new colors, fonts, or decorative elements not present in Hermes's own CLI output.
- **Don't** use rounded corners or shadows — terminals have none.
- **Don't** parse user data as markup, or let markup syntax reach non-TTY output (pipes/tests).
- **Don't** put information only in color; always include a glyph or text equivalent.
- **Don't** expand panels to full terminal width; keep them content-sized.
- **Don't** add web/CSS assumptions (responsive breakpoints, hover states, focus rings) to terminal output.