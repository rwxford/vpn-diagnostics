"""Terminal UI for VPN diagnostics output.

Pure-stdlib module using ANSI escape codes for styled terminal output.
All output goes to stderr so stdout remains clean for piped report data.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from vpndiag.analysis.correlator import AnalysisResult
from vpndiag.reporting.models import CheckResult, CheckStatus

if TYPE_CHECKING:
    pass

# ---------------------------------------------------------------------------
# ANSI escape code constants
# ---------------------------------------------------------------------------

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"
BG_RED = "\033[41m"
BG_GREEN = "\033[42m"

# Box-drawing characters.
_H_HEAVY = "\u2501"  # ━
_H_LIGHT = "\u2500"  # ─
_CORNER_TL = "\u250C"  # ┌
_CORNER_TR = "\u2510"  # ┐
_CORNER_BL = "\u2514"  # └
_CORNER_BR = "\u2518"  # ┘
_VERT = "\u2502"  # │

# Status emoji mapping.
_STATUS_ICONS = {
    CheckStatus.PASS: "\u2705",     # ✅
    CheckStatus.FAIL: "\u274C",     # ❌
    CheckStatus.WARN: "\u26A0\uFE0F",  # ⚠️
    CheckStatus.ERROR: "\u274C",    # ❌
    CheckStatus.SKIPPED: "\u23ED\uFE0F",  # ⏭️
}

# Category name width for alignment.
_CATEGORY_PAD = 12

# Default box inner width (content area between the vertical bars).
_BOX_INNER = 53

# Workaround hint appended to recommendations when missing.
_WORKAROUND_HINT = (
    "Run: vpndiag --workaround  for step-by-step instructions."
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _supports_color() -> bool:
    """Return ``True`` if stderr is a TTY that likely supports ANSI codes."""

    try:
        return hasattr(sys.stderr, "isatty") and sys.stderr.isatty()
    except Exception:
        return False


def _colorize(text: str, *codes: str) -> str:
    """Wrap *text* with ANSI *codes* if color is supported."""

    if not codes or not _supports_color():
        return text
    return "".join(codes) + text + RESET


def _status_icon(status: CheckStatus) -> str:
    """Return the emoji icon for *status*."""

    return _STATUS_ICONS.get(status, "?")


def _log(msg: str = "") -> None:
    """Print *msg* to stderr."""

    print(msg, file=sys.stderr)


def _visible_len(text: str) -> int:
    """Return the visible length of *text*, excluding ANSI escape sequences."""

    length = 0
    inside_escape = False
    for ch in text:
        if ch == "\033":
            inside_escape = True
        elif inside_escape:
            if ch.isalpha():
                inside_escape = False
        else:
            length += 1
    return length


def _pad_right(text: str, width: int) -> str:
    """Pad *text* with spaces to *width* visible characters."""

    visible = _visible_len(text)
    if visible >= width:
        return text
    return text + " " * (width - visible)


def _category_from_name(name: str) -> str:
    """Extract a category label from a check name.

    Uses the first underscore-delimited token, title-cased. For example
    ``vpn_port_udp_500`` becomes ``Vpn``.
    """

    parts = name.split("_")
    return parts[0].title() if parts else name.title()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def print_banner(version: str) -> None:
    """Print a styled version banner to stderr."""

    title = f"  VPN Connectivity Diagnostics v{version}"
    bar_width = max(len(title) + 2, 37)
    bar = _H_HEAVY * bar_width
    _log(_colorize(bar, BOLD))
    _log(_colorize(title, BOLD))
    _log(_colorize(bar, BOLD))


def print_category_progress(
    category: str,
    results: list[CheckResult],
    elapsed_secs: float,
) -> None:
    """Print a single-line summary for a check category to stderr."""

    counts: dict[str, int] = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for r in results:
        if r.status == CheckStatus.PASS:
            counts["pass"] += 1
        elif r.status == CheckStatus.WARN:
            counts["warn"] += 1
        elif r.status in (CheckStatus.FAIL, CheckStatus.ERROR):
            counts["fail"] += 1
        else:
            counts["skip"] += 1

    pass_str = _colorize(f"\u2705 {counts['pass']} pass", GREEN)
    warn_str = _colorize(f"\u26A0\uFE0F  {counts['warn']} warn", YELLOW)
    fail_str = _colorize(f"\u274C {counts['fail']} fail", RED)
    skip_str = _colorize(f"\u23ED\uFE0F  {counts['skip']} skip", DIM)

    cat_label = category.ljust(_CATEGORY_PAD)
    timing = f"{elapsed_secs:.1f}s"

    # Build the line and right-align timing.
    left = f"  {cat_label}{pass_str}  {warn_str}  {fail_str}  {skip_str}"
    left_visible = _visible_len(left)
    # Target total visible width of ~70.
    total_width = 70
    gap = max(1, total_width - left_visible - len(timing))
    _log(left + " " * gap + timing)


def print_verdict(
    analysis_result: AnalysisResult,
    checks: list[CheckResult],
) -> None:
    """Print a boxed verdict summary to stderr."""

    inner = _BOX_INNER
    top = _CORNER_TL + _H_LIGHT * inner + _CORNER_TR
    bot = _CORNER_BL + _H_LIGHT * inner + _CORNER_BR

    def _box_line(content: str) -> str:
        pad = inner - _visible_len(content)
        return f"{_VERT}{content}{' ' * max(pad, 0)}{_VERT}"

    if analysis_result.interference_detected:
        conf = analysis_result.confidence.upper()
        cause = analysis_result.interfering_component or "Unknown"
        line1_text = f"  \u274C  VPN BLOCKED \u2014 {conf} confidence"
        line1 = _colorize(
            _box_line(line1_text), BOLD, BG_RED,
        )
        line2 = _box_line(f"  Cause: {cause}")
        line3 = _box_line("  Action: See recommendations below")
        _log()
        _log(_colorize(top, RED))
        _log(line1)
        _log(_colorize(line2, RED))
        _log(_colorize(line3, RED))
        _log(_colorize(bot, RED))
    else:
        line1_text = "  \u2705  NO ISSUES DETECTED"
        line1 = _colorize(
            _box_line(line1_text), BOLD, BG_GREEN,
        )
        line2 = _box_line(
            "  All checks passed, no interference found"
        )
        _log()
        _log(_colorize(top, GREEN))
        _log(line1)
        _log(_colorize(line2, GREEN))
        _log(_colorize(bot, GREEN))

    _log()


def print_failures(
    checks: list[CheckResult],
    show_all: bool = False,
) -> None:
    """Print check results to stderr.

    When *show_all* is ``False`` only FAIL and WARN results are shown.
    """

    if show_all:
        visible = checks
    else:
        visible = [
            c
            for c in checks
            if c.status in (CheckStatus.FAIL, CheckStatus.WARN, CheckStatus.ERROR)
        ]

    if not visible and not show_all:
        _log(
            _colorize(
                "  All checks passed. Use --all to see full results.", DIM,
            )
        )
        return

    # Group by category.
    groups: dict[str, list[CheckResult]] = {}
    for c in visible:
        cat = _category_from_name(c.name)
        groups.setdefault(cat, []).append(c)

    name_width = max((_visible_len(c.name) for c in visible), default=20)
    name_width = max(name_width, 20)

    for cat, cat_checks in groups.items():
        _log(_colorize(f"\n  [{cat}]", BOLD))
        for c in cat_checks:
            icon = _status_icon(c.status)
            padded_name = c.name.ljust(name_width)

            if c.status == CheckStatus.FAIL or c.status == CheckStatus.ERROR:
                color = RED
            elif c.status == CheckStatus.WARN:
                color = YELLOW
            elif c.status == CheckStatus.PASS:
                color = GREEN
            else:
                color = DIM

            _log(f"  {icon} {_colorize(padded_name, color)}  {c.message}")


def print_recommendations(recommendations: list[str]) -> None:
    """Print numbered recommendation action items to stderr."""

    if not recommendations:
        return

    # Ensure the workaround hint is present.
    has_workaround = any("--workaround" in r for r in recommendations)
    recs = list(recommendations)
    if not has_workaround:
        recs.append(
            "IMMEDIATE WORKAROUND\n"
            "Connect VPN via phone hotspot, then switch to public WiFi.\n"
            + _WORKAROUND_HINT
        )

    _log(_colorize("\nRecommended Actions:\n", BOLD))

    for idx, rec in enumerate(recs, start=1):
        lines = rec.strip().splitlines()
        if not lines:
            continue

        heading = lines[0].strip()

        # First recommendation is styled as the primary action.
        if idx == 1:
            _log(f"  {idx}. {_colorize(heading.upper(), BOLD)}")
        else:
            _log(f"  {idx}. {heading.upper()}")

        for detail_line in lines[1:]:
            _log(f"     {detail_line.strip()}")

        _log()


_CONF_COLORS = {
    "high": RED,
    "medium": YELLOW,
    "low": DIM,
    "info": DIM,
}


def print_playbook(playbook: list[dict]) -> None:
    """Print the structured troubleshooting playbook to stderr.

    *playbook* is the list of step dicts from ``AnalysisResult.playbook``.
    """

    if not playbook:
        return

    _log(_colorize("\nTroubleshooting steps:\n", BOLD))

    for idx, step in enumerate(playbook, start=1):
        title = step.get("title", "")
        conf = step.get("confidence", "info")
        color = _CONF_COLORS.get(conf, DIM)

        badge = ""
        if conf and conf != "info":
            badge = "  " + _colorize(f"[{conf.upper()}]", color, BOLD)

        heading = _colorize(title, BOLD) if idx == 1 else title
        _log(f"  {idx}. {heading}{badge}")

        for s in step.get("steps", []):
            _log(f"     - {s}")

        evidence = step.get("evidence", [])
        if evidence:
            _log(_colorize(f"     why: {'; '.join(evidence)}", DIM))

        _log()


def print_detail(check: CheckResult) -> None:
    """Print full details for a single check in a bordered box to stderr."""

    inner = 40
    # Adjust inner width to fit content.
    status_line = f" Status:  {_status_icon(check.status)} {check.status.value}"
    msg_line = f" Message: {check.message}"
    detail_lines: list[str] = []
    for k, v in check.details.items():
        detail_lines.append(f"   {k}: {v}")
    ts_line = f" Time: {check.timestamp}" if check.timestamp else ""

    all_content = [status_line, msg_line] + detail_lines
    if ts_line:
        all_content.append(ts_line)
    max_content = max((_visible_len(l) for l in all_content), default=0)
    inner = max(inner, max_content + 2)

    header_label = f" {check.name} "
    header_fill = inner - len(header_label) - 1
    top = _CORNER_TL + header_label + _H_LIGHT * max(header_fill, 0) + _CORNER_TR
    bot = _CORNER_BL + _H_LIGHT * inner + _CORNER_BR

    def _row(content: str) -> str:
        pad = inner - _visible_len(content)
        return f"{_VERT}{content}{' ' * max(pad, 0)}{_VERT}"

    _log()
    _log(top)
    _log(_row(status_line))
    _log(_row(msg_line))

    if check.details:
        _log(_row(" Details:"))
        for dl in detail_lines:
            _log(_row(dl))

    if ts_line:
        _log(_row(ts_line))

    _log(bot)
