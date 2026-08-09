"""Command-line interface for the VPN diagnostics tool."""

from __future__ import annotations

import argparse
import platform
import socket
import sys
import time
from datetime import datetime, timezone
from typing import Sequence

from vpndiag.reporting.models import CheckResult, CheckStatus, DiagnosticReport

_BANNER = "VPN Connectivity Diagnostics Tool v1.0.0"
_VERSION = "1.0.0"

# Check module registry. Each entry maps a CLI check name to its
# module path and callable name.  Imports are attempted lazily so the
# CLI can still operate when individual check modules are absent.
_CHECK_MODULES: dict[str, tuple[str, str]] = {
    "network": ("vpndiag.checks.network", "run_all_network_checks"),
    "vpn": ("vpndiag.checks.vpn", "run_all_vpn_checks"),
    "endpoint": ("vpndiag.checks.endpoint", "run_all_endpoint_checks"),
    "firewall": ("vpndiag.checks.firewall", "run_all_firewall_checks"),
}

# Terminal UI helpers. Fall back to silent no-ops when the module is not
# available yet so the CLI keeps working during incremental development.
try:
    from vpndiag.ui.terminal import (
        print_banner,
        print_category_progress,
        print_verdict,
        print_failures,
        print_recommendations,
        print_playbook,
        print_detail,
    )
except ImportError:

    def print_banner(version: str) -> None:  # type: ignore[misc]
        pass

    def print_category_progress(category: str, results: object, elapsed: float) -> None:  # type: ignore[misc]
        pass

    def print_verdict(analysis: object, checks: object) -> None:  # type: ignore[misc]
        pass

    def print_failures(checks: object, show_all: bool = False) -> None:  # type: ignore[misc]
        pass

    def print_recommendations(recommendations: object) -> None:  # type: ignore[misc]
        pass

    def print_playbook(playbook: object) -> None:  # type: ignore[misc]
        pass

    def print_detail(check: object) -> None:  # type: ignore[misc]
        pass


def _log(msg: str) -> None:
    """Print a progress message to stderr."""

    print(msg, file=sys.stderr)


def _import_check_runner(module_path: str, func_name: str):
    """Dynamically import *func_name* from *module_path*.

    Returns ``None`` if the module cannot be imported.
    """

    import importlib

    try:
        mod = importlib.import_module(module_path)
    except ImportError:
        return None
    return getattr(mod, func_name, None)


def _run_single_category(name: str, verbose: bool) -> list[CheckResult]:
    """Execute checks for a single category and return results."""

    results: list[CheckResult] = []
    module_path, func_name = _CHECK_MODULES[name]
    runner = _import_check_runner(module_path, func_name)

    if runner is None:
        _log(f"[SKIP] {name} checks: module not available")
        from vpndiag.reporting.models import make_check

        results.append(
            make_check(
                name=f"{name}_checks",
                status=CheckStatus.SKIPPED,
                message=f"Check module {module_path} not available",
            )
        )
        return results

    try:
        outcome = runner()
        if isinstance(outcome, list):
            results.extend(outcome)
        elif isinstance(outcome, CheckResult):
            results.append(outcome)
        else:
            _log(f"[WARN] {name} checks returned unexpected type")
    except Exception as exc:
        _log(f"[ERR]  {name} checks failed: {exc}")
        from vpndiag.reporting.models import make_check

        results.append(
            make_check(
                name=f"{name}_checks",
                status=CheckStatus.ERROR,
                message=str(exc),
            )
        )

    if verbose:
        for r in results:
            _log(f"       {r.name}: {r.status.value} - {r.message}")

    return results


def _run_checks(selected: str, verbose: bool) -> list[CheckResult]:
    """Execute the requested checks and return aggregated results."""

    results: list[CheckResult] = []
    targets = list(_CHECK_MODULES) if selected == "all" else [selected]

    for name in targets:
        results.extend(_run_single_category(name, verbose))

    return results


def _build_report(
    checks: list[CheckResult],
    analysis_dict: dict,
    recommendations: list[str],
) -> DiagnosticReport:
    """Construct a :class:`DiagnosticReport` from collected data."""

    return DiagnosticReport(
        timestamp=datetime.now(timezone.utc).isoformat(),
        hostname=socket.gethostname(),
        os_version=platform.platform(),
        checks=checks,
        analysis=analysis_dict,
        recommendations=recommendations,
    )


def _output_report(
    report: DiagnosticReport,
    fmt: str,
    output_dir: str | None,
    sanitize: bool,
    analysis: object = None,
) -> None:
    """Generate and emit the report in the requested format."""

    from vpndiag.reporting.json_report import (
        generate_json_report,
        save_json_report,
    )
    from vpndiag.reporting.markdown_report import (
        generate_markdown_report,
        save_markdown_report,
    )

    if fmt in ("json", "both"):
        if output_dir:
            path = save_json_report(report, output_dir, sanitize=sanitize)
            _log(f"[SAVE] JSON report: {path}")
        else:
            print(generate_json_report(report, sanitize=sanitize))

    if fmt in ("markdown", "both"):
        if output_dir:
            path = save_markdown_report(report, output_dir, sanitize=sanitize)
            _log(f"[SAVE] Markdown report: {path}")
        else:
            print(generate_markdown_report(report, sanitize=sanitize))

    if fmt in ("html", "both"):
        try:
            from vpndiag.ui.html_report import (
                generate_html_report,
                save_html_report,
            )
        except ImportError:
            _log("[WARN] HTML report module not available")
            return
        if output_dir:
            path = save_html_report(
                report, analysis, output_dir, sanitize=sanitize,
            )
            _log(f"[SAVE] HTML report: {path}")
        else:
            print(generate_html_report(report, analysis, sanitize=sanitize))


def _show_workaround(checks: list[CheckResult]) -> None:
    """Print workaround guidance when applicable."""

    from vpndiag.workarounds.hotspot_switch import (
        check_workaround_applicable,
        get_hotspot_workaround,
    )

    guide = get_hotspot_workaround()

    if check_workaround_applicable(checks):
        _log("")
        _log("=== Recommended Workaround ===")
        _log(f"  {guide.name}")
        _log(f"  {guide.description}")
        _log("")
        _log("  Prerequisites:")
        for prereq in guide.prerequisites:
            _log(f"    - {prereq}")
        _log("")
        _log("  Steps:")
        for i, step in enumerate(guide.steps, 1):
            _log(f"    {i}. {step}")
        _log("")
        _log("  Success indicators:")
        for indicator in guide.success_indicators:
            _log(f"    - {indicator}")
    else:
        _log("")
        _log(
            "[INFO] Hotspot workaround not applicable to current conditions."
        )
        _log("       Run with --verbose for more details.")


def _determine_exit_code(checks: list[CheckResult]) -> int:
    """Return an appropriate exit code based on check outcomes.

    * 0: all checks passed or were skipped (no issues).
    * 1: at least one check failed or warned (issues found).
    * 2: at least one check errored (execution problem).
    """

    has_error = False
    has_issue = False

    for check in checks:
        if check.status == CheckStatus.ERROR:
            has_error = True
        elif check.status in (CheckStatus.FAIL, CheckStatus.WARN):
            has_issue = True

    if has_error:
        return 2
    if has_issue:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser (without parsing)."""

    parser = argparse.ArgumentParser(
        prog="vpndiag",
        description=_BANNER,
    )
    parser.add_argument(
        "--check",
        choices=["network", "vpn", "endpoint", "firewall", "all"],
        default="all",
        help="Which category of checks to run (default: all)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "markdown", "html", "both"],
        default=None,
        help="Report output format (omit for terminal-only display)",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        dest="output",
        help="Output directory for report files",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        dest="output_dir",
        help="Alias for --output",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        default=False,
        help="Print detailed progress messages",
    )
    parser.add_argument(
        "--workaround",
        action="store_true",
        default=False,
        help="Show workaround suggestions",
    )
    parser.add_argument(
        "--no-sanitize",
        action="store_true",
        default=False,
        help="Disable sanitization of sensitive data in reports",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        default=False,
        dest="show_all",
        help="Show all check results including passes (default: failures/warnings only)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        default=False,
        help="Show verdict banner only, no individual checks",
    )
    parser.add_argument(
        "--detail",
        type=str,
        default=None,
        help="Name of a specific check to show full details for",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the VPN diagnostics CLI.

    Returns an integer exit code:
    * 0 if no issues were found.
    * 1 if diagnostic issues were detected.
    * 2 if errors occurred during check execution.
    """

    parser = build_parser()
    args = parser.parse_args(argv)

    # 1. Print banner.
    print_banner(_VERSION)

    # 2. Run checks by category with progress.
    targets = list(_CHECK_MODULES) if args.check == "all" else [args.check]
    all_checks: list[CheckResult] = []
    for category_name in targets:
        start = time.time()
        results = _run_single_category(category_name, args.verbose)
        elapsed = time.time() - start
        all_checks.extend(results)
        print_category_progress(category_name, results, elapsed)

    # 3. Run analysis.
    from vpndiag.analysis.correlator import analyze_results

    analysis = analyze_results(all_checks)
    analysis_dict = analysis.to_dict()

    if args.verbose:
        _log(f"       Interference detected: {analysis.interference_detected}")
        _log(f"       Confidence: {analysis.confidence}")
        if analysis.interfering_component:
            _log(f"       Component: {analysis.interfering_component}")

    # 4. Print verdict.
    print_verdict(analysis, all_checks)

    # 5. Print results (respecting --all, --quiet, --detail flags).
    if args.detail:
        match = [c for c in all_checks if c.name == args.detail]
        if match:
            print_detail(match[0])
        else:
            _log(f"Check '{args.detail}' not found.")
    elif not args.quiet:
        print_failures(all_checks, show_all=args.show_all)

    # 6. Troubleshooting playbook (skip if --quiet).
    if not args.quiet:
        if analysis.playbook:
            print_playbook(analysis.playbook)
        elif analysis.recommendations:
            print_recommendations(analysis.recommendations)

    # 7. Build the diagnostic report.
    report = _build_report(
        checks=all_checks,
        analysis_dict=analysis_dict,
        recommendations=analysis.recommendations,
    )

    # 8. Output the report (only when explicitly requested via --format or --output).
    output_dir = args.output_dir or args.output
    sanitize = not args.no_sanitize
    fmt = args.format
    if fmt is None and output_dir:
        fmt = "markdown"
    if fmt is not None:
        _output_report(report, fmt, output_dir, sanitize, analysis)

    # 9. Workaround guidance.
    if args.workaround:
        _show_workaround(all_checks)

    exit_code = _determine_exit_code(all_checks)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
