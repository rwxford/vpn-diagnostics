"""Command-line interface for the VPN diagnostics tool."""

from __future__ import annotations

import argparse
import platform
import socket
import sys
from datetime import datetime, timezone
from typing import Sequence

from vpndiag.reporting.models import CheckResult, CheckStatus, DiagnosticReport

_BANNER = "VPN Connectivity Diagnostics Tool v1.0.0"

# Check module registry. Each entry maps a CLI check name to its
# module path and callable name.  Imports are attempted lazily so the
# CLI can still operate when individual check modules are absent.
_CHECK_MODULES: dict[str, tuple[str, str]] = {
    "network": ("vpndiag.checks.network", "run_all_network_checks"),
    "vpn": ("vpndiag.checks.vpn", "run_all_vpn_checks"),
    "endpoint": ("vpndiag.checks.endpoint", "run_all_endpoint_checks"),
    "firewall": ("vpndiag.checks.firewall", "run_all_firewall_checks"),
}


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


def _run_checks(selected: str, verbose: bool) -> list[CheckResult]:
    """Execute the requested checks and return aggregated results."""

    results: list[CheckResult] = []
    targets = list(_CHECK_MODULES) if selected == "all" else [selected]

    for name in targets:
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
            continue

        _log(f"[RUN]  {name} checks ...")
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
        choices=["json", "markdown", "both"],
        default="markdown",
        help="Report output format (default: markdown)",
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

    _log(_BANNER)
    _log("")

    # 1. Run selected checks.
    checks = _run_checks(args.check, args.verbose)

    # 2. Run analysis.
    _log("[RUN]  Analyzing results ...")
    from vpndiag.analysis.correlator import analyze_results

    analysis = analyze_results(checks)
    analysis_dict = analysis.to_dict()

    if args.verbose:
        _log(f"       Interference detected: {analysis.interference_detected}")
        _log(f"       Confidence: {analysis.confidence}")
        if analysis.interfering_component:
            _log(f"       Component: {analysis.interfering_component}")

    # 3. Build the diagnostic report.
    report = _build_report(
        checks=checks,
        analysis_dict=analysis_dict,
        recommendations=analysis.recommendations,
    )

    # 4. Output the report.
    _log("")
    output_dir = args.output_dir or args.output
    sanitize = not args.no_sanitize
    _output_report(report, args.format, output_dir, sanitize)

    # 5. Workaround guidance.
    if args.workaround:
        _show_workaround(checks)

    exit_code = _determine_exit_code(checks)
    _log("")
    _log(f"[DONE] Exit code: {exit_code}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
