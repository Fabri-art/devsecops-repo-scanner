import argparse
import sys
from collections.abc import Callable
from pathlib import Path
from typing import cast

from src.models import Finding, Severity, ToolExecution, ToolName
from src.report import render_json, render_markdown
from src.runners.bandit_runner import run_bandit
from src.runners.semgrep_runner import DEFAULT_SEMGREP_CONFIG, run_semgrep
from src.runners.trivy_runner import run_trivy

_RUNNERS: dict[ToolName, Callable[[Path], list[Finding]]] = {
    "bandit": run_bandit,
    "semgrep": run_semgrep,
    "trivy": run_trivy,
}

_FAILING_SEVERITIES: frozenset[Severity] = frozenset({Severity.CRITICAL, Severity.HIGH})


def _parse_tools(raw_tools: str, parser: argparse.ArgumentParser) -> list[ToolName]:
    selected: list[ToolName] = []
    for entry in raw_tools.split(","):
        tool = entry.strip().lower()
        if not tool:
            continue
        if tool not in _RUNNERS:
            supported = ", ".join(_RUNNERS)
            parser.error(f"Unknown tool '{tool}'. Supported tools: {supported}.")
        typed_tool = cast(ToolName, tool)
        if typed_tool not in selected:
            selected.append(typed_tool)

    if not selected:
        parser.error("At least one tool must be specified via --tools.")
    return selected


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devsecops-repo-scanner",
        description="Run Bandit, Semgrep, and Trivy against a repository and generate a unified security report.",
    )
    parser.add_argument(
        "target",
        type=Path,
        help="Path to the target repository or directory to scan.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Optional output file path. Prints to stdout when omitted.",
    )
    parser.add_argument(
        "--tools",
        default="bandit,semgrep,trivy",
        help="Comma-separated list of tools to run (default: bandit,semgrep,trivy).",
    )
    parser.add_argument(
        "--semgrep-config",
        default=DEFAULT_SEMGREP_CONFIG,
        help=f"Semgrep rule config to pass via --config (default: {DEFAULT_SEMGREP_CONFIG}).",
    )
    parser.add_argument(
        "--allow-tool-failures",
        action="store_true",
        default=False,
        help="Continue with best-effort exit codes when some tools fail (still exits 2 if all tools fail).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    tools = _parse_tools(args.tools, parser)
    semgrep_config = args.semgrep_config.strip()
    if not semgrep_config:
        parser.error("--semgrep-config must not be empty.")
    target: Path = args.target

    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    tool_results: list[ToolExecution] = []
    for tool in tools:
        runner = _RUNNERS[tool]
        try:
            if tool == "semgrep" and runner is run_semgrep:
                findings.extend(run_semgrep(target, config=semgrep_config))
            else:
                findings.extend(runner(target))
        except (OSError, RuntimeError) as exc:
            tool_results.append(ToolExecution(tool=tool, status="error", error=str(exc)))
            print(f"Warning: {tool} failed: {exc}", file=sys.stderr)
        else:
            tool_results.append(ToolExecution(tool=tool, status="ok"))

    report = (
        render_json(findings, tool_results=tool_results)
        if args.format == "json"
        else render_markdown(findings, target=str(target), tool_results=tool_results)
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report, encoding="utf-8")
    else:
        print(report, end="" if report.endswith("\n") else "\n")

    failed_count = sum(1 for result in tool_results if result.status == "error")
    if failed_count == len(tools) or (failed_count > 0 and not args.allow_tool_failures):
        return 2

    has_blocking_findings = any(f.severity in _FAILING_SEVERITIES for f in findings)
    return 1 if has_blocking_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
