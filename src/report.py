import json

from src.models import Finding, Severity, ToolExecution

_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (-finding.severity.weight, finding.tool, finding.file_path),
    )


def _count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in _SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def render_json(
    findings: list[Finding],
    tool_results: list[ToolExecution] | None = None,
) -> str:
    ordered = sort_findings(findings)
    payload = {
        "summary": {
            "total": len(ordered),
            "by_severity": _count_by_severity(ordered),
        },
        "tools": [result.to_dict() for result in (tool_results or [])],
        "findings": [finding.to_dict() for finding in ordered],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown(
    findings: list[Finding],
    target: str,
    tool_results: list[ToolExecution] | None = None,
) -> str:
    ordered = sort_findings(findings)
    counts = _count_by_severity(ordered)

    lines: list[str] = [
        "# DevSecOps Security Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Total findings:** {len(ordered)}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]

    for severity in _SEVERITY_ORDER:
        lines.append(f"| {severity.value} | {counts[severity.value]} |")

    if tool_results:
        lines.extend(
            [
                "",
                "## Tool Status",
                "",
                "| Tool | Status | Error |",
                "| --- | --- | --- |",
            ]
        )
        for result in tool_results:
            error_text = result.error if result.error else "-"
            lines.append(f"| `{result.tool}` | `{result.status}` | {error_text} |")

    lines.extend(["", "## Findings", ""])

    if not ordered:
        lines.append("No security findings detected.")
        return "\n".join(lines) + "\n"

    for finding in ordered:
        location = (
            f"{finding.file_path}:{finding.line}"
            if finding.line is not None
            else finding.file_path
        )
        lines.extend(
            [
                f"### [{finding.severity.value}] {finding.title}",
                "",
                f"- **Severity:** `{finding.severity.value}`",
                f"- **Tool:** `{finding.tool}`",
                f"- **Location:** `{location}`",
                f"- **Rule:** `{finding.rule_id}`",
                f"- **Message:** {finding.message}",
            ]
        )
        if finding.remediation:
            lines.append(f"- **Remediation:** {finding.remediation}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
