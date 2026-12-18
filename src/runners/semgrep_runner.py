import json
import subprocess
from pathlib import Path
from typing import Any

from src.models import Finding, Severity

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}


def parse_semgrep_json(raw_json: str | dict[str, Any]) -> list[Finding]:
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(data, dict):
        raise ValueError("Semgrep JSON payload must be a JSON object.")

    findings: list[Finding] = []
    for item in data.get("results") or []:
        extra = item.get("extra") or {}
        start = item.get("start") or {}
        metadata = extra.get("metadata") or {}

        rule_id = str(item.get("check_id", "UNKNOWN"))
        severity_key = str(extra.get("severity", "")).upper()
        raw_line = start.get("line")
        line = raw_line if isinstance(raw_line, int) and not isinstance(raw_line, bool) else None

        references = metadata.get("references") or []
        raw_remediation = extra.get("fix") or (references[0] if references else None)
        remediation = str(raw_remediation) if raw_remediation else None

        findings.append(
            Finding(
                tool="semgrep",
                rule_id=rule_id,
                severity=_SEVERITY_MAP.get(severity_key, Severity.INFO),
                title=rule_id.rsplit(".", 1)[-1],
                file_path=str(item.get("path", "")),
                message=str(extra.get("message", "")),
                line=line,
                remediation=remediation,
            )
        )

    return findings


def run_semgrep(target_path: Path) -> list[Finding]:
    command = ["semgrep", "--config", "auto", "--json", "--quiet", str(target_path)]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            "Semgrep binary ('semgrep') is not installed or not available in PATH."
        ) from exc

    # Semgrep exits 0 when clean and 1 when findings are detected (with --error).
    if completed.returncode not in (0, 1):
        stderr = completed.stderr.strip() or "No stderr output."
        raise RuntimeError(f"Semgrep failed with exit code {completed.returncode}: {stderr}")

    if not completed.stdout.strip():
        return []

    return parse_semgrep_json(completed.stdout)
