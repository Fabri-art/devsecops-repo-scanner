import json
import subprocess
from pathlib import Path
from typing import Any

from src.models import Finding, Severity

_SEVERITY_MAP: dict[str, Severity] = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}


def parse_bandit_json(raw_json: str | dict[str, Any]) -> list[Finding]:
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(data, dict):
        raise ValueError("Bandit JSON payload must be a JSON object.")

    raw_errors = data.get("errors")
    if raw_errors is not None and not isinstance(raw_errors, list):
        raise ValueError("Bandit JSON 'errors' field must be a list.")
    if raw_errors:
        details = "; ".join(
            f"{err.get('filename', '<unknown>')}: {err.get('reason', err)}"
            if isinstance(err, dict)
            else str(err)
            for err in raw_errors
        )
        raise ValueError(f"Bandit reported scan errors: {details}")

    raw_results = data.get("results")
    if raw_results is not None and not isinstance(raw_results, list):
        raise ValueError("Bandit JSON 'results' field must be a list.")

    findings: list[Finding] = []
    for item in raw_results or []:
        if not isinstance(item, dict):
            raise ValueError("Each Bandit result entry must be a JSON object.")

        severity_key = str(item.get("issue_severity", "")).upper()
        rule_id = str(item.get("test_id", "UNKNOWN"))
        raw_line = item.get("line_number")
        line = raw_line if isinstance(raw_line, int) and not isinstance(raw_line, bool) else None
        raw_remediation = item.get("more_info")
        remediation = str(raw_remediation) if raw_remediation else None

        findings.append(
            Finding(
                tool="bandit",
                rule_id=rule_id,
                severity=_SEVERITY_MAP.get(severity_key, Severity.INFO),
                title=str(item.get("test_name") or rule_id),
                file_path=str(item.get("filename", "")),
                message=str(item.get("issue_text", "")),
                line=line,
                remediation=remediation,
            )
        )

    return findings


def run_bandit(target_path: Path) -> list[Finding]:
    resolved_target = target_path.resolve(strict=True)
    command = ["bandit", "-r", "-f", "json", "-q", "--", str(resolved_target)]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            "Bandit binary ('bandit') is not installed or not available in PATH."
        ) from exc

    # Bandit returns 0 when clean and 1 when findings are detected.
    if completed.returncode not in (0, 1):
        stderr = completed.stderr.strip() or "No stderr output."
        raise RuntimeError(f"Bandit failed with exit code {completed.returncode}: {stderr}")

    if not completed.stdout.strip():
        if completed.returncode == 1:
            stderr = completed.stderr.strip() or "No stderr output."
            raise RuntimeError(f"Bandit exited with code 1 without JSON output: {stderr}")
        return []

    try:
        return parse_bandit_json(completed.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        raise RuntimeError(f"Bandit produced invalid JSON output: {exc}") from exc
