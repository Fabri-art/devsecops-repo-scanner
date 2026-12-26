import json
import subprocess
from pathlib import Path
from typing import Any

from src.models import Finding, Severity

DEFAULT_SEMGREP_CONFIG = "p/default"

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

    raw_errors = data.get("errors")
    if raw_errors is not None and not isinstance(raw_errors, list):
        raise ValueError("Semgrep JSON 'errors' field must be a list.")
    fatal_errors: list[str] = []
    for err in raw_errors or []:
        if isinstance(err, dict):
            level = str(err.get("level") or "error").lower()
            if level in ("warn", "warning", "info"):
                continue
            fatal_errors.append(str(err.get("message") or err.get("short_msg") or err))
        else:
            fatal_errors.append(str(err))
    if fatal_errors:
        raise ValueError(f"Semgrep reported fatal errors: {'; '.join(fatal_errors)}")

    raw_results = data.get("results")
    if raw_results is not None and not isinstance(raw_results, list):
        raise ValueError("Semgrep JSON 'results' field must be a list.")

    findings: list[Finding] = []
    for item in raw_results or []:
        if not isinstance(item, dict):
            raise ValueError("Each Semgrep result entry must be a JSON object.")

        raw_extra = item.get("extra")
        if raw_extra is not None and not isinstance(raw_extra, dict):
            raise ValueError("Semgrep result 'extra' field must be a JSON object.")
        extra = raw_extra or {}

        raw_start = item.get("start")
        if raw_start is not None and not isinstance(raw_start, dict):
            raise ValueError("Semgrep result 'start' field must be a JSON object.")
        start = raw_start or {}

        raw_metadata = extra.get("metadata")
        if raw_metadata is not None and not isinstance(raw_metadata, dict):
            raise ValueError("Semgrep result 'metadata' field must be a JSON object.")
        metadata = raw_metadata or {}

        raw_references = metadata.get("references")
        if raw_references is not None and not isinstance(raw_references, list):
            raise ValueError("Semgrep result 'references' field must be a list.")
        references = raw_references or []

        rule_id = str(item.get("check_id", "UNKNOWN"))
        severity_key = str(extra.get("severity", "")).upper()
        raw_line = start.get("line")
        line = raw_line if isinstance(raw_line, int) and not isinstance(raw_line, bool) else None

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


def run_semgrep(target_path: Path, config: str = DEFAULT_SEMGREP_CONFIG) -> list[Finding]:
    normalized_config = config.strip()
    if not normalized_config:
        raise ValueError("Semgrep config must not be empty.")

    resolved_target = target_path.resolve(strict=True)
    command = [
        "semgrep",
        "--config",
        normalized_config,
        "--json",
        "--quiet",
        "--metrics=off",
        "--no-git-ignore",
        "--",
        str(resolved_target),
    ]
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
            "Semgrep binary ('semgrep') is not installed or not available in PATH."
        ) from exc

    # Semgrep exits 0 when clean and 1 when findings are detected (with --error).
    if completed.returncode not in (0, 1):
        stderr = completed.stderr.strip() or "No stderr output."
        raise RuntimeError(f"Semgrep failed with exit code {completed.returncode}: {stderr}")

    if not completed.stdout.strip():
        if completed.returncode == 1:
            stderr = completed.stderr.strip() or "No stderr output."
            raise RuntimeError(f"Semgrep exited with code 1 without JSON output: {stderr}")
        return []

    try:
        return parse_semgrep_json(completed.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        raise RuntimeError(f"Semgrep produced invalid JSON output: {exc}") from exc
