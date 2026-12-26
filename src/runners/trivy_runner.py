import json
import subprocess
from pathlib import Path
from typing import Any

from src.models import Finding, Severity

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}


def parse_trivy_json(raw_json: str | dict[str, Any]) -> list[Finding]:
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(data, dict):
        raise ValueError("Trivy JSON payload must be a JSON object.")

    raw_results = data.get("Results")
    if raw_results is not None and not isinstance(raw_results, list):
        raise ValueError("Trivy JSON 'Results' field must be a list.")

    findings: list[Finding] = []
    for result in raw_results or []:
        if not isinstance(result, dict):
            raise ValueError("Each Trivy result entry must be a JSON object.")

        target = str(result.get("Target", ""))

        raw_vulns = result.get("Vulnerabilities")
        if raw_vulns is not None and not isinstance(raw_vulns, list):
            raise ValueError("Trivy result 'Vulnerabilities' field must be a list.")

        for vuln in raw_vulns or []:
            if not isinstance(vuln, dict):
                raise ValueError("Each Trivy vulnerability entry must be a JSON object.")

            rule_id = str(vuln.get("VulnerabilityID", "UNKNOWN"))
            severity_key = str(vuln.get("Severity", "")).upper()
            pkg_name = str(vuln.get("PkgName", "unknown-package"))
            installed_version = str(vuln.get("InstalledVersion") or "").strip()
            pkg_label = f"{pkg_name} ({installed_version})" if installed_version else pkg_name
            description = str(vuln.get("Description") or "").strip()
            message = f"{pkg_label}: {description}" if description else f"Vulnerable package {pkg_label}"
            fixed_version = str(vuln.get("FixedVersion") or "").strip()
            remediation = f"Upgrade {pkg_name} to {fixed_version}" if fixed_version else None

            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=rule_id,
                    severity=_SEVERITY_MAP.get(severity_key, Severity.INFO),
                    title=str(vuln.get("Title") or f"{pkg_name}: {rule_id}"),
                    file_path=target,
                    message=message,
                    line=None,
                    remediation=remediation,
                )
            )

        raw_misconfigs = result.get("Misconfigurations")
        if raw_misconfigs is not None and not isinstance(raw_misconfigs, list):
            raise ValueError("Trivy result 'Misconfigurations' field must be a list.")

        for misconfig in raw_misconfigs or []:
            if not isinstance(misconfig, dict):
                raise ValueError("Each Trivy misconfiguration entry must be a JSON object.")

            status = misconfig.get("Status")
            if status is not None and str(status).upper() != "FAIL":
                continue

            rule_id = str(misconfig.get("ID") or misconfig.get("AVDID") or "UNKNOWN")
            severity_key = str(misconfig.get("Severity", "")).upper()
            raw_cause = misconfig.get("CauseMetadata")
            if raw_cause is not None and not isinstance(raw_cause, dict):
                raise ValueError("Trivy misconfiguration 'CauseMetadata' field must be a JSON object.")
            cause = raw_cause or {}
            raw_line = cause.get("StartLine")
            line = raw_line if isinstance(raw_line, int) and not isinstance(raw_line, bool) else None
            raw_resolution = misconfig.get("Resolution")
            remediation = str(raw_resolution) if raw_resolution else None

            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=rule_id,
                    severity=_SEVERITY_MAP.get(severity_key, Severity.INFO),
                    title=str(misconfig.get("Title") or rule_id),
                    file_path=target,
                    message=str(misconfig.get("Message") or misconfig.get("Description") or ""),
                    line=line,
                    remediation=remediation,
                )
            )

    return findings


def run_trivy(target_path: Path) -> list[Finding]:
    resolved_target = target_path.resolve(strict=True)
    command = [
        "trivy",
        "fs",
        "--scanners",
        "vuln,misconfig",
        "--format",
        "json",
        "--quiet",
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
            "Trivy binary ('trivy') is not installed or not available in PATH."
        ) from exc

    # Without --exit-code, Trivy exits 0 even when findings are detected.
    if completed.returncode != 0:
        stderr = completed.stderr.strip() or "No stderr output."
        raise RuntimeError(f"Trivy failed with exit code {completed.returncode}: {stderr}")

    if not completed.stdout.strip():
        return []

    try:
        return parse_trivy_json(completed.stdout)
    except (json.JSONDecodeError, ValueError) as exc:
        raise RuntimeError(f"Trivy produced invalid JSON output: {exc}") from exc
