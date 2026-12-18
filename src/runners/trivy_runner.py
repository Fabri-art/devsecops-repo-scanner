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

    findings: list[Finding] = []
    for result in data.get("Results") or []:
        target = str(result.get("Target", ""))

        for vuln in result.get("Vulnerabilities") or []:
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

        for misconfig in result.get("Misconfigurations") or []:
            rule_id = str(misconfig.get("ID") or misconfig.get("AVDID") or "UNKNOWN")
            severity_key = str(misconfig.get("Severity", "")).upper()
            cause = misconfig.get("CauseMetadata") or {}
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
    command = [
        "trivy",
        "fs",
        "--scanners",
        "vuln,misconfig",
        "--format",
        "json",
        "--quiet",
        str(target_path),
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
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

    return parse_trivy_json(completed.stdout)
