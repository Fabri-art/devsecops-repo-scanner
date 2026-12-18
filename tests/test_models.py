import json
import unittest
from dataclasses import FrozenInstanceError

from src.models import Finding, Severity


class TestSeverity(unittest.TestCase):
    def test_sorts_severities_from_critical_to_info(self) -> None:
        unordered = [
            Severity.LOW,
            Severity.CRITICAL,
            Severity.INFO,
            Severity.HIGH,
            Severity.MEDIUM,
        ]

        ordered = sorted(unordered, key=lambda severity: severity.weight, reverse=True)

        self.assertEqual(
            ordered,
            [
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            ],
        )


class TestFinding(unittest.TestCase):
    def test_sorts_findings_from_highest_to_lowest_severity(self) -> None:
        low = Finding(
            tool="bandit",
            rule_id="B101",
            severity=Severity.LOW,
            title="Use of assert detected",
            file_path="app/utils.py",
            message="Assert statements are removed in optimized bytecode.",
            line=12,
        )
        critical = Finding(
            tool="trivy",
            rule_id="CVE-2024-0001",
            severity=Severity.CRITICAL,
            title="Remote code execution in dependency",
            file_path="requirements.txt",
            message="Vulnerable package version detected.",
            remediation="Upgrade package to 2.1.0.",
        )
        high = Finding(
            tool="semgrep",
            rule_id="python.lang.security.audit.exec-detected",
            severity=Severity.HIGH,
            title="Dynamic exec usage",
            file_path="app/main.py",
            message="Avoid passing untrusted input to exec().",
            line=45,
        )

        ordered = sorted(
            [low, critical, high],
            key=lambda finding: finding.severity.weight,
            reverse=True,
        )

        self.assertEqual([finding.rule_id for finding in ordered], [
            "CVE-2024-0001",
            "python.lang.security.audit.exec-detected",
            "B101",
        ])

    def test_is_immutable(self) -> None:
        finding = Finding(
            tool="bandit",
            rule_id="B301",
            severity=Severity.HIGH,
            title="Unsafe pickle deserialization",
            file_path="app/loader.py",
            message="Pickle can execute arbitrary code during deserialization.",
            line=8,
        )

        with self.assertRaises(FrozenInstanceError):
            setattr(finding, "title", "Modified")

    def test_to_dict_is_json_serializable(self) -> None:
        finding = Finding(
            tool="semgrep",
            rule_id="python.flask.security.xss",
            severity=Severity.HIGH,
            title="Potential reflected XSS",
            file_path="app/routes.py",
            message="User input rendered without escaping.",
            line=27,
            remediation="Escape output using template auto-escaping.",
        )

        payload = finding.to_dict()
        round_tripped = json.loads(json.dumps(payload))

        self.assertEqual(
            round_tripped,
            {
                "tool": "semgrep",
                "rule_id": "python.flask.security.xss",
                "severity": "HIGH",
                "title": "Potential reflected XSS",
                "file_path": "app/routes.py",
                "message": "User input rendered without escaping.",
                "line": 27,
                "remediation": "Escape output using template auto-escaping.",
            },
        )

    def test_optional_fields_default_to_none(self) -> None:
        finding = Finding(
            tool="trivy",
            rule_id="CVE-2025-1234",
            severity=Severity.MEDIUM,
            title="Outdated OpenSSL library",
            file_path="Dockerfile",
            message="Base image includes a vulnerable OpenSSL package.",
        )

        self.assertIsNone(finding.line)
        self.assertIsNone(finding.remediation)
        self.assertEqual(
            json.loads(json.dumps(finding.to_dict())),
            {
                "tool": "trivy",
                "rule_id": "CVE-2025-1234",
                "severity": "MEDIUM",
                "title": "Outdated OpenSSL library",
                "file_path": "Dockerfile",
                "message": "Base image includes a vulnerable OpenSSL package.",
                "line": None,
                "remediation": None,
            },
        )


if __name__ == "__main__":
    unittest.main()
