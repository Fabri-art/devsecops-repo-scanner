import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from src.models import Finding, Severity
from src.runners.semgrep_runner import parse_semgrep_json, run_semgrep

SAMPLE_SEMGREP_PAYLOAD = {
    "version": "1.102.0",
    "results": [
        {
            "check_id": "python.flask.security.injection.sql-injection",
            "path": "app/db.py",
            "start": {"line": 42, "col": 5, "offset": 980},
            "end": {"line": 42, "col": 58, "offset": 1033},
            "extra": {
                "message": "Detected string formatting in SQL query execution.",
                "severity": "ERROR",
                "fix": "Use parameterized queries instead of string formatting.",
                "metadata": {
                    "cwe": ["CWE-89"],
                    "references": ["https://owasp.org/www-community/attacks/SQL_Injection"],
                },
            },
        },
        {
            "check_id": "python.lang.security.audit.insecure-transport",
            "path": "app/client.py",
            "start": {"line": 18, "col": 12, "offset": 410},
            "end": {"line": 18, "col": 45, "offset": 443},
            "extra": {
                "message": "Detected requests call with verify=False.",
                "severity": "WARNING",
                "metadata": {
                    "references": ["https://cwe.mitre.org/data/definitions/295.html"],
                },
            },
        },
        {
            "check_id": "generic.secrets.security.debug-flag",
            "path": "app/config.py",
            "start": {"line": 7, "col": 1, "offset": 120},
            "end": {"line": 7, "col": 13, "offset": 132},
            "extra": {
                "message": "Debug mode enabled in configuration.",
                "severity": "INFO",
                "metadata": {},
            },
        },
    ],
    "errors": [],
}


class TestParseSemgrepJson(unittest.TestCase):
    def test_parses_json_string_and_maps_error_warning_info_severities(self) -> None:
        findings = parse_semgrep_json(json.dumps(SAMPLE_SEMGREP_PAYLOAD))

        self.assertEqual(
            findings,
            [
                Finding(
                    tool="semgrep",
                    rule_id="python.flask.security.injection.sql-injection",
                    severity=Severity.HIGH,
                    title="sql-injection",
                    file_path="app/db.py",
                    message="Detected string formatting in SQL query execution.",
                    line=42,
                    remediation="Use parameterized queries instead of string formatting.",
                ),
                Finding(
                    tool="semgrep",
                    rule_id="python.lang.security.audit.insecure-transport",
                    severity=Severity.MEDIUM,
                    title="insecure-transport",
                    file_path="app/client.py",
                    message="Detected requests call with verify=False.",
                    line=18,
                    remediation="https://cwe.mitre.org/data/definitions/295.html",
                ),
                Finding(
                    tool="semgrep",
                    rule_id="generic.secrets.security.debug-flag",
                    severity=Severity.LOW,
                    title="debug-flag",
                    file_path="app/config.py",
                    message="Debug mode enabled in configuration.",
                    line=7,
                    remediation=None,
                ),
            ],
        )

    def test_accepts_preparsed_dict_and_maps_unknown_severity_to_info(self) -> None:
        payload = {
            "results": [
                {
                    "check_id": "custom.audit.rule",
                    "path": "app/main.py",
                    "start": {"line": 3},
                    "extra": {
                        "message": "Custom audit note.",
                        "severity": "UNKNOWN",
                    },
                }
            ]
        }

        findings = parse_semgrep_json(payload)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)

    def test_returns_empty_list_when_results_are_empty(self) -> None:
        self.assertEqual(parse_semgrep_json({"results": []}), [])


class TestRunSemgrep(unittest.TestCase):
    def test_returns_findings_when_semgrep_exits_with_code_1(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["semgrep", "--config", "auto", "--json", "--quiet", "repo"],
            returncode=1,
            stdout=json.dumps(SAMPLE_SEMGREP_PAYLOAD),
            stderr="",
        )

        with patch("src.runners.semgrep_runner.subprocess.run", return_value=completed) as mock_run:
            findings = run_semgrep(Path("repo"))

        mock_run.assert_called_once_with(
            ["semgrep", "--config", "auto", "--json", "--quiet", "repo"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_raises_clear_error_when_semgrep_binary_is_missing(self) -> None:
        with patch("src.runners.semgrep_runner.subprocess.run", side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError) as ctx:
                run_semgrep(Path("repo"))

        self.assertIn("semgrep", str(ctx.exception).lower())

    def test_raises_runtime_error_on_unexpected_exit_code(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["semgrep", "--config", "auto", "--json", "--quiet", "repo"],
            returncode=2,
            stdout="",
            stderr="Invalid configuration",
        )

        with patch("src.runners.semgrep_runner.subprocess.run", return_value=completed):
            with self.assertRaises(RuntimeError) as ctx:
                run_semgrep(Path("repo"))

        self.assertIn("2", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
