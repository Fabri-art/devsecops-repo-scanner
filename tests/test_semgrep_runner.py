import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src.cli import main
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

    def test_raises_value_error_on_fatal_semgrep_errors_and_ignores_warnings(self) -> None:
        warn_only = {
            "results": [],
            "errors": [{"level": "warn", "message": "partial parse warning"}],
        }
        self.assertEqual(parse_semgrep_json(warn_only), [])

        fatal = {
            "results": [],
            "errors": [{"level": "error", "message": "invalid rule syntax"}],
        }
        with self.assertRaises(ValueError) as ctx:
            parse_semgrep_json(fatal)
        self.assertIn("invalid rule syntax", str(ctx.exception))

    def test_raises_value_error_for_invalid_container_types(self) -> None:
        invalid_payloads = [
            {"results": "invalid"},
            {"results": ["not-a-dict"]},
            {"results": [{"check_id": "rule", "extra": "not-a-dict"}]},
            {"results": [{"check_id": "rule", "start": "not-a-dict"}]},
            {"results": [{"check_id": "rule", "extra": {"metadata": "not-a-dict"}}]},
            {
                "results": [
                    {
                        "check_id": "rule",
                        "extra": {"metadata": {"references": "https://example.com"}},
                    }
                ]
            },
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    parse_semgrep_json(payload)


class TestRunSemgrep(unittest.TestCase):
    def test_returns_findings_when_semgrep_exits_with_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "semgrep",
                "--config",
                "p/default",
                "--json",
                "--quiet",
                "--metrics=off",
                "--no-git-ignore",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=1,
                stdout=json.dumps(SAMPLE_SEMGREP_PAYLOAD),
                stderr="",
            )

            with patch(
                "src.runners.semgrep_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_semgrep(target)

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_resolves_hyphen_prefixed_target_after_end_of_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "-evil"
            target.mkdir()
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "semgrep",
                "--config",
                "p/default",
                "--json",
                "--quiet",
                "--metrics=off",
                "--no-git-ignore",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps({"results": []}),
                stderr="",
            )

            with patch(
                "src.runners.semgrep_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_semgrep(target)

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(findings, [])

    def test_raises_clear_error_when_semgrep_binary_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch(
                "src.runners.semgrep_runner.subprocess.run", side_effect=FileNotFoundError
            ):
                with self.assertRaises(FileNotFoundError) as ctx:
                    run_semgrep(Path(tmpdir))

        self.assertIn("semgrep", str(ctx.exception).lower())

    def test_raises_runtime_error_on_unexpected_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=[
                    "semgrep",
                    "--config",
                    "p/default",
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--no-git-ignore",
                    "--",
                    str(target.resolve(strict=True)),
                ],
                returncode=2,
                stdout="",
                stderr="Invalid configuration",
            )

            with patch("src.runners.semgrep_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_semgrep(target)

        self.assertIn("2", str(ctx.exception))

    def test_raises_runtime_error_on_invalid_json_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=[
                    "semgrep",
                    "--config",
                    "p/default",
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--no-git-ignore",
                    "--",
                    str(target.resolve(strict=True)),
                ],
                returncode=0,
                stdout="{not valid json",
                stderr="",
            )

            with patch("src.runners.semgrep_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_semgrep(target)

        self.assertIn("invalid json", str(ctx.exception).lower())

    def test_raises_runtime_error_when_exit_code_1_has_empty_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=["semgrep", "--config", "p/default", "--", str(target.resolve(strict=True))],
                returncode=1,
                stdout="",
                stderr="network unreachable",
            )

            with patch("src.runners.semgrep_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_semgrep(target)

        self.assertIn("network unreachable", str(ctx.exception))

    def test_accepts_custom_semgrep_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "semgrep",
                "--config",
                "p/python",
                "--json",
                "--quiet",
                "--metrics=off",
                "--no-git-ignore",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps({"results": []}),
                stderr="",
            )

            with patch(
                "src.runners.semgrep_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_semgrep(target, config="p/python")

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(findings, [])


class TestCliSemgrepConfig(unittest.TestCase):
    def test_cli_uses_p_default_config_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "semgrep",
                "--config",
                "p/default",
                "--json",
                "--quiet",
                "--metrics=off",
                "--no-git-ignore",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps({"results": []}),
                stderr="",
            )

            with (
                patch(
                    "src.runners.semgrep_runner.subprocess.run", return_value=completed
                ) as mock_run,
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                exit_code = main([tmpdir, "--tools", "semgrep"])

        self.assertEqual(exit_code, 0)
        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    def test_cli_forwards_semgrep_config_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "semgrep",
                "--config",
                "p/python",
                "--json",
                "--quiet",
                "--metrics=off",
                "--no-git-ignore",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps({"results": []}),
                stderr="",
            )

            with (
                patch(
                    "src.runners.semgrep_runner.subprocess.run", return_value=completed
                ) as mock_run,
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                exit_code = main(
                    [tmpdir, "--tools", "semgrep", "--semgrep-config", "p/python"]
                )

        self.assertEqual(exit_code, 0)
        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )


if __name__ == "__main__":
    unittest.main()
