import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.models import Finding, Severity
from src.runners.bandit_runner import parse_bandit_json, run_bandit

SAMPLE_BANDIT_PAYLOAD = {
    "errors": [],
    "generated_at": "2026-12-17T23:20:00Z",
    "metrics": {},
    "results": [
        {
            "code": "12 import subprocess\n13 subprocess.Popen(cmd, shell=True)\n",
            "col_offset": 0,
            "end_col_offset": 35,
            "filename": "app/executor.py",
            "issue_confidence": "HIGH",
            "issue_cwe": {
                "id": 78,
                "link": "https://cwe.mitre.org/data/definitions/78.html",
            },
            "issue_severity": "HIGH",
            "issue_text": "subprocess call with shell=True identified, security issue.",
            "line_number": 13,
            "line_range": [13],
            "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b602_subprocess_popen_with_shell_equals_true.html",
            "test_id": "B602",
            "test_name": "subprocess_popen_with_shell_equals_true",
        },
        {
            "code": "4 assert user.is_admin\n",
            "col_offset": 0,
            "end_col_offset": 20,
            "filename": "app/auth.py",
            "issue_confidence": "HIGH",
            "issue_cwe": {
                "id": 703,
                "link": "https://cwe.mitre.org/data/definitions/703.html",
            },
            "issue_severity": "LOW",
            "issue_text": "Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.",
            "line_number": 4,
            "line_range": [4],
            "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b101_assert_used.html",
            "test_id": "B101",
            "test_name": "assert_used",
        },
    ],
}


class TestParseBanditJson(unittest.TestCase):
    def test_parses_json_string_with_high_and_low_findings(self) -> None:
        raw_json = json.dumps(SAMPLE_BANDIT_PAYLOAD)

        findings = parse_bandit_json(raw_json)

        self.assertEqual(
            findings,
            [
                Finding(
                    tool="bandit",
                    rule_id="B602",
                    severity=Severity.HIGH,
                    title="subprocess_popen_with_shell_equals_true",
                    file_path="app/executor.py",
                    message="subprocess call with shell=True identified, security issue.",
                    line=13,
                    remediation="https://bandit.readthedocs.io/en/latest/plugins/b602_subprocess_popen_with_shell_equals_true.html",
                ),
                Finding(
                    tool="bandit",
                    rule_id="B101",
                    severity=Severity.LOW,
                    title="assert_used",
                    file_path="app/auth.py",
                    message="Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.",
                    line=4,
                    remediation="https://bandit.readthedocs.io/en/latest/plugins/b101_assert_used.html",
                ),
            ],
        )

    def test_accepts_preparsed_dict_and_maps_unknown_severity_to_info(self) -> None:
        payload = {
            "results": [
                {
                    "filename": "app/misc.py",
                    "issue_severity": "UNDEFINED",
                    "issue_text": "Informational check.",
                    "line_number": 9,
                    "test_id": "B000",
                    "test_name": "custom_check",
                }
            ]
        }

        findings = parse_bandit_json(payload)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)
        self.assertIsNone(findings[0].remediation)

    def test_returns_empty_list_when_results_are_empty(self) -> None:
        self.assertEqual(parse_bandit_json({"results": []}), [])

    def test_returns_empty_list_when_results_is_null(self) -> None:
        self.assertEqual(parse_bandit_json({"results": None}), [])

    def test_raises_value_error_for_invalid_container_types(self) -> None:
        with self.assertRaises(ValueError):
            parse_bandit_json({"results": "invalid"})
        with self.assertRaises(ValueError):
            parse_bandit_json({"results": ["not-a-dict"]})


class TestRunBandit(unittest.TestCase):
    def test_returns_findings_when_bandit_exits_with_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            resolved = target.resolve(strict=True)
            expected_cmd = ["bandit", "-r", "-f", "json", "-q", "--", str(resolved)]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=1,
                stdout=json.dumps(SAMPLE_BANDIT_PAYLOAD),
                stderr="",
            )

            with patch(
                "src.runners.bandit_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_bandit(target)

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_resolves_hyphen_prefixed_target_after_end_of_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "-evil"
            target.mkdir()
            resolved = target.resolve(strict=True)
            expected_cmd = ["bandit", "-r", "-f", "json", "-q", "--", str(resolved)]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps({"results": []}),
                stderr="",
            )

            with patch(
                "src.runners.bandit_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_bandit(target)

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(findings, [])

    def test_raises_clear_error_when_bandit_binary_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch(
                "src.runners.bandit_runner.subprocess.run", side_effect=FileNotFoundError
            ):
                with self.assertRaises(FileNotFoundError) as ctx:
                    run_bandit(Path(tmpdir))

        self.assertIn("bandit", str(ctx.exception).lower())

    def test_raises_runtime_error_on_unexpected_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=["bandit", "-r", "-f", "json", "-q", "--", str(target.resolve(strict=True))],
                returncode=2,
                stdout="",
                stderr="Invalid target directory",
            )

            with patch("src.runners.bandit_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_bandit(target)

        self.assertIn("2", str(ctx.exception))

    def test_raises_runtime_error_on_invalid_json_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=["bandit", "-r", "-f", "json", "-q", "--", str(target.resolve(strict=True))],
                returncode=0,
                stdout="{not valid json",
                stderr="",
            )

            with patch("src.runners.bandit_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_bandit(target)

        self.assertIn("invalid json", str(ctx.exception).lower())

    def test_raises_runtime_error_when_exit_code_1_has_empty_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=["bandit", "-r", "-f", "json", "-q", "--", str(target.resolve(strict=True))],
                returncode=1,
                stdout="",
                stderr="internal bandit crash",
            )

            with patch("src.runners.bandit_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_bandit(target)

        self.assertIn("internal bandit crash", str(ctx.exception))

    def test_raises_value_error_when_bandit_reports_scan_errors(self) -> None:
        payload = {
            "errors": [{"filename": "broken.py", "reason": "syntax error while parsing AST"}],
            "results": [],
        }

        with self.assertRaises(ValueError) as ctx:
            parse_bandit_json(payload)

        self.assertIn("broken.py", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
