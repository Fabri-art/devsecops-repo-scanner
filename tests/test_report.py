import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src.cli import main
from src.models import Finding, Severity
from src.report import render_json, render_markdown, sort_findings

SAMPLE_FINDINGS = [
    Finding(
        tool="semgrep",
        rule_id="python.lang.security.audit.insecure-transport",
        severity=Severity.MEDIUM,
        title="insecure-transport",
        file_path="app/client.py",
        message="Detected requests call with verify=False.",
        line=18,
    ),
    Finding(
        tool="bandit",
        rule_id="B602",
        severity=Severity.HIGH,
        title="subprocess_popen_with_shell_equals_true",
        file_path="app/z_exec.py",
        message="subprocess call with shell=True identified.",
        line=13,
        remediation="Pass argument list with shell=False.",
    ),
    Finding(
        tool="trivy",
        rule_id="CVE-2024-35195",
        severity=Severity.CRITICAL,
        title="requests cert verification bypass",
        file_path="requirements.txt",
        message="requests (2.31.0): vulnerable dependency.",
        line=None,
        remediation="Upgrade requests to 2.32.0",
    ),
    Finding(
        tool="bandit",
        rule_id="B108",
        severity=Severity.HIGH,
        title="hardcoded_tmp_directory",
        file_path="app/a_cache.py",
        message="Probable insecure usage of temp file/directory.",
        line=5,
    ),
    Finding(
        tool="semgrep",
        rule_id="python.flask.security.xss",
        severity=Severity.HIGH,
        title="xss",
        file_path="app/routes.py",
        message="Unescaped user input in HTML response.",
        line=27,
    ),
]


class TestSortFindings(unittest.TestCase):
    def test_sorts_by_severity_desc_then_tool_and_file_path(self) -> None:
        original = list(SAMPLE_FINDINGS)

        ordered = sort_findings(original)

        self.assertEqual(
            [(f.severity, f.tool, f.file_path) for f in ordered],
            [
                (Severity.CRITICAL, "trivy", "requirements.txt"),
                (Severity.HIGH, "bandit", "app/a_cache.py"),
                (Severity.HIGH, "bandit", "app/z_exec.py"),
                (Severity.HIGH, "semgrep", "app/routes.py"),
                (Severity.MEDIUM, "semgrep", "app/client.py"),
            ],
        )
        self.assertEqual(original, SAMPLE_FINDINGS)


class TestRenderJson(unittest.TestCase):
    def test_renders_indented_json_with_severity_summary_and_sorted_findings(self) -> None:
        raw = render_json(SAMPLE_FINDINGS)
        parsed = json.loads(raw)

        self.assertIn("\n  ", raw)
        self.assertEqual(
            parsed["summary"],
            {
                "total": 5,
                "by_severity": {
                    "CRITICAL": 1,
                    "HIGH": 3,
                    "MEDIUM": 1,
                    "LOW": 0,
                    "INFO": 0,
                },
            },
        )
        self.assertEqual(
            [item["rule_id"] for item in parsed["findings"]],
            [
                "CVE-2024-35195",
                "B108",
                "B602",
                "python.flask.security.xss",
                "python.lang.security.audit.insecure-transport",
            ],
        )


class TestRenderMarkdown(unittest.TestCase):
    def test_renders_summary_table_and_ordered_finding_details(self) -> None:
        markdown = render_markdown(SAMPLE_FINDINGS, target="/repo/app")

        self.assertIn("/repo/app", markdown)
        self.assertIn("| CRITICAL | 1 |", markdown)
        self.assertIn("| HIGH | 3 |", markdown)
        self.assertIn("| MEDIUM | 1 |", markdown)
        self.assertIn("| LOW | 0 |", markdown)
        self.assertIn("| INFO | 0 |", markdown)
        self.assertIn("`requirements.txt`", markdown)
        self.assertIn("`app/z_exec.py:13`", markdown)
        self.assertIn("Upgrade requests to 2.32.0", markdown)
        self.assertLess(markdown.index("CVE-2024-35195"), markdown.index("B602"))
        self.assertLess(
            markdown.index("B602"),
            markdown.index("python.lang.security.audit.insecure-transport"),
        )

    def test_omits_remediation_line_when_absent_and_handles_empty_findings(self) -> None:
        single_no_remediation = [SAMPLE_FINDINGS[0]]
        markdown_single = render_markdown(single_no_remediation, target=".")
        self.assertNotIn("Remediation", markdown_single)

        markdown_empty = render_markdown([], target=".")
        self.assertIn("No security findings detected.", markdown_empty)


class TestCli(unittest.TestCase):
    def test_fails_closed_with_exit_code_2_and_reports_tool_errors_in_json(self) -> None:
        high_finding = SAMPLE_FINDINGS[1]
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                patch.dict(
                    "src.cli._RUNNERS",
                    {
                        "bandit": lambda _path: [high_finding],
                        "semgrep": lambda _path: (_ for _ in ()).throw(
                            FileNotFoundError("semgrep missing")
                        ),
                        "trivy": lambda _path: [],
                    },
                    clear=True,
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main([tmpdir, "--format", "json"])

        self.assertEqual(exit_code, 2)
        self.assertIn("semgrep", stderr.getvalue().lower())
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["summary"]["total"], 1)
        self.assertEqual(parsed["findings"][0]["rule_id"], "B602")
        self.assertEqual(
            parsed["tools"],
            [
                {"tool": "bandit", "status": "ok", "error": None},
                {"tool": "semgrep", "status": "error", "error": "semgrep missing"},
                {"tool": "trivy", "status": "ok", "error": None},
            ],
        )

    def test_allow_tool_failures_returns_exit_code_1_for_high_on_partial_failure(self) -> None:
        high_finding = SAMPLE_FINDINGS[1]
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                patch.dict(
                    "src.cli._RUNNERS",
                    {
                        "bandit": lambda _path: [high_finding],
                        "semgrep": lambda _path: (_ for _ in ()).throw(
                            FileNotFoundError("semgrep missing")
                        ),
                        "trivy": lambda _path: [],
                    },
                    clear=True,
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main([tmpdir, "--format", "json", "--allow-tool-failures"])

        self.assertEqual(exit_code, 1)
        self.assertIn("semgrep", stderr.getvalue().lower())
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["summary"]["total"], 1)
        self.assertEqual(parsed["tools"][1]["status"], "error")

    def test_returns_exit_code_2_when_all_tools_fail_even_with_allow_tool_failures(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                patch.dict(
                    "src.cli._RUNNERS",
                    {
                        "bandit": lambda _path: (_ for _ in ()).throw(
                            RuntimeError("bandit crashed")
                        ),
                        "semgrep": lambda _path: (_ for _ in ()).throw(
                            PermissionError("semgrep not executable")
                        ),
                    },
                    clear=True,
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main(
                    [tmpdir, "--tools", "bandit,semgrep", "--allow-tool-failures"]
                )

        self.assertEqual(exit_code, 2)
        output = stdout.getvalue()
        self.assertIn("## Tool Status", output)
        self.assertIn("bandit crashed", output)
        self.assertIn("semgrep not executable", output)

    def test_catches_os_error_and_includes_tool_status_in_markdown_report(self) -> None:
        medium_finding = SAMPLE_FINDINGS[0]
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as tmpdir:
            with (
                patch.dict(
                    "src.cli._RUNNERS",
                    {
                        "bandit": lambda _path: (_ for _ in ()).throw(
                            PermissionError("permission denied")
                        ),
                        "semgrep": lambda _path: [medium_finding],
                    },
                    clear=True,
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main([tmpdir, "--tools", "bandit,semgrep", "--format", "markdown"])

        self.assertEqual(exit_code, 2)
        self.assertIn("permission denied", stderr.getvalue().lower())
        markdown = stdout.getvalue()
        self.assertIn("## Tool Status", markdown)
        self.assertIn("| `bandit` | `error` | permission denied |", markdown)
        self.assertIn("| `semgrep` | `ok` | - |", markdown)

    def test_returns_exit_code_0_for_medium_only_and_writes_output_file(self) -> None:
        medium_finding = SAMPLE_FINDINGS[0]
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as tmpdir:
            output_file = Path(tmpdir) / "reports" / "scan.md"
            with (
                patch.dict(
                    "src.cli._RUNNERS",
                    {
                        "semgrep": lambda _path: [medium_finding],
                    },
                    clear=True,
                ),
                redirect_stderr(stderr),
            ):
                exit_code = main(
                    [
                        tmpdir,
                        "--format",
                        "markdown",
                        "--tools",
                        "semgrep",
                        "--output",
                        str(output_file),
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertTrue(output_file.exists())
            content = output_file.read_text(encoding="utf-8")
            self.assertIn("insecure-transport", content)
            self.assertIn("## Tool Status", content)
            self.assertIn("| `semgrep` | `ok` | - |", content)


if __name__ == "__main__":
    unittest.main()
