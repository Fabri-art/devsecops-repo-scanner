import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.models import Finding, Severity
from src.runners.trivy_runner import parse_trivy_json, run_trivy

SAMPLE_TRIVY_PAYLOAD = {
    "SchemaVersion": 2,
    "ArtifactName": "repo",
    "ArtifactType": "filesystem",
    "Results": [
        {
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-35195",
                    "PkgName": "requests",
                    "InstalledVersion": "2.31.0",
                    "FixedVersion": "2.32.0",
                    "Severity": "CRITICAL",
                    "Title": "requests: Subsequent requests to the same host ignore cert verification",
                    "Description": "Requests Session object does not verify certificates when verify=False was previously set.",
                }
            ],
        },
        {
            "Target": "infra/main.tf",
            "Class": "config",
            "Type": "terraform",
            "Misconfigurations": [
                {
                    "Type": "Terraform Security Check",
                    "ID": "AVD-AWS-0086",
                    "AVDID": "AVD-AWS-0086",
                    "Title": "S3 Access block should block public ACL",
                    "Description": "S3 buckets should block public ACLs on buckets and any objects they contain.",
                    "Message": "No public access block so not blocking public acls",
                    "Resolution": "Enable blocking any PUT calls with a public ACL specified",
                    "Severity": "HIGH",
                    "Status": "FAIL",
                    "CauseMetadata": {
                        "Resource": "aws_s3_bucket.logs",
                        "StartLine": 14,
                        "EndLine": 19,
                    },
                }
            ],
        },
    ],
}


class TestParseTrivyJson(unittest.TestCase):
    def test_parses_vulnerabilities_and_misconfigurations(self) -> None:
        findings = parse_trivy_json(json.dumps(SAMPLE_TRIVY_PAYLOAD))

        self.assertEqual(
            findings,
            [
                Finding(
                    tool="trivy",
                    rule_id="CVE-2024-35195",
                    severity=Severity.CRITICAL,
                    title="requests: Subsequent requests to the same host ignore cert verification",
                    file_path="requirements.txt",
                    message="requests (2.31.0): Requests Session object does not verify certificates when verify=False was previously set.",
                    line=None,
                    remediation="Upgrade requests to 2.32.0",
                ),
                Finding(
                    tool="trivy",
                    rule_id="AVD-AWS-0086",
                    severity=Severity.HIGH,
                    title="S3 Access block should block public ACL",
                    file_path="infra/main.tf",
                    message="No public access block so not blocking public acls",
                    line=14,
                    remediation="Enable blocking any PUT calls with a public ACL specified",
                ),
            ],
        )

    def test_handles_missing_fixed_version_and_null_results(self) -> None:
        self.assertEqual(parse_trivy_json({"Results": None}), [])

        payload = {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2025-9999",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.1",
                            "Severity": "UNKNOWN",
                        }
                    ],
                }
            ]
        }

        findings = parse_trivy_json(payload)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.INFO)
        self.assertIsNone(findings[0].remediation)
        self.assertIn("openssl (3.0.1)", findings[0].message)

    def test_ignores_non_fail_misconfigurations_and_keeps_fail_or_missing_status(self) -> None:
        payload = {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        {
                            "ID": "DS-0002",
                            "Title": "Non-root user configured",
                            "Severity": "HIGH",
                            "Status": "PASS",
                        },
                        {
                            "ID": "DS-0026",
                            "Title": "Healthcheck exempted",
                            "Severity": "LOW",
                            "Status": "EXCEPTION",
                        },
                        {
                            "ID": "DS-0001",
                            "Title": "Latest tag used",
                            "Severity": "MEDIUM",
                            "Status": "FAIL",
                            "Message": "Avoid :latest tag.",
                        },
                        {
                            "ID": "DS-0099",
                            "Title": "Legacy entry without status",
                            "Severity": "LOW",
                            "Message": "Status key omitted.",
                        },
                    ],
                }
            ]
        }

        findings = parse_trivy_json(payload)

        self.assertEqual([f.rule_id for f in findings], ["DS-0001", "DS-0099"])

    def test_raises_value_error_for_invalid_container_types(self) -> None:
        invalid_payloads = [
            {"Results": "invalid"},
            {"Results": ["not-a-dict"]},
            {"Results": [{"Target": "a", "Vulnerabilities": "invalid"}]},
            {"Results": [{"Target": "a", "Vulnerabilities": ["not-a-dict"]}]},
            {"Results": [{"Target": "a", "Misconfigurations": "invalid"}]},
            {"Results": [{"Target": "a", "Misconfigurations": ["not-a-dict"]}]},
            {
                "Results": [
                    {
                        "Target": "Dockerfile",
                        "Misconfigurations": [
                            {"ID": "DS-1", "Status": "FAIL", "CauseMetadata": "not-a-dict"}
                        ],
                    }
                ]
            },
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    parse_trivy_json(payload)


class TestRunTrivy(unittest.TestCase):
    def test_runs_trivy_fs_and_parses_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "trivy",
                "fs",
                "--scanners",
                "vuln,misconfig",
                "--format",
                "json",
                "--quiet",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps(SAMPLE_TRIVY_PAYLOAD),
                stderr="",
            )

            with patch(
                "src.runners.trivy_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_trivy(target)

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)
        self.assertEqual(findings[1].rule_id, "AVD-AWS-0086")

    def test_resolves_hyphen_prefixed_target_after_end_of_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "-evil"
            target.mkdir()
            resolved = target.resolve(strict=True)
            expected_cmd = [
                "trivy",
                "fs",
                "--scanners",
                "vuln,misconfig",
                "--format",
                "json",
                "--quiet",
                "--",
                str(resolved),
            ]
            completed = subprocess.CompletedProcess(
                args=expected_cmd,
                returncode=0,
                stdout=json.dumps({"Results": []}),
                stderr="",
            )

            with patch(
                "src.runners.trivy_runner.subprocess.run", return_value=completed
            ) as mock_run:
                findings = run_trivy(target)

        mock_run.assert_called_once_with(
            expected_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(findings, [])

    def test_raises_clear_error_when_trivy_binary_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch(
                "src.runners.trivy_runner.subprocess.run", side_effect=FileNotFoundError
            ):
                with self.assertRaises(FileNotFoundError) as ctx:
                    run_trivy(Path(tmpdir))

        self.assertIn("trivy", str(ctx.exception).lower())

    def test_raises_runtime_error_on_nonzero_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=[
                    "trivy",
                    "fs",
                    "--scanners",
                    "vuln,misconfig",
                    "--format",
                    "json",
                    "--quiet",
                    "--",
                    str(target.resolve(strict=True)),
                ],
                returncode=1,
                stdout="",
                stderr="fatal error: target path does not exist",
            )

            with patch("src.runners.trivy_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_trivy(target)

        self.assertIn("1", str(ctx.exception))

    def test_raises_runtime_error_on_invalid_json_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir)
            completed = subprocess.CompletedProcess(
                args=[
                    "trivy",
                    "fs",
                    "--scanners",
                    "vuln,misconfig",
                    "--format",
                    "json",
                    "--quiet",
                    "--",
                    str(target.resolve(strict=True)),
                ],
                returncode=0,
                stdout="{not valid json",
                stderr="",
            )

            with patch("src.runners.trivy_runner.subprocess.run", return_value=completed):
                with self.assertRaises(RuntimeError) as ctx:
                    run_trivy(target)

        self.assertIn("invalid json", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
