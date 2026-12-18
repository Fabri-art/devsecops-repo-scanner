import unittest
from pathlib import Path

DOCKERFILE_PATH = Path(__file__).resolve().parent.parent / "Dockerfile"


class TestDockerfileSecurity(unittest.TestCase):
    def test_removes_global_git_safe_directory_and_hardens_runtime(self) -> None:
        content = DOCKERFILE_PATH.read_text(encoding="utf-8")

        self.assertNotIn("safe.directory", content)
        self.assertIn("SEMGREP_SEND_METRICS=off", content)
        self.assertIn("USER scanner", content)


if __name__ == "__main__":
    unittest.main()
