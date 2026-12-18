from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

ToolName = Literal["bandit", "semgrep", "trivy"]
ToolRunStatus = Literal["ok", "error"]

_SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        return _SEVERITY_WEIGHTS[self.value]


@dataclass(frozen=True)
class Finding:
    tool: ToolName
    rule_id: str
    severity: Severity
    title: str
    file_path: str
    message: str
    line: int | None = None
    remediation: str | None = None

    def to_dict(self) -> dict[str, str | int | None]:
        return {
            "tool": self.tool,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "file_path": self.file_path,
            "message": self.message,
            "line": self.line,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class ToolExecution:
    tool: ToolName
    status: ToolRunStatus
    error: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "tool": self.tool,
            "status": self.status,
            "error": self.error,
        }
