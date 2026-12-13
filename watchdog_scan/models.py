from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        return (Severity.INFO, Severity.WARNING, Severity.CRITICAL).index(self)


@dataclass
class Finding:
    severity: Severity
    scanner: str
    file_path: str
    line: int
    description: str
    context: str = ""
    reasoning: str = ""
    column: int = 0
    false_positive: bool = False

    def __post_init__(self):
        self.file_path = self.file_path.replace("\\", "/").removeprefix("./")

    @property
    def identity(self) -> tuple[str, int, int, str, str]:
        """Stable across reporters and severity changes, even for one-line bundles."""
        return self.file_path, self.line, self.column, self.scanner, self.description
