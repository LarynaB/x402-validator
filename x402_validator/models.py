"""Data structures for structured x402 validation results (Python 3.9+)."""

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class ValidationIssue:
    """A single validation error or warning with a JSON-path location."""

    code: str
    path: str
    message: str
    severity: str = "error"

    def to_dict(self) -> Dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass
class ValidationReport:
    """Aggregated validation outcome for an x402 payment-requirements payload."""

    issues: List[ValidationIssue] = field(default_factory=list)
    requirements_checked: int = 0

    @property
    def valid(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    @property
    def errors(self) -> List[ValidationIssue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> List[ValidationIssue]:
        return [i for i in self.issues if i.severity == "warning"]

    def add_error(self, code: str, path: str, message: str) -> None:
        self.issues.append(ValidationIssue(code=code, path=path, message=message, severity="error"))

    def add_warning(self, code: str, path: str, message: str) -> None:
        self.issues.append(ValidationIssue(code=code, path=path, message=message, severity="warning"))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "requirements_checked": self.requirements_checked,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "issues": [i.to_dict() for i in self.issues],
        }

    def format_text(self) -> str:
        if self.valid and not self.warnings:
            return f"VALID: {self.requirements_checked} payment requirement(s) passed all checks."
        lines: List[str] = []
        status = "VALID (with warnings)" if self.valid else "INVALID"
        lines.append(
            f"{status}: {len(self.errors)} error(s), {len(self.warnings)} warning(s) "
            f"across {self.requirements_checked} requirement(s)."
        )
        for item in self.issues:
            lines.append(f"  [{item.severity.upper()}] {item.path} ({item.code}): {item.message}")
        return "\n".join(lines)
