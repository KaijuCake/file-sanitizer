"""Findings and reports produced by scans and cleans."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0  # worth knowing, not a problem (e.g. a hyperlink, an ICC profile)
    LOW = 1  # privacy leak or tracking (metadata, GPS, invisible characters)
    MEDIUM = 2  # suspicious content (remote loads, hidden text, possible prompt injection)
    HIGH = 3  # likely hostile (macros, scripts, appended payloads, malware signatures)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name.lower()


@dataclass
class Finding:
    severity: Severity
    category: str
    message: str
    detail: dict[str, Any] = field(default_factory=dict)
    removed: bool = False  # set by clean when the item was taken out

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d


@dataclass
class FileReport:
    path: str
    detected_type: str = "unknown"
    findings: list[Finding] = field(default_factory=list)
    output: str | None = None
    action: str = "scanned"  # scanned | cleaned | copied | skipped | error
    error: str | None = None

    def add(self, severity: Severity, category: str, message: str, **detail: Any) -> Finding:
        f = Finding(severity, category, message, detail)
        self.findings.append(f)
        return f

    def mark_removed(self, *categories: str) -> None:
        for f in self.findings:
            if f.category in categories:
                f.removed = True

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    def has(self, category: str) -> bool:
        return any(f.category == category for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "detected_type": self.detected_type,
            "action": self.action,
            "output": self.output,
            "error": self.error,
            "max_severity": str(self.max_severity) if self.findings else None,
            "findings": [f.to_dict() for f in self.findings],
        }
