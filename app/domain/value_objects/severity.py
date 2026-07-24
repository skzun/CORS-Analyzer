from enum import Enum


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def cvss_base(self) -> float:
        return {
            SeverityLevel.CRITICAL: 9.8,
            SeverityLevel.HIGH: 7.5,
            SeverityLevel.MEDIUM: 5.3,
            SeverityLevel.LOW: 3.7,
            SeverityLevel.INFO: 0.0,
        }[self]

    @property
    def cwe_default(self) -> str:
        return {
            SeverityLevel.CRITICAL: "CWE-346",
            SeverityLevel.HIGH: "CWE-346",
            SeverityLevel.MEDIUM: "CWE-284",
            SeverityLevel.LOW: "CWE-284",
            SeverityLevel.INFO: "",
        }[self]

    @staticmethod
    def from_cvss(score: float) -> "SeverityLevel":
        if score >= 9.0:
            return SeverityLevel.CRITICAL
        if score >= 7.0:
            return SeverityLevel.HIGH
        if score >= 4.0:
            return SeverityLevel.MEDIUM
        if score >= 0.1:
            return SeverityLevel.LOW
        return SeverityLevel.INFO
