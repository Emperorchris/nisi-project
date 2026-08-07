from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class Finding:
    vulnerability_type: str
    severity: str  # Critical, High, Medium, Low, Info
    title: str
    description: str
    evidence: str
    remediation: str
    url_tested: str


class BaseScanner(ABC):
    def __init__(self, target_url: str):
        self.target_url = target_url
        self.findings: list[Finding] = []

    @abstractmethod
    def scan(self) -> list[Finding]:
        """Run the scan and return findings."""
        pass
