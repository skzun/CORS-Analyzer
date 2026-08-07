"""Group endpoints by their CORS policy to avoid repetitive findings."""

import hashlib
import json
from typing import Optional


def hash_cors_policy(response_headers: dict[str, str]) -> str:
    """Create a hash of relevant CORS headers to identify unique policies."""
    relevant_keys = {
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-max-age",
        "vary",
    }
    policy = {}
    for k, v in response_headers.items():
        if k.lower() in relevant_keys:
            policy[k.lower()] = v
    raw = json.dumps(policy, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class PolicyGroup:
    def __init__(self, policy_hash: str, headers: dict[str, str]):
        self.policy_hash = policy_hash
        self.representative_headers = headers
        self.endpoints: list[str] = []
        self.findings: list = []
        self.framework: str = ""

    def add_endpoint(self, url: str) -> None:
        if url not in self.endpoints:
            self.endpoints.append(url)

    def merge_finding(self, finding) -> None:
        existing = {f.type for f in self.findings}
        if finding.type not in existing:
            self.findings.append(finding)

    @property
    def endpoint_count(self) -> int:
        return len(self.endpoints)

    def to_dict(self) -> dict:
        return {
            "policy_hash": self.policy_hash,
            "endpoints": self.endpoints,
            "endpoint_count": self.endpoint_count,
            "findings": [{
                # .value yields the plain string for the (str, Enum) type;
                # str(f.type) returns the enum repr "FindingType.X" on
                # Python 3.11+ which would corrupt downstream JSON consumers.
                "type": f.type.value if hasattr(f.type, "value") else str(f.type),
                "severity": str(f.severity),
                "confidence": str(f.confidence),
            } for f in self.findings],
            "framework": self.framework,
            "representative_acao": self.representative_headers.get("access-control-allow-origin", ""),
            "representative_credentials": self.representative_headers.get("access-control-allow-credentials", ""),
        }


class PolicyGrouper:
    def __init__(self):
        self._groups: dict[str, PolicyGroup] = {}

    def add_result(
        self, url: str, response_headers: dict[str, str],
        findings: list, framework: str = "",
    ) -> str:
        policy_hash = hash_cors_policy(response_headers)
        if policy_hash not in self._groups:
            self._groups[policy_hash] = PolicyGroup(policy_hash, response_headers)
        group = self._groups[policy_hash]
        group.add_endpoint(url)
        for f in findings:
            group.merge_finding(f)
        if framework and not group.framework:
            group.framework = framework
        return policy_hash

    def get_groups(self) -> list[PolicyGroup]:
        return list(self._groups.values())

    def clear(self) -> None:
        self._groups.clear()
