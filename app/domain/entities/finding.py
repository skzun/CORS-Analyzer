from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
import uuid


class FindingType(str, Enum):
    ORIGIN_REFLECTION = "ORIGIN_REFLECTION"
    ORIGIN_REFLECTION_CREDENTIALS = "ORIGIN_REFLECTION_CREDENTIALS"
    NULL_ORIGIN_ACCEPTED = "NULL_ORIGIN_ACCEPTED"
    NULL_ORIGIN_CREDENTIALS = "NULL_ORIGIN_CREDENTIALS"
    WILDCARD_WITH_CREDENTIALS = "WILDCARD_WITH_CREDENTIALS"
    WILDCARD_ORIGIN = "WILDCARD_ORIGIN"
    PREFLIGHT_DANGEROUS_METHODS = "PREFLIGHT_DANGEROUS_METHODS"
    PREFLIGHT_CUSTOM_HEADERS = "PREFLIGHT_CUSTOM_HEADERS"
    PREFLIGHT_MAX_AGE_EXCESSIVE = "PREFLIGHT_MAX_AGE_EXCESSIVE"
    HEADER_INJECTION_CRLF = "HEADER_INJECTION_CRLF"
    MULTIPLE_ORIGIN_FIRST_WINS = "MULTIPLE_ORIGIN_FIRST_WINS"
    TLD_WILDCARD = "TLD_WILDCARD"
    MISSING_VARY_ORIGIN = "MISSING_VARY_ORIGIN"

    PREFIX_MATCH = "PREFIX_MATCH"
    PREFIX_MATCH_CREDENTIALS = "PREFIX_MATCH_CREDENTIALS"
    SUFFIX_MATCH = "SUFFIX_MATCH"
    SUFFIX_MATCH_CREDENTIALS = "SUFFIX_MATCH_CREDENTIALS"
    SUBSTRING_MATCH = "SUBSTRING_MATCH"
    SUBSTRING_MATCH_CREDENTIALS = "SUBSTRING_MATCH_CREDENTIALS"
    NOT_ESCAPE_DOT = "NOT_ESCAPE_DOT"
    NOT_ESCAPE_DOT_CREDENTIALS = "NOT_ESCAPE_DOT_CREDENTIALS"
    SPECIAL_CHAR_BYPASS = "SPECIAL_CHAR_BYPASS"
    SPECIAL_CHAR_BYPASS_CREDENTIALS = "SPECIAL_CHAR_BYPASS_CREDENTIALS"
    THIRD_PARTY_TRUST = "THIRD_PARTY_TRUST"
    THIRD_PARTY_TRUST_CREDENTIALS = "THIRD_PARTY_TRUST_CREDENTIALS"
    HTTP_TRUST_HTTPS = "HTTP_TRUST_HTTPS"
    HTTP_TRUST_HTTPS_CREDENTIALS = "HTTP_TRUST_HTTPS_CREDENTIALS"
    TRUST_ANY_SUBDOMAIN = "TRUST_ANY_SUBDOMAIN"
    TRUST_ANY_SUBDOMAIN_CREDENTIALS = "TRUST_ANY_SUBDOMAIN_CREDENTIALS"

    EXPRESS_NULL_BYTE = "EXPRESS_NULL_BYTE"
    EXPRESS_PREFIX_MATCH = "EXPRESS_PREFIX_MATCH"
    EXPRESS_UNDERSCORE = "EXPRESS_UNDERSCORE"
    ASPNET_PARENTHESIS = "ASPNET_PARENTHESIS"
    SPRING_SEMICOLON = "SPRING_SEMICOLON"
    SPRING_PATH_SEPARATOR = "SPRING_PATH_SEPARATOR"
    SPRING_FRAGMENT = "SPRING_FRAGMENT"
    DJANGO_TRAILING_DOT = "DJANGO_TRAILING_DOT"
    DJANGO_CASE_BYPASS = "DJANGO_CASE_BYPASS"
    NGINX_NULL_BYTE = "NGINX_NULL_BYTE"
    CRLF_INJECTION = "CRLF_INJECTION"
    LF_INJECTION = "LF_INJECTION"
    GENERIC_PREFIX = "GENERIC_PREFIX"
    GENERIC_SUFFIX = "GENERIC_SUFFIX"
    GENERIC_SUBDOMAIN = "GENERIC_SUBDOMAIN"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ConfidenceLevel(str, Enum):
    INSECURE_CONFIG = "insecure_config"
    POTENTIALLY_EXPLOITABLE = "potentially_exploitable"
    CONFIRMED_EXPLOITABLE = "confirmed_exploitable"


@dataclass
class Finding:
    id: str = field(default_factory=lambda: f"finding-{uuid.uuid4().hex[:12]}")
    scan_id: str = ""
    type: FindingType = FindingType.ORIGIN_REFLECTION
    severity: Severity = Severity.HIGH
    confidence: ConfidenceLevel = ConfidenceLevel.POTENTIALLY_EXPLOITABLE
    title: str = ""
    description: str = ""
    evidence: str = ""
    cvss_score: float = 7.5
    cwe_id: str = "CWE-346"
    url: str = ""
    method: str = "GET"
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    framework: str = ""
    has_auth: bool = False
    auth_type: str = ""
    policy_hash: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
