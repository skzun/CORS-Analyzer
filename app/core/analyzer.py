import re
from typing import Optional
from app.domain.value_objects.origin import Origin
from app.domain.value_objects.cors_header import CorsHeaders
from app.domain.entities.finding import Finding, FindingType, Severity, ConfidenceLevel
from app.core.parser import (
    parse_cors_headers, parse_origin, is_origin_reflection,
    has_wildcard_with_credentials, is_dangerous_method, excessive_max_age,
    origin_matches_pattern,
)
from app.core.classification import (
    classify_finding, detection_to_exploitability, is_credential_type,
    INSECURE_CONFIG_TYPES,
)
from app.core.framework_detector import FrameworkDetector
from app.core.policy_grouper import hash_cors_policy


class CorsAnalyzer:
    FINDING_DEFINITIONS: dict[str, dict] = {
        "ORIGIN_REFLECTION": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "ORIGIN_REFLECTION_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "NULL_ORIGIN_ACCEPTED": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "NULL_ORIGIN_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "WILDCARD_WITH_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "WILDCARD_ORIGIN": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "PREFLIGHT_DANGEROUS_METHODS": {"severity": Severity.HIGH, "cvss": 8.1, "cwe": "CWE-284"},
        "PREFLIGHT_MAX_AGE_EXCESSIVE": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "HEADER_INJECTION_CRLF": {"severity": Severity.CRITICAL, "cvss": 9.1, "cwe": "CWE-113"},
        "MULTIPLE_ORIGIN_FIRST_WINS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "TLD_WILDCARD": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "MISSING_VARY_ORIGIN": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},

        "PREFIX_MATCH": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "PREFIX_MATCH_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "SUFFIX_MATCH": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "SUFFIX_MATCH_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "SUBSTRING_MATCH": {"severity": Severity.MEDIUM, "cvss": 6.1, "cwe": "CWE-346"},
        "SUBSTRING_MATCH_CREDENTIALS": {"severity": Severity.HIGH, "cvss": 8.2, "cwe": "CWE-346"},
        "NOT_ESCAPE_DOT": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "NOT_ESCAPE_DOT_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "SPECIAL_CHAR_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "SPECIAL_CHAR_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "THIRD_PARTY_TRUST": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "THIRD_PARTY_TRUST_CREDENTIALS": {"severity": Severity.HIGH, "cvss": 8.1, "cwe": "CWE-346"},
        "HTTP_TRUST_HTTPS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "HTTP_TRUST_HTTPS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "TRUST_ANY_SUBDOMAIN": {"severity": Severity.HIGH, "cvss": 8.1, "cwe": "CWE-346"},
        "TRUST_ANY_SUBDOMAIN_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},

        "EXPRESS_NULL_BYTE": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "EXPRESS_PREFIX_MATCH": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "EXPRESS_UNDERSCORE": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "ASPNET_PARENTHESIS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "SPRING_SEMICOLON": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "SPRING_PATH_SEPARATOR": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "SPRING_FRAGMENT": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "DJANGO_TRAILING_DOT": {"severity": Severity.MEDIUM, "cvss": 6.1, "cwe": "CWE-346"},
        "DJANGO_CASE_BYPASS": {"severity": Severity.MEDIUM, "cvss": 6.1, "cwe": "CWE-346"},
        "NGINX_NULL_BYTE": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "CRLF_INJECTION": {"severity": Severity.CRITICAL, "cvss": 9.1, "cwe": "CWE-113"},
        "LF_INJECTION": {"severity": Severity.CRITICAL, "cvss": 9.1, "cwe": "CWE-113"},
        "GENERIC_PREFIX": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "GENERIC_SUFFIX": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "GENERIC_SUBDOMAIN": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},

        "USERINFO_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "USERINFO_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "PORT_TRUST_BYPASS": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "PORT_TRUST_BYPASS_CREDENTIALS": {"severity": Severity.HIGH, "cvss": 8.1, "cwe": "CWE-346"},
        "ENCODED_CHAR_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "ENCODED_CHAR_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "DOUBLE_ENCODED_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "DOUBLE_ENCODED_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "UNICODE_BYPASS": {"severity": Severity.MEDIUM, "cvss": 6.1, "cwe": "CWE-346"},
        "UNICODE_BYPASS_CREDENTIALS": {"severity": Severity.HIGH, "cvss": 8.2, "cwe": "CWE-346"},
        "IP_LOOPBACK_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "IP_LOOPBACK_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "IPV6_LOOPBACK_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "IPV6_LOOPBACK_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "QUERY_STRING_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "QUERY_STRING_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "FRAGMENT_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "FRAGMENT_BYPASS_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
        "CASE_BYPASS": {"severity": Severity.MEDIUM, "cvss": 6.1, "cwe": "CWE-346"},
        "CASE_BYPASS_CREDENTIALS": {"severity": Severity.HIGH, "cvss": 8.2, "cwe": "CWE-346"},
        "PROXY_HEADER_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "REDIRECT_CORS_BYPASS": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
        "CACHE_POISONING_RISK": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "JSONP_ENDPOINT": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-346"},
        "CSP_WEAK": {"severity": Severity.LOW, "cvss": 3.7, "cwe": "CWE-693"},
        "SAMESITE_NONE": {"severity": Severity.MEDIUM, "cvss": 5.3, "cwe": "CWE-1275"},
    }

    TYPE_MAP: dict[str, str] = {
        "REFLECT_ORIGIN": "ORIGIN_REFLECTION",
        "REFLECT_ANY_ORIGIN": "ORIGIN_REFLECTION",
        "PREFIX_MATCH": "PREFIX_MATCH",
        "SUFFIX_MATCH": "SUFFIX_MATCH",
        "SUBSTRING_MATCH": "SUBSTRING_MATCH",
        "NOT_ESCAPE_DOT": "NOT_ESCAPE_DOT",
        "SPECIAL_CHAR_BYPASS": "SPECIAL_CHAR_BYPASS",
        "THIRD_PARTY_TRUST": "THIRD_PARTY_TRUST",
        "HTTP_TRUST_HTTPS": "HTTP_TRUST_HTTPS",
        "TRUST_NULL": "NULL_ORIGIN_ACCEPTED",
        "TRUST_ANY_SUBDOMAIN": "TRUST_ANY_SUBDOMAIN",
        "PREFLIGHT": "PREFLIGHT_DANGEROUS_METHODS",
        "USERINFO_BYPASS": "USERINFO_BYPASS",
        "PORT_TRUST_BYPASS": "PORT_TRUST_BYPASS",
        "ENCODED_CHAR_BYPASS": "ENCODED_CHAR_BYPASS",
        "DOUBLE_ENCODED_BYPASS": "DOUBLE_ENCODED_BYPASS",
        "UNICODE_BYPASS": "UNICODE_BYPASS",
        "IP_LOOPBACK_BYPASS": "IP_LOOPBACK_BYPASS",
        "IPV6_LOOPBACK_BYPASS": "IPV6_LOOPBACK_BYPASS",
        "QUERY_STRING_BYPASS": "QUERY_STRING_BYPASS",
        "FRAGMENT_BYPASS": "FRAGMENT_BYPASS",
        "CASE_BYPASS": "CASE_BYPASS",
    }

    def __init__(self):
        self._framework_detector = FrameworkDetector()

    def detect_framework(self, response_headers: dict[str, str]) -> Optional[str]:
        info = self._framework_detector.detect(response_headers)
        return info.name if info else ""

    def analyze(
        self, url: str, request_headers: dict[str, str],
        response_headers: dict[str, str], method: str = "GET",
        scan_id: str = "", origin_type: str = "",
    ) -> list[Finding]:
        cors = parse_cors_headers(response_headers)
        findings: list[Finding] = []

        if not cors.has_cors_headers():
            return findings

        origin_value = request_headers.get("Origin", "")
        origin = parse_origin(origin_value) if origin_value else None
        acao = cors.allow_origin

        # Auth detection from response
        has_auth = self._detect_auth(response_headers)
        auth_type = self._detect_auth_type(response_headers)

        # Framework detection
        framework = self.detect_framework(response_headers)

        # Policy hash
        policy_hash = hash_cors_policy(response_headers)

        # Deduplication set: only one finding per (policy_hash, type)
        seen: set[tuple[str, str]] = set()

        def _add(finding: Finding):
            # Use .value (plain string) instead of str(finding.type), which
            # returns the enum repr "FindingType.X" under Python 3.11+ and
            # would break dedup keys against plain-string comparisons.
            ftype_val = finding.type.value if hasattr(finding.type, "value") else str(finding.type)
            key = (finding.policy_hash, ftype_val)
            if key not in seen:
                seen.add(key)
                findings.append(finding)

        # 1. Check wildcard FIRST (most critical, covers all origins)
        has_wildcard = False
        for f in self._check_wildcard_issues(cors, url, method, scan_id):
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            # Pass the plain-string type value to detection_to_exploitability;
            # str(f.type) returns the enum repr "FindingType.X" under Python
            # 3.11+ which would never match INSECURE_CONFIG_TYPES.
            f.confidence = detection_to_exploitability(
                f.type.value if hasattr(f.type, "value") else str(f.type),
                cors.allow_credentials, has_auth,
            )
            _add(f)
            has_wildcard = True

        # 2. Check origin reflection ONLY if NOT wildcard (wildcard already implies all origins accepted)
        if not has_wildcard and origin and acao:
            if is_origin_reflection(origin, acao) or origin.value.lower() == acao.lower():
                if origin.is_null and acao.lower() == "null":
                    base_type = "NULL_ORIGIN_ACCEPTED"
                else:
                    base_type = self.TYPE_MAP.get(origin_type, "ORIGIN_REFLECTION")

                allow_creds = cors.allow_credentials
                if allow_creds:
                    cred_type = f"{base_type}_CREDENTIALS" if base_type != "NULL_ORIGIN_ACCEPTED" else "NULL_ORIGIN_CREDENTIALS"
                    if cred_type in self.FINDING_DEFINITIONS:
                        f = self._make_finding(cred_type, url, method, scan_id, {}, {})
                        f.framework = framework
                        f.has_auth = has_auth
                        f.auth_type = auth_type
                        f.policy_hash = policy_hash
                        f.confidence = detection_to_exploitability(cred_type, allow_creds, has_auth)
                        _add(f)
                else:
                    f = self._make_finding(base_type, url, method, scan_id, {}, {})
                    f.framework = framework
                    f.has_auth = has_auth
                    f.auth_type = auth_type
                    f.policy_hash = policy_hash
                    f.confidence = detection_to_exploitability(base_type, allow_creds, has_auth)
                    _add(f)

        # Check for null origin in ACAO header (passive)
        if acao and acao == "null" and (not origin or origin.value != "null"):
            if cors.allow_credentials:
                f = self._make_finding("NULL_ORIGIN_CREDENTIALS", url, method, scan_id, {}, {})
            else:
                f = self._make_finding("NULL_ORIGIN_ACCEPTED", url, method, scan_id, {}, {})
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = detection_to_exploitability(
                f.type.value if hasattr(f.type, "value") else str(f.type),
                cors.allow_credentials, has_auth,
            )
            _add(f)

        # Preflight checks
        for f in self._check_preflight_issues(cors, method, url, scan_id):
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = detection_to_exploitability(
                f.type.value if hasattr(f.type, "value") else str(f.type),
                cors.allow_credentials, has_auth,
            )
            _add(f)

        # Passive: CRLF injection
        if origin and origin.has_crlf():
            f = self._make_finding("HEADER_INJECTION_CRLF", url, method, scan_id, {}, {})
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = ConfidenceLevel.INSECURE_CONFIG
            _add(f)

        # Passive: TLD wildcard match
        if origin and acao and self._is_multi_level_wildcard_match(origin, acao):
            f = self._make_finding("TLD_WILDCARD", url, method, scan_id, {}, {})
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = ConfidenceLevel.INSECURE_CONFIG
            _add(f)

        # Passive: missing Vary header
        if not cors.has_vary_origin and acao and acao != "*":
            f = self._make_finding("MISSING_VARY_ORIGIN", url, method, scan_id, {}, {})
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = ConfidenceLevel.POTENTIALLY_EXPLOITABLE
            _add(f)

        # Cache poisoning risk: dynamic ACAO + no Vary + cache headers
        if acao and not cors.has_vary_origin:
            cache_hdrs = self._get_cache_headers(response_headers)
            if cache_hdrs:
                f = self._make_finding("CACHE_POISONING_RISK", url, method, scan_id, {}, {})
                f.framework = framework
                f.has_auth = has_auth
                f.auth_type = auth_type
                f.policy_hash = policy_hash
                f.confidence = ConfidenceLevel.INSECURE_CONFIG
                f.evidence = cache_hdrs
                _add(f)

        # CSP analysis
        csp = self._check_csp(response_headers)
        if csp:
            f = self._make_finding("CSP_WEAK", url, method, scan_id, {}, {})
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = ConfidenceLevel.POTENTIALLY_EXPLOITABLE
            f.evidence = csp
            _add(f)

        # SameSite=None analysis
        samesite = self._check_samesite(response_headers)
        if samesite:
            f = self._make_finding("SAMESITE_NONE", url, method, scan_id, {}, {})
            f.framework = framework
            f.has_auth = has_auth
            f.auth_type = auth_type
            f.policy_hash = policy_hash
            f.confidence = ConfidenceLevel.POTENTIALLY_EXPLOITABLE
            f.evidence = samesite
            _add(f)

        return findings

    def _detect_auth(self, response_headers: dict[str, str]) -> bool:
        headers_lower = {k.lower(): v for k, v in response_headers.items()}
        if "set-cookie" in headers_lower:
            return True
        auth_hdr = headers_lower.get("authorization", "")
        if auth_hdr and auth_hdr.startswith(("Bearer ", "Basic ", "Digest ")):
            return True
        if "x-auth-token" in headers_lower:
            return True
        if "x-csrf-token" in headers_lower:
            return True
        return False

    def _detect_auth_type(self, response_headers: dict[str, str]) -> str:
        headers_lower = {k.lower(): v for k, v in response_headers.items()}
        if "set-cookie" in headers_lower:
            cookie_val = headers_lower["set-cookie"].lower()
            if any(s in cookie_val for s in ["session", "sess", "sid", "token", "jwt"]):
                return "session"
            return "cookie"
        auth_hdr = headers_lower.get("authorization", "")
        if auth_hdr.startswith("Bearer "):
            return "jwt"
        if auth_hdr.startswith("Basic "):
            return "basic_auth"
        if auth_hdr.startswith("Digest "):
            return "digest_auth"
        if "x-auth-token" in headers_lower:
            return "token"
        return ""

    def _check_wildcard_issues(self, cors: CorsHeaders, url: str, method: str, scan_id: str) -> list[Finding]:
        findings = []
        if has_wildcard_with_credentials(cors):
            findings.append(self._make_finding("WILDCARD_WITH_CREDENTIALS", url, method, scan_id, {}, {}))
        elif cors.allow_origin == "*":
            findings.append(self._make_finding("WILDCARD_ORIGIN", url, method, scan_id, {}, {}))
        return findings

    def _check_preflight_issues(self, cors: CorsHeaders, method: str, url: str, scan_id: str) -> list[Finding]:
        findings = []
        if method.upper() == "OPTIONS":
            dangerous = [m for m in cors.allow_methods if is_dangerous_method(m)]
            if dangerous:
                findings.append(self._make_finding("PREFLIGHT_DANGEROUS_METHODS", url, method, scan_id, {}, {}))
        if excessive_max_age(cors.max_age):
            findings.append(self._make_finding("PREFLIGHT_MAX_AGE_EXCESSIVE", url, method, scan_id, {}, {}))
        return findings

    def _is_multi_level_wildcard_match(self, origin: Origin, acao: str) -> bool:
        if not acao.startswith("*."):
            return False
        domain_part = acao[2:]
        if not domain_part:
            return False
        return origin.hostname.endswith("." + domain_part)

    def _get_cache_headers(self, response_headers: dict[str, str]) -> str:
        headers_lower = {k.lower(): v for k, v in response_headers.items()}
        parts = []
        cc = headers_lower.get("cache-control", "")
        if "public" in cc:
            parts.append(f"Cache-Control: {cc}")
        if "s-maxage" in cc or "max-age" in cc:
            parts.append(f"Cache-Control: {cc}")
        age = headers_lower.get("age", "")
        if age:
            parts.append(f"Age: {age}")
        return "; ".join(parts) if parts else ""

    def _check_csp(self, response_headers: dict[str, str]) -> Optional[str]:
        headers_lower = {k.lower(): v for k, v in response_headers.items()}
        csp = headers_lower.get("content-security-policy", "")
        if not csp:
            return "no CSP header"
        if "default-src 'none'" in csp:
            return None
        if "default-src *" in csp or "default-src *." in csp:
            return "permissive default-src"
        if "unsafe-inline" in csp:
            return "unsafe-inline present"
        if "unsafe-eval" in csp:
            return "unsafe-eval present"
        return None

    def _check_samesite(self, response_headers: dict[str, str]) -> str:
        headers_lower = {k.lower(): v for k, v in response_headers.items()}
        cookie = headers_lower.get("set-cookie", "")
        if not cookie:
            return ""
        if "samesite=none" in cookie.lower() and "secure" not in cookie.lower():
            return "SameSite=None without Secure"
        return ""

    def check_jsonp(self, response_content: str, callback_param: str = "test") -> bool:
        pattern = f"{callback_param}\\s*\\(.*\\)\\s*;?\\s*$"
        trimmed = response_content.strip()
        return bool(re.match(pattern, trimmed, re.DOTALL))

    def check_redirect_cors(self, status_code: int, response_headers: dict[str, str]) -> bool:
        if status_code in (301, 302, 307, 308):
            acao = response_headers.get("access-control-allow-origin", "")
            return bool(acao)
        return False

    def _make_finding(self, finding_type: str, url: str, method: str, scan_id: str, request_headers: dict[str, str], response_headers: dict[str, str]) -> Finding:
        definition = self.FINDING_DEFINITIONS.get(finding_type, {"severity": Severity.MEDIUM, "cvss": 5.0, "cwe": "CWE-346"})
        return Finding(
            type=finding_type,
            severity=definition["severity"],
            cvss_score=definition["cvss"],
            cwe_id=definition["cwe"],
            url=url,
            method=method,
            scan_id=scan_id,
            request_headers=request_headers,
            response_headers=response_headers,
        )
