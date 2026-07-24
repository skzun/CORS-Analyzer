"""Three-tier classification for CORS findings.

Tiers:
  INSECURE_CONFIG  - Policy is inherently dangerous regardless of auth
  POTENTIALLY_EXPLOITABLE - Policy reflects attacker origins but needs user interaction/auth
  CONFIRMED_EXPLOITABLE - Verified via browser or auth correlation that exploitation works
"""

from enum import Enum


class ConfidenceLevel(str, Enum):
    INSECURE_CONFIG = "insecure_config"
    POTENTIALLY_EXPLOITABLE = "potentially_exploitable"
    CONFIRMED_EXPLOITABLE = "confirmed_exploitable"


# Finding types that are always insecure regardless of auth
INSECURE_CONFIG_TYPES: set[str] = {
    "WILDCARD_WITH_CREDENTIALS",
    "WILDCARD_ORIGIN",
    "NULL_ORIGIN_ACCEPTED",
    "NULL_ORIGIN_CREDENTIALS",
    "HEADER_INJECTION_CRLF",
    "TLD_WILDCARD",
    "PREFLIGHT_DANGEROUS_METHODS",
    "PREFLIGHT_CUSTOM_HEADERS",
    "PREFLIGHT_MAX_AGE_EXCESSIVE",
    "MULTIPLE_ORIGIN_FIRST_WINS",
    "PROXY_HEADER_BYPASS",
    "REDIRECT_CORS_BYPASS",
    "CACHE_POISONING_RISK",
    "CRLF_INJECTION",
    "LF_INJECTION",
}

# Finding types that require credentials/auth to be exploitable
CREDENTIAL_DEPENDENT_TYPES: set[str] = {
    "ORIGIN_REFLECTION",
    "ORIGIN_REFLECTION_CREDENTIALS",
    "PREFIX_MATCH",
    "PREFIX_MATCH_CREDENTIALS",
    "SUFFIX_MATCH",
    "SUFFIX_MATCH_CREDENTIALS",
    "SUBSTRING_MATCH",
    "SUBSTRING_MATCH_CREDENTIALS",
    "NOT_ESCAPE_DOT",
    "NOT_ESCAPE_DOT_CREDENTIALS",
    "SPECIAL_CHAR_BYPASS",
    "SPECIAL_CHAR_BYPASS_CREDENTIALS",
    "THIRD_PARTY_TRUST",
    "THIRD_PARTY_TRUST_CREDENTIALS",
    "HTTP_TRUST_HTTPS",
    "HTTP_TRUST_HTTPS_CREDENTIALS",
    "TRUST_ANY_SUBDOMAIN",
    "TRUST_ANY_SUBDOMAIN_CREDENTIALS",
    "REGEX_BYPASS_SUFFIX",
    "REGEX_BYPASS_PREFIX",
    "USERINFO_BYPASS",
    "USERINFO_BYPASS_CREDENTIALS",
    "PORT_TRUST_BYPASS",
    "PORT_TRUST_BYPASS_CREDENTIALS",
    "ENCODED_CHAR_BYPASS",
    "ENCODED_CHAR_BYPASS_CREDENTIALS",
    "DOUBLE_ENCODED_BYPASS",
    "DOUBLE_ENCODED_BYPASS_CREDENTIALS",
    "UNICODE_BYPASS",
    "UNICODE_BYPASS_CREDENTIALS",
    "IP_LOOPBACK_BYPASS",
    "IP_LOOPBACK_BYPASS_CREDENTIALS",
    "IPV6_LOOPBACK_BYPASS",
    "IPV6_LOOPBACK_BYPASS_CREDENTIALS",
    "QUERY_STRING_BYPASS",
    "QUERY_STRING_BYPASS_CREDENTIALS",
    "FRAGMENT_BYPASS",
    "FRAGMENT_BYPASS_CREDENTIALS",
    "CASE_BYPASS",
    "CASE_BYPASS_CREDENTIALS",
    # Framework-specific bypass types
    "EXPRESS_NULL_BYTE",
    "EXPRESS_PREFIX_MATCH",
    "EXPRESS_UNDERSCORE",
    "ASPNET_PARENTHESIS",
    "ASPNET_PARENTHESIS_OPEN",
    "ASPNET_COLON_BYPASS",
    "SPRING_SEMICOLON",
    "SPRING_PATH_SEPARATOR",
    "SPRING_FRAGMENT",
    "DJANGO_TRAILING_DOT",
    "DJANGO_CASE_BYPASS",
    "GIN_TRAILING_DOT",
    "GIN_COLON_BYPASS",
    "RAILS_NULL_BYTE",
    "NGINX_NULL_BYTE",
    "GENERIC_PREFIX",
    "GENERIC_SUFFIX",
    "GENERIC_SUBDOMAIN",
}

# Finding types that are always potentially exploitable (need context)
POTENTIALLY_EXPLOITABLE_TYPES: set[str] = {
    "MISSING_VARY_ORIGIN",
    "JSONP_ENDPOINT",
    "CSP_WEAK",
    "SAMESITE_NONE",
}

EXPLOITABILITY_BY_TYPE: dict[str, ConfidenceLevel] = {}

for t in INSECURE_CONFIG_TYPES:
    EXPLOITABILITY_BY_TYPE[t] = ConfidenceLevel.INSECURE_CONFIG

for t in CREDENTIAL_DEPENDENT_TYPES:
    EXPLOITABILITY_BY_TYPE[t] = ConfidenceLevel.POTENTIALLY_EXPLOITABLE

for t in POTENTIALLY_EXPLOITABLE_TYPES:
    EXPLOITABILITY_BY_TYPE[t] = ConfidenceLevel.POTENTIALLY_EXPLOITABLE


def classify_finding(finding_type: str, has_auth: bool = False, browser_confirmed: bool = False) -> ConfidenceLevel:
    """Classify a finding into one of three confidence levels."""
    base = EXPLOITABILITY_BY_TYPE.get(finding_type, ConfidenceLevel.POTENTIALLY_EXPLOITABLE)

    if browser_confirmed:
        return ConfidenceLevel.CONFIRMED_EXPLOITABLE

    if base == ConfidenceLevel.POTENTIALLY_EXPLOITABLE and has_auth:
        return ConfidenceLevel.CONFIRMED_EXPLOITABLE

    return base


def is_credential_type(finding_type: str) -> bool:
    """Check if a finding type involves credentials (excludes wildcard_with_credentials which is insecure_config)."""
    if finding_type == "WILDCARD_WITH_CREDENTIALS":
        return False
    return finding_type.endswith("_CREDENTIALS")


def detection_to_exploitability(
    finding_type: str, allow_credentials: bool, has_session: bool = False
) -> ConfidenceLevel:
    """Map a detection finding type to exploitability level."""
    if finding_type in INSECURE_CONFIG_TYPES:
        return ConfidenceLevel.INSECURE_CONFIG

    if allow_credentials and has_session:
        return ConfidenceLevel.CONFIRMED_EXPLOITABLE

    if allow_credentials:
        return ConfidenceLevel.POTENTIALLY_EXPLOITABLE

    return ConfidenceLevel.POTENTIALLY_EXPLOITABLE
