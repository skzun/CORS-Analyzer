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

# Finding types that represent origin-specific reflection / bypass behavior.
# When a server reflects a high proportion of tested origins, these are
# collapsed into a single ORIGIN_REFLECTION finding in scan_service.
# NOTE: these MUST all be defined in the FindingType enum so that
# FindingType(value) can construct them. Types not produced by the
# analyzer (no TYPE_MAP/FINDING_DEFINITIONS entry) must NOT be listed here.
ORIGIN_SPECIFIC_TYPES: frozenset[str] = frozenset({
    "ORIGIN_REFLECTION", "ORIGIN_REFLECTION_CREDENTIALS",
    "PREFIX_MATCH", "PREFIX_MATCH_CREDENTIALS",
    "SUFFIX_MATCH", "SUFFIX_MATCH_CREDENTIALS",
    "SUBSTRING_MATCH", "SUBSTRING_MATCH_CREDENTIALS",
    "NOT_ESCAPE_DOT", "NOT_ESCAPE_DOT_CREDENTIALS",
    "SPECIAL_CHAR_BYPASS", "SPECIAL_CHAR_BYPASS_CREDENTIALS",
    "THIRD_PARTY_TRUST", "THIRD_PARTY_TRUST_CREDENTIALS",
    "HTTP_TRUST_HTTPS", "HTTP_TRUST_HTTPS_CREDENTIALS",
    "TRUST_ANY_SUBDOMAIN", "TRUST_ANY_SUBDOMAIN_CREDENTIALS",
    "NULL_ORIGIN_ACCEPTED", "NULL_ORIGIN_CREDENTIALS",
    "USERINFO_BYPASS", "USERINFO_BYPASS_CREDENTIALS",
    "PORT_TRUST_BYPASS", "PORT_TRUST_BYPASS_CREDENTIALS",
    "ENCODED_CHAR_BYPASS", "ENCODED_CHAR_BYPASS_CREDENTIALS",
    "DOUBLE_ENCODED_BYPASS", "DOUBLE_ENCODED_BYPASS_CREDENTIALS",
    "UNICODE_BYPASS", "UNICODE_BYPASS_CREDENTIALS",
    "IP_LOOPBACK_BYPASS", "IP_LOOPBACK_BYPASS_CREDENTIALS",
    "IPV6_LOOPBACK_BYPASS", "IPV6_LOOPBACK_BYPASS_CREDENTIALS",
    "QUERY_STRING_BYPASS", "QUERY_STRING_BYPASS_CREDENTIALS",
    "FRAGMENT_BYPASS", "FRAGMENT_BYPASS_CREDENTIALS",
    "CASE_BYPASS", "CASE_BYPASS_CREDENTIALS",
    "EXPRESS_NULL_BYTE", "EXPRESS_PREFIX_MATCH", "EXPRESS_UNDERSCORE",
    "ASPNET_PARENTHESIS",
    "SPRING_SEMICOLON", "SPRING_PATH_SEPARATOR", "SPRING_FRAGMENT",
    "DJANGO_TRAILING_DOT", "DJANGO_CASE_BYPASS",
    "NGINX_NULL_BYTE",
    "GENERIC_PREFIX", "GENERIC_SUFFIX", "GENERIC_SUBDOMAIN",
})
# Header-injection findings (CWE-113) are a distinct vulnerability class
# and must NOT be collapsed into ORIGIN_REFLECTION.
#   - CRLF_INJECTION, LF_INJECTION (header injection)
# Dead analyzer types not in FindingType enum:
#   - REGEX_BYPASS_PREFIX, REGEX_BYPASS_SUFFIX
#   - ASPNET_PARENTHESIS_OPEN, ASPNET_COLON_BYPASS
#   - GIN_TRAILING_DOT, GIN_COLON_BYPASS
#   - RAILS_NULL_BYTE

# Server-level findings deduplicated by type alone (not per-origin) in
# scan_service._deduplicate_by_policy. These are CORS-policy / response
# headers that don't vary per origin, so per-origin duplication is noise.
SERVER_LEVEL_TYPES: frozenset[str] = frozenset({
    "WILDCARD_WITH_CREDENTIALS",
    "WILDCARD_ORIGIN",
    "TLD_WILDCARD",
    "MISSING_VARY_ORIGIN",
    "CSP_WEAK",
    "SAMESITE_NONE",
    "CACHE_POISONING_RISK",
    "PREFLIGHT_DANGEROUS_METHODS",
    "PREFLIGHT_MAX_AGE_EXCESSIVE",
    "REDIRECT_CORS_BYPASS",
    "PROXY_HEADER_BYPASS",
    "JSONP_ENDPOINT",
})

# Finding types that require credentials/auth to be exploitable
# NOTE: NULL_ORIGIN_ACCEPTED / NULL_ORIGIN_CREDENTIALS are listed here too
# (they are also in INSECURE_CONFIG_TYPES, which takes precedence in
# detection_to_exploitability via the early-return check). They are included
# so that universal-reflection detection in scan_service can recognize them
# as origin-specific findings, and so ORIGIN_SPECIFIC_TYPES (a subset check
# elsewhere) treats them as credential-capable.
CREDENTIAL_DEPENDENT_TYPES: set[str] = {
    "ORIGIN_REFLECTION",
    "ORIGIN_REFLECTION_CREDENTIALS",
    "NULL_ORIGIN_ACCEPTED",
    "NULL_ORIGIN_CREDENTIALS",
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

for t in POTENTIALLY_EXPLOITABLE_TYPES:
    EXPLOITABILITY_BY_TYPE[t] = ConfidenceLevel.POTENTIALLY_EXPLOITABLE

for t in CREDENTIAL_DEPENDENT_TYPES:
    EXPLOITABILITY_BY_TYPE[t] = ConfidenceLevel.POTENTIALLY_EXPLOITABLE

# INSECURE_CONFIG runs last so it takes precedence over any overlap
# (e.g. NULL_ORIGIN_ACCEPTED is in both INSECURE_CONFIG_TYPES and
# CREDENTIAL_DEPENDENT_TYPES and must remain INSECURE_CONFIG).
for t in INSECURE_CONFIG_TYPES:
    EXPLOITABILITY_BY_TYPE[t] = ConfidenceLevel.INSECURE_CONFIG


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
