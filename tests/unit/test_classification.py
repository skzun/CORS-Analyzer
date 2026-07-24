"""Tests for the three-tier CORS finding classification system.

Tests that:
- All finding types map to the correct confidence level
- classify_finding() correctly handles auth and browser confirmation
- detection_to_exploitability() correctly maps detection to exploitability
- is_credential_type() correctly identifies credential-based types
- New bypass types (USERINFO_BYPASS, PORT_TRUST_BYPASS, etc.) are covered
- All three tiers (INSECURE_CONFIG, CREDENTIAL_DEPENDENT, POTENTIALLY_EXPLOITABLE) work
"""
import pytest
from app.core.classification import (
    classify_finding,
    detection_to_exploitability,
    is_credential_type,
    ConfidenceLevel,
    INSECURE_CONFIG_TYPES,
    CREDENTIAL_DEPENDENT_TYPES,
    POTENTIALLY_EXPLOITABLE_TYPES,
    EXPLOITABILITY_BY_TYPE,
)


class TestInsecureConfigTypes:
    """Finding types that are always INSECURE_CONFIG regardless of auth."""

    def test_all_insecure_config_types_exist(self):
        """Verify all expected insecure config types are defined."""
        expected = {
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
        assert INSECURE_CONFIG_TYPES == expected

    @pytest.mark.parametrize("ftype", [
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
    ])
    def test_insecure_config_is_always_insecure(self, ftype):
        """Insecure config types should always map to INSECURE_CONFIG."""
        result = classify_finding(ftype)
        assert result == ConfidenceLevel.INSECURE_CONFIG, f"{ftype} should be INSECURE_CONFIG"

    @pytest.mark.parametrize("ftype", [
        "WILDCARD_WITH_CREDENTIALS",
        "NULL_ORIGIN_ACCEPTED",
        "TLD_WILDCARD",
    ])
    def test_insecure_config_with_auth_remains_insecure(self, ftype):
        """Even with auth, insecure config types stay INSECURE_CONFIG (not escalated)."""
        result = classify_finding(ftype, has_auth=True)
        assert result == ConfidenceLevel.INSECURE_CONFIG

    @pytest.mark.parametrize("ftype", [
        "WILDCARD_WITH_CREDENTIALS",
        "NULL_ORIGIN_CREDENTIALS",
    ])
    def test_insecure_config_browser_confirmed(self, ftype):
        """Browser confirmation overrides INSECURE_CONFIG to CONFIRMED_EXPLOITABLE."""
        result = classify_finding(ftype, browser_confirmed=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE


class TestCredentialDependentTypes:
    """Finding types that require credentials/auth to be potentially exploitable."""

    def test_all_credential_dependent_types_exist(self):
        """Verify all credential dependent types are present including new bypass types."""
        expected_new_bypasses = {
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
        }
        assert expected_new_bypasses.issubset(CREDENTIAL_DEPENDENT_TYPES), (
            "New bypass types missing from CREDENTIAL_DEPENDENT_TYPES"
        )

    @pytest.mark.parametrize("ftype", [
        "ORIGIN_REFLECTION",
        "PREFIX_MATCH", "SUFFIX_MATCH", "SUBSTRING_MATCH",
        "NOT_ESCAPE_DOT", "SPECIAL_CHAR_BYPASS",
        "THIRD_PARTY_TRUST", "HTTP_TRUST_HTTPS",
        "TRUST_ANY_SUBDOMAIN",
        "USERINFO_BYPASS", "PORT_TRUST_BYPASS",
        "ENCODED_CHAR_BYPASS", "DOUBLE_ENCODED_BYPASS",
        "UNICODE_BYPASS", "IP_LOOPBACK_BYPASS",
        "IPV6_LOOPBACK_BYPASS", "QUERY_STRING_BYPASS",
        "FRAGMENT_BYPASS", "CASE_BYPASS",
    ])
    def test_credential_dependent_is_potentially_exploitable(self, ftype):
        """Credential-dependent types without auth should be POTENTIALLY_EXPLOITABLE."""
        result = classify_finding(ftype)
        assert result == ConfidenceLevel.POTENTIALLY_EXPLOITABLE, (
            f"{ftype} should be POTENTIALLY_EXPLOITABLE (got {result})"
        )

    @pytest.mark.parametrize("ftype", [
        "ORIGIN_REFLECTION",
        "PREFIX_MATCH",
        "USERINFO_BYPASS",
        "ENCODED_CHAR_BYPASS",
        "IP_LOOPBACK_BYPASS",
        "CASE_BYPASS",
    ])
    def test_credential_dependent_with_auth_becomes_confirmed(self, ftype):
        """Credential-dependent types WITH auth become CONFIRMED_EXPLOITABLE."""
        result = classify_finding(ftype, has_auth=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE, (
            f"{ftype} with auth should be CONFIRMED_EXPLOITABLE"
        )

    @pytest.mark.parametrize("ftype", [
        "ORIGIN_REFLECTION_CREDENTIALS",
        "PREFIX_MATCH_CREDENTIALS",
        "USERINFO_BYPASS_CREDENTIALS",
        "IP_LOOPBACK_BYPASS_CREDENTIALS",
    ])
    def test_credential_types_always_credential_dependent(self, ftype):
        """Types ending with _CREDENTIALS should be credential dependent."""
        assert is_credential_type(ftype)


class TestPotentiallyExploitableTypes:
    """Finding types that are always potentially exploitable (need context)."""

    def test_all_potentially_exploitable_types_exist(self):
        expected = {"MISSING_VARY_ORIGIN", "JSONP_ENDPOINT", "CSP_WEAK", "SAMESITE_NONE"}
        assert POTENTIALLY_EXPLOITABLE_TYPES == expected

    @pytest.mark.parametrize("ftype", [
        "MISSING_VARY_ORIGIN",
        "JSONP_ENDPOINT",
        "CSP_WEAK",
        "SAMESITE_NONE",
    ])
    def test_potentially_exploitable_is_potentially_exploitable(self, ftype):
        result = classify_finding(ftype)
        assert result == ConfidenceLevel.POTENTIALLY_EXPLOITABLE

    @pytest.mark.parametrize("ftype", [
        "MISSING_VARY_ORIGIN",
        "CSP_WEAK",
        "SAMESITE_NONE",
    ])
    def test_potentially_exploitable_with_auth(self, ftype):
        """Potentially exploitable types with auth become CONFIRMED_EXPLOITABLE."""
        result = classify_finding(ftype, has_auth=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE


class TestClassifyFinding:
    """Core classify_finding() function behavior."""

    def test_unknown_finding_type_defaults_to_potentially_exploitable(self):
        """Unknown finding types should default to POTENTIALLY_EXPLOITABLE."""
        result = classify_finding("UNKNOWN_TYPE")
        assert result == ConfidenceLevel.POTENTIALLY_EXPLOITABLE

    def test_browser_confirmed_overrides_everything(self):
        """browser_confirmed=True should always return CONFIRMED_EXPLOITABLE."""
        # Even INSECURE_CONFIG types
        result = classify_finding("WILDCARD_WITH_CREDENTIALS", browser_confirmed=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE
        # Even unknown types
        result = classify_finding("UNKNOWN_TYPE", browser_confirmed=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE

    def test_has_auth_does_not_escalate_insecure_config(self):
        """has_auth=True should NOT escalate INSECURE_CONFIG types."""
        result = classify_finding("WILDCARD_WITH_CREDENTIALS", has_auth=True)
        assert result == ConfidenceLevel.INSECURE_CONFIG

    def test_has_auth_escalates_credential_dependent(self):
        """has_auth=True should escalate credential-dependent types."""
        result = classify_finding("ORIGIN_REFLECTION", has_auth=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE

    def test_has_auth_no_effect_on_unknown(self):
        """has_auth=True should escalate unknown types too."""
        result = classify_finding("UNKNOWN_CUSTOM_TYPE", has_auth=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE


class TestDetectionToExploitability:
    """detection_to_exploitability() mapping."""

    def test_insecure_config_direct(self):
        """Detection of insecure config types maps directly."""
        for ftype in ["WILDCARD_WITH_CREDENTIALS", "NULL_ORIGIN_ACCEPTED"]:
            result = detection_to_exploitability(ftype, False)
            assert result == ConfidenceLevel.INSECURE_CONFIG

    def test_allow_credentials_with_session(self):
        """allow_credentials=True + has_session=True => CONFIRMED_EXPLOITABLE."""
        result = detection_to_exploitability("ORIGIN_REFLECTION", True, has_session=True)
        assert result == ConfidenceLevel.CONFIRMED_EXPLOITABLE

    def test_allow_credentials_no_session(self):
        """allow_credentials=True + has_session=False => POTENTIALLY_EXPLOITABLE."""
        result = detection_to_exploitability("ORIGIN_REFLECTION", True, has_session=False)
        assert result == ConfidenceLevel.POTENTIALLY_EXPLOITABLE

    def test_no_credentials(self):
        """allow_credentials=False => POTENTIALLY_EXPLOITABLE."""
        result = detection_to_exploitability("ORIGIN_REFLECTION", False)
        assert result == ConfidenceLevel.POTENTIALLY_EXPLOITABLE


class TestIsCredentialType:
    """is_credential_type() helper."""

    def test_credential_suffix_detected(self):
        assert is_credential_type("ORIGIN_REFLECTION_CREDENTIALS") is True
        assert is_credential_type("PREFIX_MATCH_CREDENTIALS") is True
        assert is_credential_type("USERINFO_BYPASS_CREDENTIALS") is True

    def test_non_credential_types(self):
        assert is_credential_type("ORIGIN_REFLECTION") is False
        assert is_credential_type("NULL_ORIGIN_ACCEPTED") is False
        assert is_credential_type("PREFIX_MATCH") is False
        assert is_credential_type("REFLECT_ORIGIN") is False
        # WILDCARD_WITH_CREDENTIALS ends with _CREDENTIALS but is explicitly excluded
        # since it's an INSECURE_CONFIG type, not credential-dependent
        assert is_credential_type("WILDCARD_WITH_CREDENTIALS") is False

    def test_empty_string(self):
        assert is_credential_type("") is False


class TestAllTypesMapped:
    """Ensure every finding type in the source is classified somewhere."""

    def test_all_origin_generator_types_have_classification(self):
        """All types from origin_generator's TYPE_MAP should exist in classification sets."""
        from app.core.analyzer import CorsAnalyzer
        all_generated = set(CorsAnalyzer.TYPE_MAP.values())
        all_classified = INSECURE_CONFIG_TYPES | CREDENTIAL_DEPENDENT_TYPES | POTENTIALLY_EXPLOITABLE_TYPES
        # These are FindingType values, while TYPE_MAP values are strings that may differ
        # Check that each generated type maps to something in FINDING_DEFINITIONS
        for gen_type in all_generated:
            cred_type = f"{gen_type}_CREDENTIALS"
            assert gen_type in all_classified or cred_type in all_classified, (
                f"Generated type '{gen_type}' has no classification"
            )

    def test_all_finding_definitions_have_classification(self):
        """Every FINDING_DEFINITIONS entry should be in a classification set.

        Note: Framework-specific bypass types (EXPRESS_*, ASPNET_*, SPRING_*,
        DJANGO_*, NGINX_*, CRLF_*, LF_*, GENERIC_*) are generated by
        FrameworkDetector and are NOT added to the three classification sets
        because they go through the bypass pipeline directly. They fall through
        to the default POTENTIALLY_EXPLOITABLE classification.
        """
        from app.core.analyzer import CorsAnalyzer
        # These framework-specific types bypass the three-tier classification
        framework_types = {
            "EXPRESS_NULL_BYTE", "EXPRESS_PREFIX_MATCH", "EXPRESS_UNDERSCORE",
            "ASPNET_PARENTHESIS", "ASPNET_PARENTHESIS_OPEN", "ASPNET_COLON_BYPASS",
            "SPRING_SEMICOLON", "SPRING_PATH_SEPARATOR", "SPRING_FRAGMENT",
            "DJANGO_TRAILING_DOT", "DJANGO_CASE_BYPASS", "GIN_TRAILING_DOT",
            "GIN_COLON_BYPASS", "RAILS_NULL_BYTE",
            "NGINX_NULL_BYTE",
            "GENERIC_PREFIX", "GENERIC_SUFFIX", "GENERIC_SUBDOMAIN",
        }
        all_classified = INSECURE_CONFIG_TYPES | CREDENTIAL_DEPENDENT_TYPES | POTENTIALLY_EXPLOITABLE_TYPES
        for ftype in CorsAnalyzer.FINDING_DEFINITIONS:
            if ftype in framework_types:
                # These fall through to default POTENTIALLY_EXPLOITABLE classification
                assert classify_finding(ftype) == ConfidenceLevel.POTENTIALLY_EXPLOITABLE, (
                    f"Framework type '{ftype}' should default to POTENTIALLY_EXPLOITABLE"
                )
            else:
                assert ftype in all_classified, (
                    f"Finding definition '{ftype}' missing from all classification sets"
                )


class TestNewBypassTypes:
    """Specifically test that all NEW bypass types are correctly classified."""

    @pytest.mark.parametrize("ftype,expected", [
        ("USERINFO_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("USERINFO_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("PORT_TRUST_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("PORT_TRUST_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("ENCODED_CHAR_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("ENCODED_CHAR_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("DOUBLE_ENCODED_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("DOUBLE_ENCODED_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("UNICODE_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("UNICODE_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("IP_LOOPBACK_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("IP_LOOPBACK_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("IPV6_LOOPBACK_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("IPV6_LOOPBACK_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("QUERY_STRING_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("QUERY_STRING_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("FRAGMENT_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("FRAGMENT_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("CASE_BYPASS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("CASE_BYPASS_CREDENTIALS", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("PROXY_HEADER_BYPASS", ConfidenceLevel.INSECURE_CONFIG),
        ("REDIRECT_CORS_BYPASS", ConfidenceLevel.INSECURE_CONFIG),
        ("CACHE_POISONING_RISK", ConfidenceLevel.INSECURE_CONFIG),
    ])
    def test_new_bypass_types_classification(self, ftype, expected):
        result = classify_finding(ftype)
        assert result == expected, (
            f"{ftype}: expected {expected}, got {result}"
        )

    @pytest.mark.parametrize("ftype,expected", [
        ("JSONP_ENDPOINT", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("CSP_WEAK", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
        ("SAMESITE_NONE", ConfidenceLevel.POTENTIALLY_EXPLOITABLE),
    ])
    def test_new_feature_types_classification(self, ftype, expected):
        result = classify_finding(ftype)
        assert result == expected, (
            f"{ftype}: expected {expected}, got {result}"
        )
