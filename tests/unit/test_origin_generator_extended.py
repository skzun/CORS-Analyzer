"""Extended tests for OriginGenerator - new bypass types and multi-method.

Tests that:
- All new origin bypass types are generated:
  USERINFO_BYPASS, PORT_TRUST_BYPASS, ENCODED_CHAR_BYPASS,
  DOUBLE_ENCODED_BYPASS, UNICODE_BYPASS, IP_LOOPBACK_BYPASS,
  IPV6_LOOPBACK_BYPASS, QUERY_STRING_BYPASS, FRAGMENT_BYPASS, CASE_BYPASS
- Multi-method testing adds POST, PUT, DELETE, PATCH variants
- generate_for_scan() properly deduplicates
- Edge cases: no subdomain, localhost, IP address targets
"""
import pytest
from app.core.origin_generator import OriginGenerator, generate_test_origins


class TestNewBypassTypes:
    """Test that each new bypass type is generated."""

    def test_userinfo_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "USERINFO_BYPASS" in types, "USERINFO_BYPASS not generated"

    def test_userinfo_bypass_contains_at_sign(self):
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_all()
        userinfo = [o for o in origins if o["type"] == "USERINFO_BYPASS"]
        assert len(userinfo) == 2
        # First variant: evil.com@hostname
        assert any("evil.com@" in o["origin"] for o in userinfo)
        # Second variant: hostname@evil.com
        assert any("@evil.com" in o["origin"] for o in userinfo)

    def test_port_trust_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "PORT_TRUST_BYPASS" in types

    def test_port_trust_bypass_variants(self):
        gen = OriginGenerator("https://example.com")
        port_bypasses = [o for o in gen.generate_all() if o["type"] == "PORT_TRUST_BYPASS"]
        # Should have entries for PORT_VARIANTS = ["444", "8080", "8443", "9000", "3000", "5000"]
        assert len(port_bypasses) == 6
        for p in ["444", "8080", "8443", "9000", "3000", "5000"]:
            assert any(f":{p}" in o["origin"] for o in port_bypasses), f"Port {p} missing"

    def test_encoded_char_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "ENCODED_CHAR_BYPASS" in types

    def test_encoded_char_bypass_variants(self):
        gen = OriginGenerator("https://example.com")
        encoded = [o for o in gen.generate_all() if o["type"] == "ENCODED_CHAR_BYPASS"]
        assert len(encoded) >= 3
        assert any("%2e" in o["origin"] for o in encoded)
        assert any("%09" in o["origin"] for o in encoded)
        assert any("%00" in o["origin"] for o in encoded)

    def test_double_encoded_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "DOUBLE_ENCODED_BYPASS" in types

    def test_double_encoded_variants(self):
        gen = OriginGenerator("https://example.com")
        double = [o for o in gen.generate_all() if o["type"] == "DOUBLE_ENCODED_BYPASS"]
        assert len(double) >= 2
        assert any("%252e" in o["origin"] for o in double)
        assert any("%2500" in o["origin"] for o in double)

    def test_unicode_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "UNICODE_BYPASS" in types

    def test_unicode_bypass_variants(self):
        gen = OriginGenerator("https://example.com")
        unicode_bp = [o for o in gen.generate_all() if o["type"] == "UNICODE_BYPASS"]
        assert len(unicode_bp) >= 2
        assert any("xn--" in o["origin"] for o in unicode_bp)

    def test_ip_loopback_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "IP_LOOPBACK_BYPASS" in types

    def test_ip_loopback_variants(self):
        gen = OriginGenerator("https://example.com")
        loopback = [o for o in gen.generate_all() if o["type"] == "IP_LOOPBACK_BYPASS"]
        assert len(loopback) == 4
        assert any("127.0.0.1" in o["origin"] for o in loopback)
        assert any("2130706433" in o["origin"] for o in loopback)
        assert any("0x7f000001" in o["origin"] for o in loopback)
        assert any("017700000001" in o["origin"] for o in loopback)

    def test_ipv6_loopback_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "IPV6_LOOPBACK_BYPASS" in types

    def test_ipv6_loopback_variants(self):
        gen = OriginGenerator("https://example.com")
        ipv6 = [o for o in gen.generate_all() if o["type"] == "IPV6_LOOPBACK_BYPASS"]
        assert len(ipv6) == 2
        assert any("[::1]" in o["origin"] for o in ipv6)
        assert any("[::ffff:127.0.0.1]" in o["origin"] for o in ipv6)

    def test_query_string_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "QUERY_STRING_BYPASS" in types

    def test_query_string_variants(self):
        gen = OriginGenerator("https://example.com")
        qs = [o for o in gen.generate_all() if o["type"] == "QUERY_STRING_BYPASS"]
        assert len(qs) == 2
        # evil.com?example.com variant
        assert any("evil.com?" in o["origin"] for o in qs)
        # example.com?evil.com variant
        assert any("?evil.com" in o["origin"] for o in qs)

    def test_fragment_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "FRAGMENT_BYPASS" in types

    def test_fragment_variants(self):
        gen = OriginGenerator("https://example.com")
        frag = [o for o in gen.generate_all() if o["type"] == "FRAGMENT_BYPASS"]
        assert len(frag) == 2
        assert any("evil.com#" in o["origin"] for o in frag)
        assert any("#evil.com" in o["origin"] for o in frag)

    def test_case_bypass_generated(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        assert "CASE_BYPASS" in types

    def test_case_bypass_variants(self):
        gen = OriginGenerator("https://example.com")
        case = [o for o in gen.generate_all() if o["type"] == "CASE_BYPASS"]
        assert len(case) >= 1
        # At minimum, uppercase variant should be generated
        assert any("EXAMPLE.COM" in o["origin"] for o in case)


class TestMultiMethodGeneration:
    """Tests for generate_for_scan() multi-method expansion."""

    def test_generate_for_scan_includes_post(self):
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_for_scan()
        methods = {o.get("method", "GET") for o in origins}
        assert "POST" in methods

    def test_generate_for_scan_includes_put(self):
        gen = OriginGenerator("https://example.com")
        methods = {o.get("method", "GET") for o in gen.generate_for_scan()}
        assert "PUT" in methods

    def test_generate_for_scan_includes_delete(self):
        gen = OriginGenerator("https://example.com")
        methods = {o.get("method", "GET") for o in gen.generate_for_scan()}
        assert "DELETE" in methods

    def test_generate_for_scan_includes_patch(self):
        gen = OriginGenerator("https://example.com")
        methods = {o.get("method", "GET") for o in gen.generate_for_scan()}
        assert "PATCH" in methods

    def test_option_preflight_keeps_single_method(self):
        """Preflight entries (OPTIONS) should not get multi-method expansion."""
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_for_scan()
        preflights = [o for o in origins if o.get("method") == "OPTIONS"]
        # There should be exactly 1 OPTIONS entry (not expanded to POST/PUT etc)
        assert len(preflights) == 1

    def test_multi_method_has_more_entries(self):
        gen = OriginGenerator("https://example.com")
        all_origins = gen.generate_all()
        scan_origins = gen.generate_for_scan()
        assert len(scan_origins) > len(all_origins)

    def test_all_get_origins_present_in_scan(self):
        """All generate_all() entries should be present in generate_for_scan()."""
        gen = OriginGenerator("https://example.com")
        base = gen.generate_all()
        scan = gen.generate_for_scan()
        base_keys = {(o["origin"], o.get("method", "GET")) for o in base}
        scan_keys = {(o["origin"], o.get("method", "GET")) for o in scan}
        assert base_keys.issubset(scan_keys)

    def test_no_duplicates_across_methods(self):
        """No duplicate (origin, method) pairs in scan origins."""
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_for_scan()
        keys = [(o["origin"], o.get("method", "GET")) for o in origins]
        assert len(keys) == len(set(keys)), "Duplicates found in generate_for_scan()"

    def test_each_origin_has_multiple_methods(self):
        """Each unique origin should typically have GET + at least 1 other method."""
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_for_scan()
        by_origin = {}
        for o in origins:
            key = o["origin"]
            by_origin.setdefault(key, set()).add(o.get("method", "GET"))
        # Most origins should have at least 2 methods (GET + one other)
        single_method = {k for k, v in by_origin.items() if len(v) == 1}
        # Only preflight (OPTIONS) entries should have single method
        for sm in single_method:
            entry = [o for o in origins if o["origin"] == sm]
            assert entry[0].get("method") == "OPTIONS" or entry[0].get("type") == "PREFLIGHT", (
                f"Origin {sm} only has 1 method but is not OPTIONS/PREFLIGHT"
            )


class TestEdgeCases:
    """Edge cases for origin generation."""

    def test_http_url(self):
        gen = OriginGenerator("http://example.com")
        assert gen.scheme == "http"
        assert "HTTP_TRUST_HTTPS" not in {o["type"] for o in gen.generate_all()}

    def test_url_with_port(self):
        gen = OriginGenerator("https://example.com:8443")
        assert gen.port == 8443

    def test_localhost(self):
        gen = OriginGenerator("https://localhost:8080")
        origins = gen.generate_for_scan()
        assert len(origins) > 0

    def test_ip_address_target(self):
        gen = OriginGenerator("https://192.168.1.1")
        origins = gen.generate_all()
        types = {o["type"] for o in origins}
        assert "REFLECT_ORIGIN" in types

    def test_long_domain(self):
        gen = OriginGenerator("https://very.deep.subdomain.example.com")
        assert gen.subdomain == "very.deep.subdomain"
        assert gen.registered_domain == "example.com"

    def test_no_subdomain(self):
        gen = OriginGenerator("https://example.com")
        assert gen.subdomain == ""

    def test_trust_any_subdomain_no_subdomain(self):
        """When no subdomain, trust-any-subdomain should use registered_domain."""
        gen = OriginGenerator("https://example.com")
        subdomain_entries = [o for o in gen.generate_all() if o["type"] == "TRUST_ANY_SUBDOMAIN"]
        assert len(subdomain_entries) == 1
        assert "evil.example.com" in subdomain_entries[0]["origin"]

    def test_trust_any_subdomain_with_subdomain(self):
        """When a subdomain exists, trust-any-subdomain should use netloc."""
        gen = OriginGenerator("https://api.example.com")
        subdomain_entries = [o for o in gen.generate_all() if o["type"] == "TRUST_ANY_SUBDOMAIN"]
        assert len(subdomain_entries) == 1
        # Should be evil.api.example.com (not evil.example.com)
        assert "evil.api.example.com" in subdomain_entries[0]["origin"]


class TestConvenienceFunction:
    def test_generate_test_origins(self):
        origins = generate_test_origins("https://api.example.com")
        assert len(origins) > 0
        assert all("origin" in o for o in origins)

    def test_generate_test_origins_returns_list(self):
        result = generate_test_origins("https://example.com")
        assert isinstance(result, list)


class TestCompleteCoverage:
    """Verify ALL new types from origin_generator.generate_all() are tested."""

    NEW_TYPES = [
        "USERINFO_BYPASS",
        "PORT_TRUST_BYPASS",
        "ENCODED_CHAR_BYPASS",
        "DOUBLE_ENCODED_BYPASS",
        "UNICODE_BYPASS",
        "IP_LOOPBACK_BYPASS",
        "IPV6_LOOPBACK_BYPASS",
        "QUERY_STRING_BYPASS",
        "FRAGMENT_BYPASS",
        "CASE_BYPASS",
    ]

    def test_all_new_types_present_in_generate_all(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_all()}
        for new_type in self.NEW_TYPES:
            assert new_type in types, f"{new_type} not generated by generate_all()"

    def test_all_new_types_present_in_generate_for_scan(self):
        gen = OriginGenerator("https://example.com")
        types = {o["type"] for o in gen.generate_for_scan()}
        for new_type in self.NEW_TYPES:
            assert new_type in types, f"{new_type} not present in generate_for_scan()"
