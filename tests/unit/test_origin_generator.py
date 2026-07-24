import pytest
from app.core.origin_generator import OriginGenerator, generate_test_origins


class TestOriginGenerator:
    def test_basic_url(self):
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_for_scan()
        types = {o["type"] for o in origins}

        assert "REFLECT_ORIGIN" in types
        assert "PREFIX_MATCH" in types
        assert "SUFFIX_MATCH" in types
        assert "NOT_ESCAPE_DOT" in types
        assert "SPECIAL_CHAR_BYPASS" in types
        assert "THIRD_PARTY_TRUST" in types
        assert "HTTP_TRUST_HTTPS" in types
        assert "TRUST_NULL" in types

    def test_subdomain_extraction(self):
        gen = OriginGenerator("https://app.example.com")
        assert gen.hostname == "app.example.com"
        assert gen.registered_domain == "example.com"
        assert gen.subdomain == "app"

    def test_root_domain_only(self):
        gen = OriginGenerator("https://localhost:8080")
        origins = gen.generate_for_scan()
        assert any(o["type"] == "REFLECT_ORIGIN" for o in origins)

    def test_https_http_trust(self):
        gen = OriginGenerator("https://secure.example.com")
        origins = gen.generate_for_scan()
        assert any(
            o["origin"] == "http://secure.example.com"
            for o in origins
        )

    def test_caches_origins(self):
        gen = OriginGenerator("https://example.com")
        first = gen.generate_for_scan()
        second = gen.generate_for_scan()
        assert first is second

    def test_convenience_function(self):
        origins = generate_test_origins("https://api.example.com")
        assert len(origins) > 10

    def test_special_chars_generated(self):
        gen = OriginGenerator("https://example.com")
        all_types = [o["type"] for o in gen.generate_all()]
        special_count = all_types.count("SPECIAL_CHAR_BYPASS")
        assert special_count == len([
            "_", "-", "\"", "{", "}", "+", "^", "`",
            "!", "~", ";", "|", "&", "'", "(", ")",
            "*", ",", "$", "=", "%0b",
        ])

    def test_no_duplicates(self):
        gen = OriginGenerator("https://example.com")
        origins = gen.generate_for_scan()
        keys = [(o["origin"], o.get("method", "GET")) for o in origins]
        assert len(keys) == len(set(keys))

    def test_third_party_limited(self):
        gen = OriginGenerator("https://example.com")
        third_party = [o for o in gen.generate_all() if o["type"] == "THIRD_PARTY_TRUST"]
        assert len(third_party) == 5

    def test_null_origin_included(self):
        gen = OriginGenerator("https://example.com")
        assert any(o["origin"] == "null" for o in gen.generate_all())
