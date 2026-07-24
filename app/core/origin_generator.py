"""Generate comprehensive test origins based on target URL."""

from typing import Optional
from urllib.parse import urlparse

# Port variants for CORS testing
PORT_VARIANTS = ["444", "8080", "8443", "9000", "3000", "5000"]

# Third-party origins commonly found in CORS whitelists
THIRD_PARTY_ORIGINS = [
    "https://github.io",
    "https://*.github.io",
    "https://codepen.io",
    "https://jsfiddle.net",
    "https://www.webdevout.net",
    "https://repl.it",
    "https://jsbin.com",
    "https://rawgit.com",
    "https://gitcdn.com",
    "https://cdn.rawgit.com",
    "https://s3.amazonaws.com",
    "https://blob.core.windows.net",
    "https://storage.googleapis.com",
    "https://ngrok.io",
    "https://*.ngrok.io",
]

# Special characters for bypass testing
SPECIAL_CHARS = [
    "_", "-", "\"", "{", "}", "+", "^", "`",
    "!", "~", ";", "|", "&", "'", "(", ")",
    "*", ",", "$", "=", "%0b",
]


class OriginGenerator:
    def __init__(self, url: str):
        parsed = urlparse(url)
        self.scheme = parsed.scheme or "https"
        self.hostname = parsed.hostname or parsed.netloc
        self.port = parsed.port

        netloc = parsed.netloc or parsed.hostname or url
        self.netloc = netloc.split(":")[0] if ":" in netloc else netloc

        # Extract registered domain
        parts = self.netloc.split(".")
        if len(parts) >= 2:
            self.registered_domain = ".".join(parts[-2:])
            self.subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
            self.root_domain = parts[-2] if len(parts) >= 2 else self.netloc
            self.tld = parts[-1] if len(parts) >= 2 else ""
        else:
            self.registered_domain = self.netloc
            self.subdomain = ""
            self.root_domain = self.netloc
            self.tld = ""

        self._origin_cache: Optional[list[dict[str, str]]] = None

    def generate_all(self) -> list[dict[str, str]]:
        """Generate all test origins with their test type names."""
        origins = []
        add = origins.append

        # 1. Basic origin reflection
        add({"origin": f"{self.scheme}://evil.com", "type": "REFLECT_ORIGIN"})
        add({"origin": f"{self.scheme}://evil.com", "type": "REFLECT_ANY_ORIGIN"})

        # 2. Prefix match: domain.evil.com
        add({"origin": f"{self.scheme}://{self.netloc}.evil.com", "type": "PREFIX_MATCH"})

        # 3. Subdomain trust
        if self.subdomain:
            add({"origin": f"{self.scheme}://evil.{self.netloc}", "type": "TRUST_ANY_SUBDOMAIN"})
        else:
            add({"origin": f"{self.scheme}://evil.{self.registered_domain}", "type": "TRUST_ANY_SUBDOMAIN"})

        # 4. Suffix match: evildomain.com / evil{registered_domain}
        add({"origin": f"{self.scheme}://evil{self.registered_domain}", "type": "SUFFIX_MATCH"})

        # 5. Include/substring match
        if len(self.netloc) > 2:
            substr_domain = self.netloc[1:]
            add({"origin": f"{self.scheme}://{substr_domain}", "type": "SUBSTRING_MATCH"})
            if len(self.netloc) > 3:
                substr_domain2 = self.netloc[:-1]
                add({"origin": f"{self.scheme}://{substr_domain2}", "type": "SUBSTRING_MATCH"})

        # 6. Not escape dot: replace first . with another char (or remove it)
        if "." in self.netloc:
            # Replace first dot with 'a' (like CORScanner)
            escaped = self.netloc[::-1].replace(".", "a", 1)[::-1]
            add({"origin": f"{self.scheme}://{escaped}", "type": "NOT_ESCAPE_DOT"})
            # Also replace first dot with nothing
            no_dot = self.netloc.replace(".", "", 1)
            add({"origin": f"{self.scheme}://{no_dot}", "type": "NOT_ESCAPE_DOT"})

        # 7. Null origin
        add({"origin": "null", "type": "TRUST_NULL"})

        # 8. Special characters bypass (prefix/suffix with special chars)
        for char in SPECIAL_CHARS:
            attempt = f"{self.scheme}://{self.netloc}{char}.evil.com"
            add({"origin": attempt, "type": "SPECIAL_CHAR_BYPASS"})

        # 9. Third-party origins (only first 5 to avoid excess)
        for tp_origin in THIRD_PARTY_ORIGINS[:5]:
            add({"origin": tp_origin, "type": "THIRD_PARTY_TRUST"})

        # 10. HTTP trust HTTPS
        if self.scheme == "https":
            add({"origin": f"http://{self.netloc}", "type": "HTTP_TRUST_HTTPS"})

        # 11. Another evil.com variant
        add({"origin": f"{self.scheme}://evil.com.evil.com", "type": "REFLECT_ORIGIN"})

        # 12. Preflight specific
        add({"origin": f"{self.scheme}://evil.com", "type": "PREFLIGHT", "method": "OPTIONS"})

        # 13. Port variants
        for port in PORT_VARIANTS:
            add({"origin": f"{self.scheme}://{self.netloc}:{port}", "type": "PORT_TRUST_BYPASS"})

        # 14. Userinfo bypass
        add({"origin": f"{self.scheme}://evil.com@{self.netloc}", "type": "USERINFO_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}@evil.com", "type": "USERINFO_BYPASS"})

        # 15. URL-encoded characters
        add({"origin": f"{self.scheme}://{self.netloc}%2eevil.com", "type": "ENCODED_CHAR_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}%09evil.com", "type": "ENCODED_CHAR_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}%00evil.com", "type": "ENCODED_CHAR_BYPASS"})

        # 16. Double encoding
        add({"origin": f"{self.scheme}://{self.netloc}%252eevil.com", "type": "DOUBLE_ENCODED_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}%2500evil.com", "type": "DOUBLE_ENCODED_BYPASS"})

        # 17. Unicode/punycode variants
        add({"origin": f"{self.scheme}://xn--mpedit-6wa.com", "type": "UNICODE_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}.xn--evild-6fa.com", "type": "UNICODE_BYPASS"})

        # 18. IP loopback variants
        add({"origin": f"{self.scheme}://127.0.0.1", "type": "IP_LOOPBACK_BYPASS"})
        add({"origin": f"{self.scheme}://2130706433", "type": "IP_LOOPBACK_BYPASS"})
        add({"origin": f"{self.scheme}://0x7f000001", "type": "IP_LOOPBACK_BYPASS"})
        add({"origin": f"{self.scheme}://017700000001", "type": "IP_LOOPBACK_BYPASS"})

        # 19. IPv6 loopback
        add({"origin": f"{self.scheme}://[::1]", "type": "IPV6_LOOPBACK_BYPASS"})
        add({"origin": f"{self.scheme}://[::ffff:127.0.0.1]", "type": "IPV6_LOOPBACK_BYPASS"})

        # 20. Query string bypass
        add({"origin": f"{self.scheme}://evil.com?{self.netloc}", "type": "QUERY_STRING_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}?evil.com", "type": "QUERY_STRING_BYPASS"})

        # 21. Fragment bypass
        add({"origin": f"{self.scheme}://evil.com#{self.netloc}", "type": "FRAGMENT_BYPASS"})
        add({"origin": f"{self.scheme}://{self.netloc}#evil.com", "type": "FRAGMENT_BYPASS"})

        # 22. Case sensitivity (universal, not only Django)
        if self.netloc != self.netloc.upper():
            add({"origin": f"{self.scheme}://{self.netloc.upper()}", "type": "CASE_BYPASS"})
        if self.netloc != self.netloc.lower():
            add({"origin": f"{self.scheme}://{self.netloc.lower()}", "type": "CASE_BYPASS"})
        if self.netloc[0].isalpha() and self.netloc[0].islower():
            case_variant = self.netloc[0].upper() + self.netloc[1:]
            if case_variant != self.netloc:
                add({"origin": f"{self.scheme}://{case_variant}", "type": "CASE_BYPASS"})

        return origins

    def generate_for_scan(self) -> list[dict[str, str]]:
        """Generate unique test origins for scanning with multiple HTTP methods."""
        if self._origin_cache:
            return self._origin_cache
        base_origins = self.generate_all()

        METHODS = ["POST", "PUT", "DELETE", "PATCH"]
        seen = set()
        origins = []
        for item in base_origins:
            base_method = item.get("method", "GET")
            norm_origin = item["origin"]

            key = (norm_origin, base_method)
            if key not in seen:
                seen.add(key)
                origins.append(dict(item))

            if base_method != "OPTIONS":
                for m in METHODS:
                    key = (norm_origin, m)
                    if key not in seen:
                        seen.add(key)
                        origins.append({"origin": norm_origin, "type": item["type"], "method": m})

        self._origin_cache = origins
        return origins


def generate_test_origins(url: str) -> list[dict[str, str]]:
    """Convenience function to generate test origins."""
    return OriginGenerator(url).generate_for_scan()
