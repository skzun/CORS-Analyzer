"""Detect web frameworks from HTTP response headers and generate framework-specific bypass origins."""

import re
from typing import Optional


class FrameworkInfo:
    def __init__(
        self, name: str, version: str = "", confidence: float = 0.0,
        server_header: str = "", powered_by: str = "",
    ):
        self.name = name
        self.version = version
        self.confidence = confidence
        self.server_header = server_header
        self.powered_by = powered_by

    def __repr__(self) -> str:
        ver = f" {self.version}" if self.version else ""
        return f"{self.name}{ver}"


FRAMEWORK_SIGNATURES: list[dict] = [
    {
        "name": "Express",
        "headers": {"x-powered-by": "Express"},
        "server_patterns": [],
    },
    {
        "name": "Spring Boot",
        "headers": {},
        "server_patterns": [],
        "response_patterns": [r"Spring", r"Java", r"Tomcat"],
        "headers_any": {"x-application-context": None},
    },
    {
        "name": "ASP.NET Core",
        "headers": {"x-powered-by": "ASP.NET"},
        "server_patterns": [r"Microsoft-IIS", r"Kestrel"],
    },
    {
        "name": "ASP.NET",
        "headers": {"x-powered-by": "ASP.NET"},
        "server_patterns": [r"Microsoft-IIS"],
    },
    {
        "name": "Django",
        "headers": {},
        "server_patterns": [r"WSGIServer", r"gunicorn"],
        "headers_any": {"x-frame-options": "DENY", "csrf": None},
    },
    {
        "name": "Flask",
        "headers": {"server": "Werkzeug"},
        "server_patterns": [],
    },
    {
        "name": "Ruby on Rails",
        "headers": {"x-powered-by": "Phusion", "server": [r"Passenger", r"puma"]},
        "server_patterns": [],
    },
    {
        "name": "FastAPI",
        "headers": {},
        "server_patterns": [r"uvicorn"],
    },
    {
        "name": "Gin (Go)",
        "headers": {"x-powered-by": "gin"},
        "server_patterns": [],
    },
    {
        "name": "Next.js",
        "headers": {"x-powered-by": "Next.js"},
        "server_patterns": [],
    },
    {
        "name": "Nginx",
        "headers": {},
        "server_patterns": [r"nginx"],
    },
    {
        "name": "Apache",
        "headers": {},
        "server_patterns": [r"Apache"],
    },
]

# Framework-specific CORS bypass techniques
FRAMEWORK_BYPASSES: dict[str, list[dict]] = {
    "Express": [
        {"origin_suffix": "%00.evil.com", "type": "EXPRESS_NULL_BYTE", "description": "Null byte injection in origin"},
        {"origin_suffix": ".evil.com", "type": "EXPRESS_PREFIX_MATCH", "description": "Regex prefix match bypass"},
        {"origin_suffix": "_.evil.com", "type": "EXPRESS_UNDERSCORE", "description": "Underscore bypass"},
    ],
    "ASP.NET Core": [
        {"origin_suffix": ".evil.com)", "type": "ASPNET_PARENTHESIS", "description": "Parenthesis parsing bypass"},
        {"origin_suffix": ".evil.com(", "type": "ASPNET_PARENTHESIS_OPEN", "description": "Open parenthesis bypass"},
    ],
    "ASP.NET": [
        {"origin_suffix": ".evil.com)", "type": "ASPNET_PARENTHESIS", "description": "Parenthesis parsing bypass"},
        {"origin_suffix": "(:evil.com)", "type": "ASPNET_COLON_BYPASS", "description": "Colon inside parenthesis"},
    ],
    "Spring Boot": [
        {"origin_suffix": ".evil.com;", "type": "SPRING_SEMICOLON", "description": "Semicolon parameter pollution"},
        {"origin_suffix": ".evil.com%2f", "type": "SPRING_PATH_SEPARATOR", "description": "URL-encoded path separator"},
        {"origin_suffix": ".evil.com%23", "type": "SPRING_FRAGMENT", "description": "URL fragment bypass"},
    ],
    "Django": [
        {"origin_suffix": ".evil.com.", "type": "DJANGO_TRAILING_DOT", "description": "Trailing dot bypass"},
        {"origin_suffix": ".evIL.com", "type": "DJANGO_CASE_BYPASS", "description": "Case sensitivity bypass"},
    ],
    "Gin (Go)": [
        {"origin_suffix": ".evil.com.", "type": "GIN_TRAILING_DOT", "description": "Trailing dot bypass"},
        {"origin_suffix": ".:evil.com", "type": "GIN_COLON_BYPASS", "description": "Colon hostname bypass"},
    ],
    "Ruby on Rails": [
        {"origin_suffix": "-\x00.evil.com", "type": "RAILS_NULL_BYTE", "description": "Null byte in origin"},
    ],
    "Nginx": [
        {"origin_suffix": ".evil.com%00", "type": "NGINX_NULL_BYTE", "description": "Null byte via reverse proxy"},
    ],
}

# Generic bypass techniques applicable to any framework
GENERIC_BYPASSES: list[dict] = [
    {"origin_suffix": ".evil.com", "type": "GENERIC_PREFIX", "description": "Regex prefix match"},
    {"origin_suffix": "evil.com", "type": "GENERIC_SUFFIX", "description": "Suffix match bypass"},
    {"origin_suffix": "x.evil.com", "type": "GENERIC_SUBDOMAIN", "description": "Subdomain bypass"},
    {"origin_suffix": "%0d%0a.evil.com", "type": "CRLF_INJECTION", "description": "CRLF injection in origin"},
    {"origin_suffix": "%0a.evil.com", "type": "LF_INJECTION", "description": "LF injection in origin"},
]


class FrameworkDetector:
    def __init__(self):
        self._detected: Optional[FrameworkInfo] = None

    def detect(self, response_headers: dict[str, str]) -> Optional[FrameworkInfo]:
        """Detect framework from response headers."""
        headers_lower = {k.lower(): v for k, v in response_headers.items()}
        server = headers_lower.get("server", "")
        powered_by = headers_lower.get("x-powered-by", "")
        candidates: list[tuple[FrameworkInfo, float]] = []

        for sig in FRAMEWORK_SIGNATURES:
            score = 0.0
            # Exact header match
            for hdr, val in sig.get("headers", {}).items():
                hdr_lower = hdr.lower()
                if hdr_lower in headers_lower:
                    if isinstance(val, list):
                        if any(re.search(p, headers_lower[hdr_lower], re.I) for p in val):
                            score += 0.5
                    elif val is not None and headers_lower[hdr_lower] == val:
                        score += 0.5

            # Server header pattern
            for pat in sig.get("server_patterns", []):
                if re.search(pat, server, re.I):
                    score += 0.4

            # Any of these headers present
            for hdr, expected_val in sig.get("headers_any", {}).items():
                hdr_lower = hdr.lower()
                if hdr_lower in headers_lower:
                    if expected_val is None:
                        score += 0.2
                    elif headers_lower[hdr_lower] == expected_val:
                        score += 0.3

            # Response body patterns (check in body if available)
            # This is handled separately in the scan

            if score > 0:
                candidates.append((
                    FrameworkInfo(
                        name=sig["name"],
                        version=self._extract_version(server, powered_by),
                        confidence=min(score, 1.0),
                        server_header=server,
                        powered_by=powered_by,
                    ),
                    score,
                ))

        if not candidates:
            return None

        candidates.sort(key=lambda x: x[1], reverse=True)
        self._detected = candidates[0][0]
        return self._detected

    def _extract_version(self, server: str, powered_by: str) -> str:
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", server + " " + powered_by)
        return m.group(1) if m else ""

    def get_bypass_origins(self, framework_name: str, hostname: str, scheme: str = "https") -> list[dict]:
        """Generate framework-specific bypass origins for the given hostname."""
        bypasses = FRAMEWORK_BYPASSES.get(framework_name, [])
        origins = []
        for bp in bypasses:
            origin = f"{scheme}://{hostname}{bp['origin_suffix']}"
            origins.append({
                "origin": origin,
                "type": bp["type"],
                "description": bp["description"],
                "framework": framework_name,
            })
        return origins

    def get_generic_bypasses(self, hostname: str, scheme: str = "https") -> list[dict]:
        """Generate generic bypasses applicable to any framework."""
        origins = []
        for bp in GENERIC_BYPASSES:
            origin = f"{scheme}://{hostname}{bp['origin_suffix']}"
            origins.append({
                "origin": origin,
                "type": bp["type"],
                "description": bp["description"],
                "framework": "generic",
            })
        return origins

    def get_all_bypasses(self, hostname: str, scheme: str = "https") -> list[dict]:
        """Get bypass origins for the detected framework + generic ones."""
        origins = []
        if self._detected:
            origins.extend(self.get_bypass_origins(
                self._detected.name, hostname, scheme
            ))
        origins.extend(self.get_generic_bypasses(hostname, scheme))
        return origins
