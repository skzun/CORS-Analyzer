"""
Test factories for CORS Analyzer using factory_boy.
"""
import factory
from factory import Faker, SubFactory, LazyAttribute, Sequence, Trait
from factory.fuzzy import FuzzyChoice, FuzzyInteger
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
import uuid


class ScanConfigFactory(factory.DictFactory):
    max_redirects = 10
    timeout = 30
    follow_redirects = True
    user_agent = Faker("user_agent")
    verify_ssl = True
    max_concurrent = 10
    scan_depth = 3
    include_subdomains = False
    custom_headers = factory.Dict({})
    auth = factory.Dict({})
    rate_limit = 100


class ScanFactory(factory.Factory):
    class Meta:
        model = dict

    id = LazyAttribute(lambda _: f"scan-{uuid.uuid4().hex[:12]}")
    target_url = Faker("url")
    status = FuzzyChoice(["pending", "running", "completed", "failed", "cancelled"])
    config = SubFactory(ScanConfigFactory)
    created_at = LazyAttribute(lambda _: datetime.utcnow() - timedelta(days=FuzzyInteger(0, 30).fuzz()))
    started_at = None
    completed_at = None
    progress = 0
    total_urls = 0
    scanned_urls = 0
    findings_count = 0
    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0
    info_count = 0
    error_message = None

    class Params:
        pending = Trait(status="pending", progress=0)
        running = Trait(status="running", progress=FuzzyInteger(1, 99), started_at=LazyAttribute(lambda _: datetime.utcnow()))
        completed = Trait(status="completed", progress=100, completed_at=LazyAttribute(lambda _: datetime.utcnow()))
        failed = Trait(status="failed", error_message=Faker("sentence"))
        with_findings = Trait(
            findings_count=FuzzyInteger(1, 50),
            critical_count=FuzzyInteger(0, 5),
            high_count=FuzzyInteger(0, 10),
            medium_count=FuzzyInteger(0, 20),
            low_count=FuzzyInteger(0, 15),
            info_count=FuzzyInteger(0, 10)
        )


class FindingFactory(factory.Factory):
    class Meta:
        model = dict

    id = LazyAttribute(lambda _: f"finding-{uuid.uuid4().hex[:12]}")
    scan_id = Faker("uuid4")
    type = FuzzyChoice([
        "ORIGIN_REFLECTION",
        "ORIGIN_REFLECTION_CREDENTIALS",
        "NULL_ORIGIN_ACCEPTED",
        "NULL_ORIGIN_CREDENTIALS",
        "WILDCARD_WITH_CREDENTIALS",
        "WILDCARD_ORIGIN",
        "PREFLIGHT_DANGEROUS_METHODS",
        "PREFLIGHT_CUSTOM_HEADERS",
        "HEADER_INJECTION_CRLF",
        "MULTIPLE_ORIGIN_FIRST_WINS",
        "WILDCARD_MATCHES_ROOT",
        "MISSING_VARY_ORIGIN",
        "SUBDOMAIN_REFLECTION",
        "REGEX_BYPASS_SUFFIX",
        "REGEX_BYPASS_PREFIX",
        "DATA_SCHEME_ORIGIN",
        "WILDCARD_MULTI_LEVEL_MATCH",
        "TLD_WILDCARD"
    ])
    severity = FuzzyChoice(["critical", "high", "medium", "low", "info"])
    title = Faker("sentence", nb_words=6)
    description = Faker("paragraph", nb_sentences=3)
    evidence = Faker("paragraph", nb_sentences=2)
    cvss_score = FuzzyChoice([9.8, 8.1, 7.5, 6.5, 5.3, 3.7, 0.0])
    cwe_id = FuzzyChoice(["CWE-346", "CWE-284", "CWE-113", "CWE-200", "CWE-668"])
    url = Faker("url")
    method = FuzzyChoice(["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    request_headers = factory.Dict({"Origin": Faker("url")})
    response_headers = factory.Dict({"Access-Control-Allow-Origin": Faker("url")})
    created_at = LazyAttribute(lambda _: datetime.utcnow() - timedelta(days=FuzzyInteger(0, 30).fuzz()))

    class Params:
        critical = Trait(severity="critical", cvss_score=9.8)
        high = Trait(severity="high", cvss_score=7.5)
        medium = Trait(severity="medium", cvss_score=5.3)
        low = Trait(severity="low", cvss_score=3.7)
        info = Trait(severity="info", cvss_score=0.0)
        origin_reflection = Trait(type="ORIGIN_REFLECTION")
        credentials = Trait(type="ORIGIN_REFLECTION_CREDENTIALS")
        null_origin = Trait(type="NULL_ORIGIN_ACCEPTED")
        wildcard = Trait(type="WILDCARD_WITH_CREDENTIALS")
        preflight = Trait(type="PREFLIGHT_DANGEROUS_METHODS")
        header_injection = Trait(type="HEADER_INJECTION_CRLF")


class CorsTestCaseFactory(factory.Factory):
    class Meta:
        model = dict

    id = Sequence(lambda n: f"TC-{n:04d}")
    category = FuzzyChoice([
        "origin_reflection",
        "null_origin",
        "wildcard_credentials",
        "preflight",
        "header_injection",
        "multiple_origin",
        "subdomain_wildcard",
        "vary_header"
    ])
    severity = FuzzyChoice(["critical", "high", "medium", "low", "info"])
    name = Faker("sentence", nb_words=4)
    description = Faker("paragraph", nb_sentences=2)
    request = factory.Dict({
        "method": FuzzyChoice(["GET", "POST", "OPTIONS", "PUT", "DELETE"]),
        "path": Faker("uri_path"),
        "headers": factory.Dict({"Origin": Faker("url")})
    })
    response = factory.Dict({
        "status": FuzzyChoice([200, 204, 400, 403, 404]),
        "headers": factory.Dict({"Access-Control-Allow-Origin": Faker("url")}),
        "body": "{}"
    })
    expected_findings = factory.List([
        factory.Dict({
            "type": FuzzyChoice([
                "ORIGIN_REFLECTION",
                "NULL_ORIGIN_ACCEPTED",
                "WILDCARD_WITH_CREDENTIALS",
                "PREFLIGHT_DANGEROUS_METHODS",
                "HEADER_INJECTION_CRLF"
            ]),
            "severity": FuzzyChoice(["critical", "high", "medium", "low", "info"]),
            "evidence": Faker("sentence"),
            "cvss": FuzzyChoice(["9.8", "8.1", "7.5", "6.5", "5.3", "3.7"]),
            "cwe": FuzzyChoice(["CWE-346", "CWE-284", "CWE-113", "CWE-200"])
        })
    ])


class HttpRequestFactory(factory.Factory):
    class Meta:
        model = dict

    method = FuzzyChoice(["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
    url = Faker("url")
    headers = factory.Dict({
        "User-Agent": Faker("user_agent"),
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive"
    })
    params = factory.Dict({})
    json = None
    data = None
    cookies = factory.Dict({})
    timeout = 30.0
    follow_redirects = True

    class Params:
        with_origin = Trait(headers=factory.Dict({"Origin": Faker("url")}))
        with_credentials = Trait(
            headers=factory.Dict({
                "Origin": Faker("url"),
                "Cookie": Faker("sha256")
            })
        )
        preflight = Trait(
            method="OPTIONS",
            headers=factory.Dict({
                "Origin": Faker("url"),
                "Access-Control-Request-Method": FuzzyChoice(["POST", "PUT", "DELETE"]),
                "Access-Control-Request-Headers": "Content-Type, Authorization"
            })
        )
        malicious_origin = Trait(
            headers=factory.Dict({"Origin": "https://evil.com"})
        )
        null_origin = Trait(
            headers=factory.Dict({"Origin": "null"})
        )
        wildcard_origin = Trait(
            headers=factory.Dict({"Origin": "https://example.com"})
        )


class HttpResponseFactory(factory.Factory):
    class Meta:
        model = dict

    status_code = FuzzyChoice([200, 204, 400, 401, 403, 404, 500])
    headers = factory.Dict({
        "Content-Type": "application/json",
        "Server": "nginx"
    })
    content = b'{"message": "ok"}'
    url = Faker("url")
    method = "GET"
    encoding = "utf-8"
    extensions = factory.Dict({})

    class Params:
        with_acao = Trait(
            headers=factory.Dict({
                "Content-Type": "application/json",
                "Access-Control-Allow-Origin": Faker("url")
            })
        )
        with_credentials = Trait(
            headers=factory.Dict({
                "Content-Type": "application/json",
                "Access-Control-Allow-Origin": Faker("url"),
                "Access-Control-Allow-Credentials": "true"
            })
        )
        wildcard = Trait(
            headers=factory.Dict({
                "Content-Type": "application/json",
                "Access-Control-Allow-Origin": "*"
            })
        )
        preflight_response = Trait(
            status_code=204,
            headers=factory.Dict({
                "Access-Control-Allow-Origin": Faker("url"),
                "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE",
                "Access-Control-Allow-Headers": "Content-Type, Authorization",
                "Access-Control-Max-Age": "3600"
            }),
            content=b""
        )
        header_injection = Trait(
            headers=factory.Dict({
                "Content-Type": "application/json",
                "Access-Control-Allow-Origin": "https://evil.com",
                "X-Injected-Header": "malicious"
            })
        )


class TargetUrlFactory(factory.Factory):
    class Meta:
        model = dict

    id = Sequence(lambda n: f"url-{n:06d}")
    scan_id = Faker("uuid4")
    url = Faker("url")
    method = FuzzyChoice(["GET", "POST"])
    status = FuzzyChoice(["pending", "scanned", "failed", "skipped"])
    depth = 0
    parent_url = None
    discovered_at = LazyAttribute(lambda _: datetime.utcnow())
    scanned_at = None
    findings_count = 0
    error = None


class ScanSessionFactory(factory.Factory):
    class Meta:
        model = dict

    id = Faker("uuid4")
    name = Faker("sentence", nb_words=3)
    description = Faker("paragraph")
    target_urls = factory.List([Faker("url") for _ in range(FuzzyInteger(1, 10).fuzz())])
    config = SubFactory(ScanConfigFactory)
    status = FuzzyChoice(["draft", "scheduled", "running", "completed", "failed"])
    created_at = LazyAttribute(lambda _: datetime.utcnow() - timedelta(days=FuzzyInteger(0, 30).fuzz()))
    started_at = None
    completed_at = None
    tags = factory.List([Faker("word") for _ in range(FuzzyInteger(0, 5).fuzz())])


def create_cors_test_cases() -> List[Dict[str, Any]]:
    """Create comprehensive CORS test cases for unit testing."""
    return [
        {
            "id": "TC-OR-001",
            "name": "Basic Origin Reflection",
            "category": "origin_reflection",
            "severity": "high",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers": {"Origin": "https://attacker.com"}
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://attacker.com",
                    "Content-Type": "application/json"
                },
                "body": '{"data": "sensitive"}'
            },
            "expected_findings": [
                {
                    "type": "ORIGIN_REFLECTION",
                    "severity": "high",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-OR-002",
            "name": "Origin Reflection with Credentials",
            "category": "origin_reflection",
            "severity": "critical",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/user/profile",
                "headers": {
                    "Origin": "https://attacker.com",
                    "Cookie": "session=abc123"
                }
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://attacker.com",
                    "Access-Control-Allow-Credentials": "true",
                    "Content-Type": "application/json"
                },
                "body": '{"email": "victim@example.com"}'
            },
            "expected_findings": [
                {
                    "type": "ORIGIN_REFLECTION_CREDENTIALS",
                    "severity": "critical",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-NO-001",
            "name": "Null Origin Accepted",
            "category": "null_origin",
            "severity": "high",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers": {"Origin": "null"}
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "null",
                    "Content-Type": "application/json"
                },
                "body": "{}"
            },
            "expected_findings": [
                {
                    "type": "NULL_ORIGIN_ACCEPTED",
                    "severity": "high",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-WC-001",
            "name": "Wildcard with Credentials",
            "category": "wildcard_credentials",
            "severity": "critical",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/user/data",
                "headers": {"Origin": "https://example.com"}
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Content-Type": "application/json"
                },
                "body": '{"ssn": "123-45-6789"}'
            },
            "expected_findings": [
                {
                    "type": "WILDCARD_WITH_CREDENTIALS",
                    "severity": "critical",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-PF-001",
            "name": "Preflight Allows Dangerous Methods",
            "category": "preflight",
            "severity": "medium",
            "request": {
                "method": "OPTIONS",
                "url": "https://api.example.com/data",
                "headers": {
                    "Origin": "https://attacker.com",
                    "Access-Control-Request-Method": "DELETE",
                    "Access-Control-Request-Headers": "Content-Type"
                }
            },
            "response": {
                "status_code": 204,
                "headers": {
                    "Access-Control-Allow-Origin": "https://attacker.com",
                    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, PATCH",
                    "Access-Control-Allow-Headers": "Content-Type, Authorization",
                    "Access-Control-Max-Age": "86400"
                },
                "body": ""
            },
            "expected_findings": [
                {
                    "type": "PREFLIGHT_DANGEROUS_METHODS",
                    "severity": "medium",
                    "confidence": "medium"
                }
            ]
        },
        {
            "id": "TC-HI-001",
            "name": "CRLF Injection via Origin",
            "category": "header_injection",
            "severity": "critical",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers": {
                    "Origin": "https://attacker.com\r\nX-Injected: malicious"
                }
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://attacker.com",
                    "X-Injected": "malicious",
                    "Content-Type": "application/json"
                },
                "body": "{}"
            },
            "expected_findings": [
                {
                    "type": "HEADER_INJECTION_CRLF",
                    "severity": "critical",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-MO-001",
            "name": "Multiple Origin Headers - First Wins",
            "category": "multiple_origin",
            "severity": "high",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers_list": [
                    {"name": "Origin", "value": "https://attacker.com"},
                    {"name": "Origin", "value": "https://legitimate.com"}
                ]
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://attacker.com",
                    "Content-Type": "application/json"
                },
                "body": "{}"
            },
            "expected_findings": [
                {
                    "type": "MULTIPLE_ORIGIN_FIRST_WINS",
                    "severity": "high",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-SW-001",
            "name": "Wildcard Matches Root Domain",
            "category": "subdomain_wildcard",
            "severity": "high",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers": {"Origin": "https://example.com"}
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://example.com",
                    "Content-Type": "application/json"
                },
                "body": "{}"
            },
            "expected_findings": [
                {
                    "type": "WILDCARD_MATCHES_ROOT",
                    "severity": "high",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-SW-002",
            "name": "TLD Wildcard",
            "category": "subdomain_wildcard",
            "severity": "critical",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers": {"Origin": "https://evil.com"}
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://evil.com",
                    "Content-Type": "application/json"
                },
                "body": "{}"
            },
            "expected_findings": [
                {
                    "type": "TLD_WILDCARD",
                    "severity": "critical",
                    "confidence": "high"
                }
            ]
        },
        {
            "id": "TC-VH-001",
            "name": "Missing Vary Header",
            "category": "vary_header",
            "severity": "medium",
            "request": {
                "method": "GET",
                "url": "https://api.example.com/data",
                "headers": {"Origin": "https://example.com"}
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Access-Control-Allow-Origin": "https://example.com",
                    "Content-Type": "application/json"
                },
                "body": "{}"
            },
            "expected_findings": [
                {
                    "type": "MISSING_VARY_ORIGIN",
                    "severity": "medium",
                    "confidence": "medium"
                }
            ]
        }
    ]


# Pre-built test case collections
ORIGIN_REFLECTION_CASES = [c for c in create_cors_test_cases() if c["category"] == "origin_reflection"]
NULL_ORIGIN_CASES = [c for c in create_cors_test_cases() if c["category"] == "null_origin"]
WILDCARD_CASES = [c for c in create_cors_test_cases() if c["category"] == "wildcard_credentials"]
PREFLIGHT_CASES = [c for c in create_cors_test_cases() if c["category"] == "preflight"]
HEADER_INJECTION_CASES = [c for c in create_cors_test_cases() if c["category"] == "header_injection"]
MULTIPLE_ORIGIN_CASES = [c for c in create_cors_test_cases() if c["category"] == "multiple_origin"]
SUBDOMAIN_WILDCARD_CASES = [c for c in create_cors_test_cases() if c["category"] == "subdomain_wildcard"]
VARY_HEADER_CASES = [c for c in create_cors_test_cases() if c["category"] == "vary_header"]