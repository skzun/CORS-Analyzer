from app.domain.value_objects.cors_header import CorsHeaders
from app.domain.value_objects.origin import Origin


def parse_cors_headers(headers: dict[str, str]) -> CorsHeaders:
    return CorsHeaders(headers)


def parse_origin(origin_value: str) -> Origin:
    return Origin(origin_value)


def origin_matches_pattern(origin: Origin, pattern: str) -> bool:
    if pattern == "*":
        return True
    if pattern == origin.value:
        return True
    if pattern.startswith("*."):
        domain_part = pattern[2:]
        if origin.hostname == domain_part:
            return True
        if origin.hostname.endswith("." + domain_part):
            return True
    return False


def is_origin_reflection(origin: Origin, acao_value: str) -> bool:
    if acao_value == "*" or acao_value == "null":
        return False
    return acao_value == origin.value


def has_wildcard_with_credentials(cors: CorsHeaders) -> bool:
    return cors.allow_origin == "*" and cors.allow_credentials


def is_dangerous_method(method: str) -> bool:
    dangerous = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
    return method.upper() in dangerous


def excessive_max_age(max_age: Optional[int], limit: int = 7200) -> bool:
    if max_age is None:
        return False
    return max_age > limit
