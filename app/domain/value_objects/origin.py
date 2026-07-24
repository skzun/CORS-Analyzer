import re
from urllib.parse import urlparse


class Origin:
    def __init__(self, value: str):
        self._value = value.strip()
        self._validate()

    def _validate(self) -> None:
        if not self._value:
            raise ValueError("Origin cannot be empty")
        if len(self._value) > 2048:
            raise ValueError("Origin too long")

    @property
    def value(self) -> str:
        return self._value

    @property
    def is_null(self) -> bool:
        return self._value.lower() == "null"

    @property
    def is_wildcard(self) -> bool:
        return self._value == "*"

    @property
    def scheme(self) -> str:
        parsed = urlparse(self._value)
        return parsed.scheme

    @property
    def hostname(self) -> str:
        parsed = urlparse(self._value)
        return parsed.hostname or ""

    @property
    def port(self) -> int:
        parsed = urlparse(self._value)
        return parsed.port or (443 if parsed.scheme == "https" else 80)

    def has_scheme(self) -> bool:
        return bool(urlparse(self._value).scheme)

    def has_crlf(self) -> bool:
        return "\r" in self._value or "\n" in self._value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Origin):
            return NotImplemented
        return self._value == other._value

    def __str__(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"Origin('{self._value}')"
