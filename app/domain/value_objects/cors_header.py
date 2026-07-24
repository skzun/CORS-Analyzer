from typing import Optional


class CorsHeaders:
    def __init__(self, headers: dict[str, str]):
        self._headers = {k.lower(): v for k, v in headers.items()}

    @property
    def allow_origin(self) -> Optional[str]:
        return self._headers.get("access-control-allow-origin")

    @property
    def allow_credentials(self) -> bool:
        val = self._headers.get("access-control-allow-credentials", "false")
        return val.lower() == "true"

    @property
    def allow_methods(self) -> list[str]:
        val = self._headers.get("access-control-allow-methods", "")
        return [m.strip() for m in val.split(",") if m.strip()]

    @property
    def allow_headers(self) -> list[str]:
        val = self._headers.get("access-control-allow-headers", "")
        return [h.strip() for h in val.split(",") if h.strip()]

    @property
    def max_age(self) -> Optional[int]:
        val = self._headers.get("access-control-max-age")
        if val:
            try:
                return int(val)
            except ValueError:
                return None
        return None

    @property
    def expose_headers(self) -> list[str]:
        val = self._headers.get("access-control-expose-headers", "")
        return [h.strip() for h in val.split(",") if h.strip()]

    @property
    def vary(self) -> list[str]:
        val = self._headers.get("vary", "")
        return [v.strip() for v in val.split(",") if v.strip()]

    @property
    def has_vary_origin(self) -> bool:
        return "origin" in [v.lower() for v in self.vary]

    def get(self, name: str) -> Optional[str]:
        return self._headers.get(name.lower())

    def has_cors_headers(self) -> bool:
        return self.allow_origin is not None
