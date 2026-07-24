from dataclasses import dataclass, field


@dataclass
class HttpResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    url: str
    method: str
