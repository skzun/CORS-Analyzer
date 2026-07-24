class DomainError(Exception):
    pass


class InvalidOriginError(DomainError):
    def __init__(self, origin: str, reason: str = "invalid format"):
        self.origin = origin
        self.reason = reason
        super().__init__(f"Invalid origin '{origin}': {reason}")


class ScanNotFoundError(DomainError):
    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        super().__init__(f"Scan not found: {scan_id}")


class ScanAlreadyRunningError(DomainError):
    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        super().__init__(f"Scan is already running: {scan_id}")


class HttpClientError(DomainError):
    def __init__(self, url: str, status_code: int, message: str = ""):
        self.url = url
        self.status_code = status_code
        super().__init__(f"HTTP error {status_code} for {url}: {message}")


class ConfigurationError(DomainError):
    pass
