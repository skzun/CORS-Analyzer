import os
import platform
from pathlib import Path


def _get_data_dir() -> Path:
    system = platform.system().lower()
    if system == "windows":
        base = os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")
    elif system == "linux":
        base = os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")
    else:
        base = Path.home() / ".cors-analyzer"
    data_dir = Path(base) / "cors-analyzer"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


class Settings:
    app_name: str = "CORS Analyzer"
    version: str = "0.1.0"
    debug: bool = False

    data_dir: Path = _get_data_dir()
    results_dir: Path = data_dir / "results"
    config_file: Path = data_dir / "config.yaml"
    db_path: Path = data_dir / "scans.json"

    scan_timeout: int = 30
    max_redirects: int = 10
    max_concurrent: int = 10
    user_agent: str = "CORS-Analyzer/0.1.0"

    platform_name: str = platform.system().lower()
    is_windows: bool = platform.system() == "Windows"
    is_linux: bool = platform.system() == "Linux"

    def __init__(self):
        self.results_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
