"""Settings, read once from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("THREATMAPX_DATA_DIR", "./var")))
    password: str = field(default_factory=lambda: os.getenv("THREATMAPX_PASSWORD", ""))
    # Set when the dashboard is served over HTTPS, so the session cookie is never sent in clear text.
    secure_cookies: bool = field(default_factory=lambda: _bool("THREATMAPX_SECURE_COOKIES"))
    # Number of reverse proxies in front of the app. 0 means X-Forwarded-For is ignored.
    trusted_proxies: int = field(default_factory=lambda: int(os.getenv("THREATMAPX_TRUSTED_PROXIES", "0")))
    geoip_db: Path = field(default_factory=lambda: Path(os.getenv("THREATMAPX_GEOIP_DB", "./geoip/country.mmdb")))
    frontend_dir: Path = field(default_factory=lambda: Path(os.getenv("THREATMAPX_FRONTEND_DIR", "../out")))
    alert_webhook: str = field(default_factory=lambda: os.getenv("THREATMAPX_ALERT_WEBHOOK", ""))
    retention_days: int = field(default_factory=lambda: int(os.getenv("THREATMAPX_RETENTION_DAYS", "90")))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "threatmapx.db"
