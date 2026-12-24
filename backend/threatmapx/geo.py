"""Address to country lookup from a local database file. No visitor address is sent to anyone.

Country is as precise as this gets: points are drawn at the middle of the country, not at a city.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import maxminddb

COUNTRIES: dict[str, tuple[str, float, float]] = {
    code: tuple(row) for code, row in
    json.loads((Path(__file__).parent / "data" / "countries.json").read_text(encoding="utf-8")).items()
}


class Geo:
    def __init__(self, path: Path) -> None:
        self.reader = maxminddb.open_database(path) if path.exists() else None

    def country(self, ip: str) -> str | None:
        """ISO code, or None for private addresses and unknown ones."""
        if self.reader is None:
            return None
        try:
            record = self.reader.get(str(ipaddress.ip_network(ip).network_address))
        except ValueError:
            return None
        return record.get("country_code") if isinstance(record, dict) else None


def place(code: str | None) -> dict:
    row = COUNTRIES.get(code or "")
    return {"code": code, "country": row[0] if row else code, "lat": row[1] if row else None, "lng": row[2] if row else None}
