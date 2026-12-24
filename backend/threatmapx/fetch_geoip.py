"""Download the country database: python -m threatmapx.fetch_geoip [target file]

Source: https://github.com/sapics/ip-location-db (geo-whois-asn-country, CC0), published on npm.
"""
from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "2.3.2026061719"
URL = f"https://registry.npmjs.org/@ip-location-db/geo-whois-asn-country-mmdb/-/geo-whois-asn-country-mmdb-{VERSION}.tgz"
SHA256 = "c5f7c0e9bd6a6ccb5a2e9634764544a0d08bd0bd8788b8aedfac87bea184c652"


def main() -> None:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "./geoip/country.mmdb")
    with urllib.request.urlopen(URL, timeout=120) as response:
        archive = response.read()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        data = tar.extractfile("package/geo-whois-asn-country.mmdb").read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("The downloaded database does not match the expected checksum.")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    print(f"saved {target} ({len(data) / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
