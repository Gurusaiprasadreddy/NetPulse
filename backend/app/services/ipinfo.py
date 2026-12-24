"""Country and owner of public IP addresses, from a local file. No address is ever sent anywhere.

The file comes from https://iptoasn.com (public domain). Get it with tools/download_ip_data.py.
"""

from bisect import bisect_right
import gzip
from ipaddress import ip_address
import logging
from pathlib import Path
from socket import AF_INET6, inet_aton, inet_pton

logger = logging.getLogger(__name__)

DATA_FILE = Path(__file__).resolve().parents[2] / "data" / "ip2asn-combined.tsv.gz"


class IpInfo:
    def __init__(self) -> None:
        # One sorted table per IP version: range starts, range ends, index of the owner
        self._tables: dict[int, tuple[list[int], list[int], list[int]]] = {4: ([], [], []), 6: ([], [], [])}
        self._owners: list[tuple[str, str]] = []
        self.loading = False

    @property
    def ready(self) -> bool:
        return bool(self._owners)

    def load(self, path: Path | None = None) -> None:
        path = path or DATA_FILE
        if not path.exists():
            return
        self.loading = True
        try:
            tables: dict[int, tuple[list[int], list[int], list[int]]] = {4: ([], [], []), 6: ([], [], [])}
            owners: dict[tuple[str, str], int] = {}
            with gzip.open(path, "rt", encoding="utf-8", newline="") as file:
                for line in file:
                    start, end, asn, country, name = line.rstrip("\r\n").split("\t")
                    if asn == "0":
                        continue
                    # Much faster than ip_address() for the 700,000 lines
                    v6 = ":" in start
                    first, last = (inet_pton(AF_INET6, a) if v6 else inet_aton(a) for a in (start, end))
                    starts, ends, index = tables[6 if v6 else 4]
                    starts.append(int.from_bytes(first))
                    ends.append(int.from_bytes(last))
                    index.append(owners.setdefault((country, name), len(owners)))
            self._tables, self._owners = tables, list(owners)
            logger.info("IP owner data loaded (%d networks)", len(self._owners))
        except (OSError, ValueError, EOFError) as exc:
            logger.warning("IP owner data could not be read: %s", exc)
        finally:
            self.loading = False

    def lookup(self, ip: str) -> dict[str, str | None]:
        """Return the two-letter country code and the network owner, or None for both."""
        address = ip_address(ip)
        starts, ends, index = self._tables[address.version]
        value = int(address)
        i = bisect_right(starts, value) - 1
        if i < 0 or value > ends[i]:
            return {"country": None, "owner": None}
        country, owner = self._owners[index[i]]
        return {"country": country if len(country) == 2 else None, "owner": owner or None}
