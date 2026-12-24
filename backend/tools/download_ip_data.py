"""Download the free IP owner list (about 11 MB) that adds country and company names to the Hosts page.

Run it again every few months for fresh data:  python tools/download_ip_data.py
"""

from pathlib import Path
import sys
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.ipinfo import DATA_FILE, IpInfo  # noqa: E402

URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"


def main() -> int:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    partial = DATA_FILE.with_suffix(".part")
    try:
        request = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0 (NetPulse)"})
        with urllib.request.urlopen(request, timeout=60) as response, partial.open("wb") as out:
            while chunk := response.read(1 << 20):
                out.write(chunk)
        info = IpInfo()
        info.load(partial)
        if not info.ready:
            raise OSError("the file is not in the expected format")
        partial.replace(DATA_FILE)
    except OSError as exc:
        partial.unlink(missing_ok=True)
        print(f"IP owner data was not downloaded: {exc}")
        return 1
    print(f"Saved {DATA_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
