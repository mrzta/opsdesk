#!/usr/bin/env python3
"""Download the IP-to-country tables (CC0, ip-location-db) and write one compact binary.

Usage: make-countries.py DEST

The binary is sorted non-overlapping ranges for IPv4 (start, end, country code) and IPv6
(first 64 bits only), meant to be read with mmap + bisect without loading it into memory.
Data:
https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/geo-whois-asn-country-ipv4-num.csv
https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/geo-whois-asn-country-ipv6-num.csv
"""

import contextlib
import os
import struct
import sys
import tempfile
import time
import urllib.request
from array import array
from collections.abc import Iterable, Sequence

BASE = "https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/geo-whois-asn-country-"
IPV4_URL = BASE + "ipv4-num.csv"
IPV6_URL = BASE + "ipv6-num.csv"
MAGIC = b"OCG1"
HEADER = struct.Struct("<4sIIIII")
MIN_IPV4_ROWS = 100000
MAX_FILE = 32 * 1024 * 1024  # it is 7 MB in December 2026
ATTEMPTS = 4  # one download and up to three retries
USER_AGENT = "opsdesk-vpn"

Row = tuple[int, int, str]


def download(url: str, attempts: int = ATTEMPTS) -> bytes:
    """Download a URL as bytes, retrying up to three times after the first failure."""
    last: Exception | None = None
    for attempt in range(max(1, attempts)):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310 - fixed https
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed https URL
                data = response.read(MAX_FILE + 1)
                if len(data) > MAX_FILE:
                    raise RuntimeError("response from %s exceeds %d bytes" % (url, MAX_FILE))
                return data
        except Exception as e:  # noqa: BLE001 - retry every network/HTTP error
            last = e
            if attempt + 1 < attempts:
                time.sleep(0.5 * (attempt + 1))
    raise RuntimeError("could not download %s: %s" % (url, last))


def parse_rows(data: bytes, bits: int = 32) -> list[Row]:
    """Parse start,end,CC CSV rows; skip malformed rows and codes."""
    out: list[Row] = []
    maximum = (1 << bits) - 1
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)
    for line in text.splitlines():
        parts = line.strip().split(",")
        if len(parts) != 3:
            continue
        try:
            start, end = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        code = parts[2].strip().upper()
        if len(code) != 2 or not code.isascii() or not code.isalpha():
            continue
        if start > end or start < 0 or start > maximum:
            continue
        end = min(end, maximum)
        out.append((start, end, code))
    return out


def _merge(rows: Iterable[Row], bits: int) -> list[Row]:
    maximum = (1 << bits) - 1
    cleaned: list[Row] = []
    for start, end, code in rows:
        code = str(code or "").strip().upper()
        if len(code) != 2 or not code.isascii() or not code.isalpha():
            continue
        start, end = int(start), int(end)
        if start < 0 or start > maximum:
            continue
        end = min(end, maximum)
        if end < start:
            continue
        cleaned.append((start, end, code))
    cleaned.sort()
    merged: list[Row] = []
    for start, end, code in cleaned:
        if merged:
            last_start, last_end, last_code = merged[-1]
            if start <= last_end + 1 and code == last_code:
                if end > last_end:
                    merged[-1] = (last_start, end, code)
                continue
            if start <= last_end:
                start = last_end + 1
                if start > end:
                    continue
        merged.append((start, end, code))
    return merged


def _ipv6_rows(rows: Iterable[Row]) -> list[Row]:
    """Keep the first 64 bits of IPv6 ranges."""
    maximum = (1 << 64) - 1
    out: list[Row] = []
    for start, end, code in rows:
        try:
            start, end = int(start), int(end)
        except TypeError, ValueError:
            continue
        if start < 0 or end < start:
            continue
        first = start >> 64
        last = min(end >> 64, maximum)
        if first > maximum:
            continue
        out.append((first, last, str(code)))
    return out


def _pack(v4: Sequence[Row], v6: Sequence[Row]) -> bytes:
    v4_items = _merge(v4, 32)
    v6_items = _merge(_ipv6_rows(v6), 64)

    def ints(values: list[int], kind: str) -> bytes:
        arr = array(kind, values)
        if sys.byteorder != "little":
            arr.byteswap()
        return arr.tobytes()

    v4_starts = ints([r[0] for r in v4_items], "I")
    v4_ends = ints([r[1] for r in v4_items], "I")
    v4_cc = b"".join(r[2].encode("ascii") for r in v4_items)
    v4_section = v4_starts + v4_ends + v4_cc

    v6_starts = ints([r[0] for r in v6_items], "Q")
    v6_ends = ints([r[1] for r in v6_items], "Q")
    v6_cc = b"".join(r[2].encode("ascii") for r in v6_items)
    v6_section = v6_starts + v6_ends + v6_cc

    v4_off = HEADER.size
    v6_off = (v4_off + len(v4_section) + 7) & ~7
    padding = b"\0" * (v6_off - (v4_off + len(v4_section)))
    header = HEADER.pack(MAGIC, v4_off, len(v4_items), v6_off, len(v6_items), 0)
    data = header + v4_section + padding + v6_section
    if len(data) > MAX_FILE:
        raise ValueError("countries binary is %d bytes, over %d" % (len(data), MAX_FILE))
    return data


def write_countries(dest: str, v4_rows: Sequence[Row], v6_rows: Sequence[Row]) -> int:
    """Write the compact countries binary to DEST atomically; return its size."""
    data = _pack(v4_rows, v6_rows)
    directory = os.path.dirname(dest) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".countries-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), 0o644)  # the app does not run as the user who builds the image
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return len(data)


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise SystemExit("usage: make-countries.py DEST")
    dest = args[0]
    v4_data = download(IPV4_URL)
    v6_data = download(IPV6_URL)
    v4_rows = parse_rows(v4_data, 32)
    if len(v4_rows) < MIN_IPV4_ROWS:
        raise SystemExit("only %d IPv4 rows downloaded (need %d)" % (len(v4_rows), MIN_IPV4_ROWS))
    v6_rows = parse_rows(v6_data, 128)
    size = write_countries(dest, v4_rows, v6_rows)
    print("%d IPv4 rows, %d IPv6 rows, %d bytes -> %s" % (len(v4_rows), len(v6_rows), size, dest))


if __name__ == "__main__":
    main()
