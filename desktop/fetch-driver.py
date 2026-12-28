"""Gets WireGuard's signed driver library for the build: fetch-driver.py <url> <sha256> <folder> [zip].

The zip comes from <url>, or is the given file. Either way nothing is taken from it unless its SHA-256
is the pinned one. Used by build.sh only."""

import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

LIMIT = 16 << 20


def main() -> None:
    url, want, folder = sys.argv[1], sys.argv[2], Path(sys.argv[3])
    if len(sys.argv) > 4 and sys.argv[4]:
        data = Path(sys.argv[4]).read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - the URL and hash are fixed
            data = r.read(LIMIT + 1)
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SystemExit("the driver library is not the pinned one: SHA-256 is %s, not %s" % (got, want))
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        dll = z.read("wireguard-nt/bin/amd64/wireguard.dll")
        texts = [n for n in z.namelist() if n.startswith("wireguard-nt/LICENSE")]
        if len(texts) != 1:
            raise SystemExit("the driver library came without its licence")
        text = z.read(texts[0])
    (folder / "wireguard.dll").write_bytes(dll)
    (folder / "driver-license.txt").write_bytes(text)


main()
