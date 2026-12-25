"""Download a backup for the container's first start (OPSDESK_VPN_RESTORE_URL, the Move link).

Only http and https are followed, redirects included, and never from https down to http. When
OPSDESK_VPN_RESTORE_SHA256 is set the download must match it; an http link needs it, since anyone on
the way could swap the backup. Usage: fetch.py URL OUTPUT_FILE
"""

import hashlib
import os
import sys
import urllib.error
import urllib.request

MAX_BYTES = 64 * 1024 * 1024


class _WebOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith(("http://", "https://")):
            raise urllib.error.URLError("refusing to follow a redirect to %s" % newurl.split(":")[0])
        if req.full_url.lower().startswith("https://") and not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("refusing to follow a redirect from https to http")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def main(url, out_path):
    if not url.lower().startswith(("http://", "https://")):
        print("the restore link must start with https:// or http://", file=sys.stderr)
        return 1
    want = os.environ.get("OPSDESK_VPN_RESTORE_SHA256", "").strip().lower()
    if not want and not url.lower().startswith("https://"):
        print("an http:// restore link also needs OPSDESK_VPN_RESTORE_SHA256", file=sys.stderr)
        return 1
    opener = urllib.request.build_opener(_WebOnly)
    digest = hashlib.sha256()
    size = 0
    with opener.open(url, timeout=180) as r, open(out_path, "wb") as f:  # noqa: S310 - scheme checked above
        while chunk := r.read(1 << 20):
            size += len(chunk)
            if size > MAX_BYTES:
                print("the backup is larger than %d MiB" % (MAX_BYTES >> 20), file=sys.stderr)
                return 1
            digest.update(chunk)
            f.write(chunk)
    if want and digest.hexdigest() != want:
        print("the download does not match OPSDESK_VPN_RESTORE_SHA256", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1], sys.argv[2]))
    except (OSError, urllib.error.URLError) as e:
        print("download failed: %s" % e, file=sys.stderr)
        sys.exit(1)
