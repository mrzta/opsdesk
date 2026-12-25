"""QR codes via the qrencode binary. Never a CDN.

`qr_svg()` returns the SVG bytes or None when qrencode is missing or fails; callers then
show the link/file without a code instead of breaking the page.
"""

import logging
import subprocess

from opsdesk.logging_setup import degraded
from opsdesk.web.ctx import app_config

log = logging.getLogger(__name__)


def qr_svg(text):
    try:
        r = subprocess.run(
            [app_config().qrencode, "-t", "SVG", "-l", "L", "-m", "2", "-o", "-"],
            input=str(text).encode(),
            capture_output=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        degraded(log, "qrencode", e)
        return None
    if r.returncode != 0:
        degraded(
            log,
            "qrencode (exit %d)" % r.returncode,
            RuntimeError((r.stderr or b"").decode("utf-8", "replace")[-200:]),
        )
        return None
    return r.stdout
