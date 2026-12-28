"""OpsDesk VPN: web admin for a WireGuard server.

This file is only the entry point: `app:app` for gunicorn, plus the CLI commands docker/jobs.sh
runs. The application itself is the `opsdesk` package (see docs/ARCHITECTURE.md).
"""

import json
import sys

from opsdesk.core import OpContext
from opsdesk.core.collect import collect
from opsdesk.web.factory import create_app, set_password_cli

if __name__ == "__main__":
    if sys.argv[1:2] == ["set-password"]:
        set_password_cli(sys.argv[2:])
    elif sys.argv[1:2] == ["collect-history"]:
        # Run by docker/jobs.sh every minute. stdout carries exactly one JSON line; a failure logs its
        # traceback to stderr and exits 1.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            app = create_app()
            with app.app_context():
                result = collect(OpContext(container=app.extensions["opsdesk"]))
        except Exception:
            logging.getLogger("opsdesk.collect").exception("collect-history failed")
            sys.exit(1)
        print(json.dumps(result))
    else:
        sys.exit("usage: python3 app.py set-password [username] | collect-history")
else:
    app = create_app()
    # Only the web server: the minute job builds an app too, and must not clear what it is passing on.
    import contextlib

    from opsdesk.core import spool

    with contextlib.suppress(OSError):
        spool.clear(app.extensions["opsdesk"])
