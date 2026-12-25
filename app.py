"""OpsDesk VPN: web admin for a WireGuard server.

This file is only the entry point: `app:app` for gunicorn, plus the CLI commands docker/jobs.sh
runs. The application itself is the `opsdesk` package (see docs/ARCHITECTURE.md).
"""

import json
import sys
from dataclasses import asdict

from opsdesk.core import OpContext
from opsdesk.core.activity import collect_history
from opsdesk.web.factory import create_app, set_password_cli

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "set-password":
        set_password_cli(sys.argv[2:])
    elif len(sys.argv) >= 2 and sys.argv[1] == "collect-history":
        # Run by docker/jobs.sh every minute: one snapshot sample, event detection,
        # pruning, alert evaluation. stdout carries exactly one JSON line; a failure logs
        # its traceback to stderr and exits 1.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            app = create_app()
            with app.app_context():
                result = asdict(collect_history(OpContext(container=app.extensions["opsdesk"])))
        except Exception:
            logging.getLogger("opsdesk.collect").exception("collect-history failed")
            sys.exit(1)
        print(json.dumps(result))
    elif len(sys.argv) >= 2 and sys.argv[1] == "backups":
        # Every 300 s (and within 5 s of $STATE/backup-now): run due and queued backup jobs.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            print(json.dumps(create_app().extensions["opsdesk"].backup_plans.run_job()))
        except Exception:
            logging.getLogger("opsdesk.backups").exception("the backups job failed")
            sys.exit(1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "heal":
        # Every half minute (docker/jobs.sh): the self-healing rules look, and fix what they are for.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            print(json.dumps({"tried": create_app().extensions["opsdesk"].healing.run()}))
        except Exception:
            logging.getLogger("opsdesk.healing").exception("the self-healing rules failed")
            sys.exit(1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "morning":
        # When the collector marked a morning summary due (docker/jobs.sh): write and send it.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            from opsdesk.core import daily, morning

            box = create_app().extensions["opsdesk"]
            print(json.dumps({**morning.run_due(box), "news": daily.run_due(box)}))
        except Exception:
            logging.getLogger("opsdesk.morning").exception("the morning summary failed")
            sys.exit(1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "alert-causes":
        # After an alert went out (docker/jobs.sh): the likely cause, added to the notification on the phone.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            from opsdesk.core.explain import causes

            print(json.dumps({"sent": causes(create_app().extensions["opsdesk"])}))
        except Exception:
            logging.getLogger("opsdesk.ai").exception("looking for the cause of an alert failed")
            sys.exit(1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "home-look":
        # Every two minutes (docker/jobs.sh): who is on the home network, and is anything new there.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            print(json.dumps({"seen": create_app().extensions["opsdesk"].home.run()}))
        except Exception:
            logging.getLogger("opsdesk.homenet").exception("looking at the home network failed")
            sys.exit(1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "cves-refresh":
        # Daily, or sooner when a server check found uncovered packages (at most once an hour),
        # under nice: download the free CVE lists one at a time and store the matching result.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            with create_app().app_context():
                from flask import current_app

                result = current_app.extensions["opsdesk"].cves.refresh_due()
        except Exception:
            logging.getLogger("opsdesk.cves").exception("cves-refresh failed")
            sys.exit(1)
        print(json.dumps(result))
    elif len(sys.argv) >= 2 and sys.argv[1] == "collect-patching":
        # Run by docker/jobs.sh every 5 minutes: pending-reboot watcher for every host,
        # full patch-status when a snapshot is >25 min old, then patching alert evaluation.
        # Stores into history.db.
        import logging

        from opsdesk.logging_setup import configure_logging

        configure_logging()
        try:
            with create_app().app_context():
                from flask import current_app

                svc = current_app.extensions["opsdesk"].patching
                result = svc.collect_all()
        except Exception:
            logging.getLogger("opsdesk.collect-patching").exception("collect-patching failed")
            sys.exit(1)
        print(json.dumps(result))
    else:
        sys.exit(
            "usage: python3 app.py set-password [username] | collect-history | collect-patching"
            " | cves-refresh | backups | heal | home-look | alert-causes | morning"
        )
else:
    app = create_app()
    # Only the web server: the minute jobs build an app too, and must not clear what it is passing on.
    import contextlib

    from opsdesk.core import spool

    with contextlib.suppress(OSError):
        spool.clear(app.extensions["opsdesk"])
    # Copies and moves that a restart (an update, too) broke off carry on by themselves.
    from opsdesk.core import transfers

    transfers.resume(app.extensions["opsdesk"])
    # Updates that a restart broke off say so instead of showing "Running…" for good.
    try:
        app.extensions["opsdesk"].patching.close_interrupted()
    except Exception:  # noqa: BLE001 - the web interface must start whatever the history holds
        import logging

        logging.getLogger("opsdesk.patching").exception("interrupted updates were not closed")
    # The served app runs Update all; this moves a soaking or waiting rollout on (§16).
    app.extensions["opsdesk"].patching.start_rollout_ticker()
