"""Whether this server was told to stop. Live streams never end by themselves, so they check this:
otherwise one open browser tab holds up a stop until it is forced."""

import signal

_stopping = False


def is_stopping() -> bool:
    return _stopping


def watch_for_stop() -> None:
    """Note SIGTERM, then let the web server's own handler do its work (gunicorn.conf.py)."""
    before = signal.getsignal(signal.SIGTERM)

    def on_term(sig, frame):
        global _stopping
        _stopping = True  # a plain flag: a signal handler must not wait for a lock
        if callable(before):
            before(sig, frame)

    signal.signal(signal.SIGTERM, on_term)
