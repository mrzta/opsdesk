import datetime
import re
import sys
import threading

_BREAKS = re.compile(r"[\s\x00-\x1f\x7f-\x9f]+")


def _one_line(value):
    """A log value on a single line: a line break typed into a name or message must not start a
    fake line (the sign-in history is read back from this log)."""
    return _BREAKS.sub(" ", str(value))


class ActionLog:
    """One text line per action. The web layer says who and from where; this only writes."""

    def __init__(self, path, stream=None):
        self.path = path
        self._stream = stream
        self._lock = threading.Lock()

    def record(self, action, *, user, ip, name="", result="ok", **extra):
        ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        parts = [ts, "user=%s" % _one_line(user), "ip=%s" % _one_line(ip), "action=%s" % action]
        if name:
            parts.append("client=%s" % _one_line(name))
        parts += ["%s=%s" % (k, _one_line(v)) for k, v in extra.items()]
        parts.append("result=%s" % _one_line(result)[:200])
        line = " ".join(parts)
        try:
            with self._lock, open(self.path, "a") as f:
                f.write(line + "\n")
        except OSError as e:
            # The action has already happened: a full disk or bad permissions must not turn it into a 500.
            print("action log unwritable (%s): %s" % (e, line), file=self._stream or sys.stderr, flush=True)
