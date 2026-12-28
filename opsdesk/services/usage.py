"""Per-client data usage reports: calendar months in the server's time zone.

The hourly roll-ups in history.db are timestamped by their UTC hour start and keep
exactly the traffic deltas the minute collector recorded. Calendar months are
computed in local time, then the hourly buckets in that range are summed; the
same buckets are grouped into local calendar days for the daily breakdown. UTC
daily roll-ups cannot be used for this without shifting a whole day in any
non-UTC time zone.
"""

import calendar
import datetime

GIB = 1024**3
MAX_CAP_BYTES = 1024 * 1024**3  # 1 TiB: a sane upper bound for the form


def _bounds_for(year, month):
    start = int(datetime.datetime(year, month, 1).timestamp())
    if month == 12:
        next_year, next_month = year + 1, 1
    else:
        next_year, next_month = year, month + 1
    end = int(datetime.datetime(next_year, next_month, 1).timestamp())
    first = datetime.date(year, month, 1)
    return {
        "year": year,
        "month": month,
        "key": "%04d-%02d" % (year, month),
        "label": first.strftime("%B %Y"),
        "short_label": first.strftime("%b %Y"),
        "start": start,
        "end": end,
        "days": calendar.monthrange(year, month)[1],
    }


def month_bounds(now, offset=0):
    """Calendar-month bounds around `now` in local time (offset -1 = last month)."""
    local = datetime.datetime.fromtimestamp(int(now))
    total = local.year * 12 + (local.month - 1) + offset
    year, month0 = divmod(total, 12)
    return _bounds_for(year, month0 + 1)


def day_bounds(now, offset=0):
    """Start/end epochs of a local calendar day around `now` (offset -1 = yesterday)."""
    local = datetime.datetime.fromtimestamp(int(now)).date() + datetime.timedelta(days=offset)
    start = int(datetime.datetime(local.year, local.month, local.day).timestamp())
    nxt = local + datetime.timedelta(days=1)
    end = int(datetime.datetime(nxt.year, nxt.month, nxt.day).timestamp())
    return start, end


def cap_gib_value(cap_bytes):
    """The edit field's value: GiB as a short decimal string, empty when no cap is set."""
    cap = int(cap_bytes or 0)
    if cap <= 0:
        return ""
    return ("%.3f" % (cap / GIB)).rstrip("0").rstrip(".")


def parse_cap_gib(raw):
    """(bytes, error) from the form's GiB string. Blank or zero clears the cap."""
    text = str(raw or "").strip()
    if not text:
        return 0, ""
    try:
        value = float(text)
    except ValueError:
        return None, "Enter the monthly cap as a number of GiB."
    if value != value or value in (float("inf"), float("-inf")):
        return None, "Enter the monthly cap as a number of GiB."
    if value < 0:
        return None, "The monthly cap cannot be negative."
    if value == 0:
        return 0, ""
    cap = int(round(value * GIB))
    if cap <= 0:
        return None, "The monthly cap is too small."
    if cap > MAX_CAP_BYTES:
        return None, "The monthly cap is too large."
    return cap, ""
