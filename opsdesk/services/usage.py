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
import re

from opsdesk.formatting import human_bytes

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


def parse_month(value):
    """A `YYYY-MM` query value as month bounds, or None when it is missing or invalid."""
    m = re.fullmatch(r"(\d{4})-(\d{2})", str(value or "").strip())
    if not m:
        return None
    year, month = int(m.group(1)), int(m.group(2))
    if not (1970 <= year <= 9999) or not (1 <= month <= 12):
        return None
    try:
        return _bounds_for(year, month)
    except ValueError:  # the following month would overflow datetime (9999-12)
        return None


def shift_month(bounds, delta):
    """The month `delta` months before/after `bounds`."""
    total = bounds["year"] * 12 + (bounds["month"] - 1) + delta
    year, month0 = divmod(total, 12)
    return _bounds_for(year, month0 + 1)


def _totals(rx, tx):
    return {
        "rx": int(rx),
        "tx": int(tx),
        "total": int(rx) + int(tx),
        "rx_h": human_bytes(int(rx)),
        "tx_h": human_bytes(int(tx)),
        "total_h": human_bytes(int(rx) + int(tx)),
    }


def month_report(hist, client, now, offset=0):
    """One client's totals and daily bars for this month (offset 0) or last month (-1)."""
    bounds = month_bounds(now, offset)
    got = hist.traffic_between(bounds["start"], bounds["end"], client=client)
    rx, tx = got.get(client, (0, 0))
    by_day: dict[str, tuple[int, int]] = {}
    for row in hist.hourly_rows_between(bounds["start"], bounds["end"], client):
        day = datetime.datetime.fromtimestamp(row["hour"]).date().isoformat()
        prev = by_day.get(day, (0, 0))
        by_day[day] = (prev[0] + row["rx"], prev[1] + row["tx"])
    first = datetime.date(bounds["year"], bounds["month"], 1)
    last = datetime.date(bounds["year"], bounds["month"], bounds["days"])
    today = datetime.datetime.fromtimestamp(int(now)).date()
    if (bounds["year"], bounds["month"]) == (today.year, today.month):
        last = min(last, today)
    days = []
    peak = 0
    current = first
    while current <= last:
        drx, dtx = by_day.get(current.isoformat(), (0, 0))
        total = drx + dtx
        peak = max(peak, total)
        days.append(
            {
                "date": current.isoformat(),
                "label": current.strftime("%m-%d"),
                "rx": drx,
                "tx": dtx,
                "total": total,
                "rx_h": human_bytes(drx),
                "tx_h": human_bytes(dtx),
                "total_h": human_bytes(total),
            }
        )
        current += datetime.timedelta(days=1)
    out = {
        "key": bounds["key"],
        "label": bounds["label"],
        "short_label": bounds["short_label"],
        "days": days,
        "peak": peak,
        "peak_h": human_bytes(peak),
        **_totals(rx, tx),
    }
    return out


def all_clients_month(hist, names, bounds, cap_bytes=None):
    """Every client's usage for one calendar month, busiest first.

    `names` supplies current clients (including those with zero usage); any client
    that only appears in history for that month is included too."""
    totals = hist.traffic_between(bounds["start"], bounds["end"])
    caps = cap_bytes or {}
    rows = []
    for name in sorted(set(names) | set(totals)):
        rx, tx = totals.get(name, (0, 0))
        cap = int(caps.get(name) or 0)
        rows.append(
            {
                "name": name,
                **_totals(rx, tx),
                "month": bounds["key"],
                "cap_bytes": cap,
                "cap_h": human_bytes(cap) if cap else "",
                "cap": cap_state(rx + tx, cap),
            }
        )
    rows.sort(key=lambda r: (-r["total"], r["name"].lower()))
    return rows


def cap_state(used, cap):
    """Whether a monthly cap is set and which thresholds the usage has crossed."""
    cap = int(cap or 0)
    if cap <= 0:
        return {"enabled": False, "percent": 0.0, "reached_80": False, "reached_100": False}
    used = int(used or 0)
    return {
        "enabled": True,
        "percent": used * 100.0 / cap,
        "reached_80": used * 5 >= cap * 4,
        "reached_100": used >= cap,
    }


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


def cap_conditions(entries, totals, now):
    """Alert conditions for clients over 80% and 100% of their monthly cap.

    The key carries the client and month, so crossing a threshold alerts once per
    threshold per month and starts fresh on the first of the next month. It never
    disables the client: this only produces alert conditions."""
    month = month_bounds(now)["key"]
    out = {}
    for name, entry in entries.items():
        cap = int((entry or {}).get("monthly_cap_bytes") or 0)
        if cap <= 0:
            continue
        rx, tx = totals.get(name, (0, 0))
        state = cap_state(rx + tx, cap)
        if state["reached_80"]:
            out["usage_cap_80:%s:%s" % (name, month)] = (True, name)
        if state["reached_100"]:
            out["usage_cap_100:%s:%s" % (name, month)] = (True, name)
    return out
