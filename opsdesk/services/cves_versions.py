"""Version rules and text safety for the CVE lists.

Debian/Ubuntu (dpkg) versions compare by Debian policy 5.6.12: epoch first, then
upstream and Debian revision, `~` before everything (even the end of the string),
letters before other signs, and digit runs by value without leading zeros.
"""

import html
import re

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_TAG_RE = re.compile(r"<[^>]*>")
_WS_RE = re.compile(r"\s+")
_VERSION_RE = re.compile(r"^[0-9A-Za-z.+:~_-]+$")


def _order(ch):
    if ch == "~":
        return -1
    if not ch:
        return 0
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _cmp_part(a, b):
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _order(a[i] if i < la else "")
            bc = _order(b[j] if j < lb else "")
            if ac != bc:
                return -1 if ac < bc else 1
            if i < la:
                i += 1
            if j < lb:
                j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        si, sj = i, j
        while i < la and a[i].isdigit():
            i += 1
        while j < lb and b[j].isdigit():
            j += 1
        sa, sb = a[si:i], b[sj:j]
        if len(sa) != len(sb):
            return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    return 0


def split_version(ver):
    """(epoch int, upstream str, revision str), missing revision as '0' like dpkg."""
    s = str(ver or "").strip()
    epoch = 0
    if ":" in s:
        head, rest = s.split(":", 1)
        if head.isdigit():
            epoch, s = int(head), rest
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
    else:
        upstream, revision = s, "0"
    return epoch, upstream, revision


def debian_compare(a, b):
    """-1, 0 or 1 comparing two Debian/Ubuntu versions like dpkg."""
    ea, ua, ra = split_version(a)
    eb, ub, rb = split_version(b)
    if ea != eb:
        return 1 if ea > eb else -1
    c = _cmp_part(ua, ub)
    if c:
        return c
    return _cmp_part(ra, rb)


def valid_version(ver):
    return bool(ver) and len(str(ver)) <= 120 and bool(_VERSION_RE.match(str(ver)))


def version_lt(a, b):
    return debian_compare(a, b) < 0


def version_ge(a, b):
    return debian_compare(a, b) >= 0


def kernel_older(running, newest):
    """True when two kernel release strings name different kernels and running is older."""
    a, b = str(running or "").strip(), str(newest or "").strip()
    if not a or not b or a == b:
        return False
    return debian_compare(a, b) < 0


def clean_text(text, limit=240):
    """One short plain line from external text: markup stripped, controls gone, cut."""
    s = str(text or "")
    s = _TAG_RE.sub(" ", s)
    s = html.unescape(s)
    # Escaping aside, never keep markup or control characters in stored data.
    s = s.replace("<", " ").replace(">", " ")
    s = _CTRL_RE.sub(" ", s)
    s = _WS_RE.sub(" ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    return s


def clean_line(text, limit=200):
    """A short identifier or version-ish token (no markup, no spaces)."""
    s = clean_text(text, limit=limit).replace(" ", "")
    return s


def clean_name(text, limit=120):
    """A package or release identifier: safe characters only, else ''."""
    s = str(text or "").strip()
    if len(s) > limit or not re.fullmatch(r"[a-z0-9][a-z0-9+._:-]*", s):
        return ""
    return s
