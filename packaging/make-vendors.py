#!/usr/bin/env python3
"""Turn the IEEE list of hardware makers (oui.txt, from Debian's ieee-data) into one short line per maker's
prefix, "BC2411 Proxmox Server Solutions". The home map names devices by it. Usage: make-vendors.py IN OUT"""

import re
import sys

LINE = re.compile(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.+?)\s*$")
TAIL = re.compile(
    r"[ ,.]+(inc|incorporated|ltd|limited|llc|corp|corporation|co|company|gmbh|ag|bv|b\.v|s\.a|sa|srl|ab|oy|"
    r"plc|pte|pvt|kg|as|a/s|international|electronics|technology|technologies)\.?$",
    re.I,
)


def short(name):
    name, before = re.sub(r"\s+", " ", re.sub(r"\([^)]*\)", "", name)).strip(), ""
    while name != before:
        before, name = name, TAIL.sub("", name).strip(" ,.")
    return (name.title() if name.isupper() and len(name) > 5 else name)[:40]


def main(source, target):
    rows = {}
    with open(source, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if m:
                rows[m[1]] = short(m[2])
    if len(rows) < 20000:
        sys.exit("only %d makers in %s" % (len(rows), source))
    with open(target, "w", encoding="utf-8") as f:
        f.writelines("%s %s\n" % row for row in sorted(rows.items()))
    print("%d makers" % len(rows))


if __name__ == "__main__":
    main(*sys.argv[1:])
