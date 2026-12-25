"""A made-up home network for the demo (fake backend): the same answers `lan-scan` and `lan-wake` give."""

import time

NET = {"dev": "eth0", "ip": "192.168.1.10", "mac": "bc:24:11:00:00:10", "cidr": "192.168.1.0/24",
       "gateway": "192.168.1.1", "gw_mac": "f0:9f:c2:00:00:01"}  # fmt: skip
SERVERS = {"nas": ("192.168.1.20", "00:11:32:00:00:20"), "pve": ("192.168.1.30", "a8:a1:59:00:00:30")}
DAY = 86400
DEVICES = [  # ip, mac, name, maker, seconds since it answered, new
    ("192.168.1.1", "f0:9f:c2:00:00:01", "gateway", "Ubiquiti", 0, 0),
    ("192.168.1.20", "00:11:32:00:00:20", "nas", "Synology", 0, 0),
    ("192.168.1.30", "a8:a1:59:00:00:30", "pve", "ASRock", 0, 0),
    ("192.168.1.41", "3c:5a:b4:00:00:41", "Chromecast living room", "Google", 0, 0),
    ("192.168.1.42", "da:a1:19:00:00:42", "Pixel 9", "", 0, 0),
    ("192.168.1.43", "5a:11:22:00:00:43", "Ana's iPad", "", 0, 0),
    ("192.168.1.44", "18:fe:34:00:00:44", "", "Espressif", 0, 0),
    ("192.168.1.45", "18:fe:34:00:00:45", "washing machine plug", "Espressif", 0, 0),
    ("192.168.1.50", "00:80:77:00:00:50", "BRN008077000050", "Brother", 0, 0),
    ("192.168.1.51", "94:9f:3e:00:00:51", "Sonos kitchen", "Sonos", 0, 0),
    ("192.168.1.60", "d8:bb:c1:00:00:60", "gaming PC", "Micro-Star", 7 * 3600, 0),
    ("192.168.1.61", "f0:18:98:00:00:61", "MacBook Pro", "Apple", 3 * DAY, 0),
    ("192.168.1.77", "a4:cf:12:00:00:77", "", "Tuya", 0, 1),
]
_woken: dict[str, float] = {}


def answer(host, op, req):
    local = host["id"] == "local"
    if not local and host["name"] not in SERVERS:
        return {"net": None, "devices": []}
    ip, mac = (NET["ip"], NET["mac"]) if local else SERVERS[host["name"]]
    net = {**NET, "ip": ip, "mac": mac}
    if op == "lan-wake":
        _woken[req["mac"]] = time.time() + 6
        return {"sent": True, "net": net}
    only, rows = req.get("only") or [], []
    for dip, dmac, name, vendor, ago, new in DEVICES:
        awake = 0 < _woken.get(dmac, 0) < time.time()
        if dip == ip or (only and (dip not in only or (ago and not awake))) or not (only or req.get("look")):
            continue
        rows.append({"ip": dip, "mac": dmac, "name": name, "vendor": vendor, "ago": 0 if awake else ago,
                     "since": 1200 if new else 40 * DAY, "new": bool(new)})  # fmt: skip
    return {"net": net, "devices": rows}
