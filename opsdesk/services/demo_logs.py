"""Believable sample lines for the demo backend's central log: 60 lines from all four apps.

Names, domains and addresses are RFC 2606/5737 examples (example.com, *.example, 192.0.2.x)
so a screenshot never shows a real person's or server's details.
"""

import time

SERVER_VERSION = "3.2.0"
APP_VERSION = "3.2.70"

_SERVER = [
    ("info", "app", "OpsDesk VPN started, version %s"),
    ("info", "app", "spare check: WireGuard wg0 is up on port 51820"),
    ("info", "sign-in", "admin signed in from 192.0.2.10"),
    ("warn", "helper", "helper cert-renew was slow: 6.4 s"),
    ("info", "jobs", "collect-history: 4 samples stored, 0 events"),
    ("warn", "vpn", "client laptop.example had no handshake for 12 minutes"),
    ("info", "update", "release check finished: 3.2.0 is the newest version"),
    ("error", "jobs", "collect-history failed: helper snapshot timed out after 20 s"),
    ("info", "jobs", "collect-history works again after 1 failed run in a row"),
    ("info", "exit", "laptop.example now leaves through exit node gate"),
    ("warn", "agent", "office-pc has not sent a status update for 8 minutes"),
    ("info", "sign-in", "new passkey added for admin on 203.0.113.5"),
    ("error", "helper", "backup stage refused a damaged archive from 198.51.100.7"),
    ("info", "update", "update found: OpsDesk VPN 3.2.1 (running 3.2.0)"),
    ("info", "app", "OpsDesk VPN stopped"),
]

_WEB = [
    ("info", "page", "settings page opened from 192.0.2.20"),
    ("warn", "page", "request GET /app/devices took 1,420 ms"),
    ("error", "page", "TypeError: Cannot read properties of undefined on /app/devices"),
    ("info", "sign-in", "admin signed in from 198.51.100.8"),
    ("error", "page", "FetchError: network failed while loading /app/updates"),
    ("info", "page", "activity page opened from 203.0.113.5"),
    ("warn", "page", "request GET /app/network took 1,150 ms"),
    ("error", "page", "ReferenceError: charts is not defined while drawing traffic"),
    ("info", "page", "backup page opened from 192.0.2.20"),
    ("info", "sign-in", "sign-in from example-laptop failed once, then worked"),
    ("warn", "page", "client list was large; showing the first 200 entries"),
    ("error", "page", "AbortError: request /app/alerts was cancelled"),
    ("info", "page", "file browser opened /srv/stacks on server.example.com"),
    ("error", "page", "TypeError: map is not a function on the service checks page"),
    ("info", "page", "dashboard rendered in 84 ms"),
]

_WINDOWS = [
    ("info", "app", "OpsDesk VPN for Windows %s started"),
    ("info", "vpn", "tunnel to vpn.example.net connected on 192.0.2.32"),
    ("info", "vpn", "client received 10.8.0.32 for LAPTOP"),
    ("warn", "vpn", "handshake was late by 27 s; keeping the tunnel up"),
    ("error", "vpn", "tunnel dropped while the network changed to Wi-Fi guest"),
    ("info", "vpn", "tunnel reconnected to vpn.example.net after 4.2 s"),
    ("warn", "update", "server offered version 3.2.71; update will install on exit"),
    ("error", "crash", "System.Net.Sockets.SocketException: host vpn.example.net not found"),
    ("info", "vpn", "tray status changed to Connected"),
    ("info", "agent", "agent heartbeat sent to server.example.com"),
    ("warn", "agent", "agent could not reach server.example.com; retrying in 60 s"),
    ("info", "update", "Windows app updated from 3.2.69 to %s"),
    ("error", "vpn", "WireGuard service did not start: access was denied once"),
    ("info", "vpn", "kill switch released after the tunnel came back"),
    ("info", "app", "OpsDesk VPN for Windows stopped cleanly"),
]

_ANDROID = [
    ("info", "app", "OpsDesk VPN for Android %s started"),
    ("info", "vpn", "VPN connected to vpn.example.net from PHONE"),
    ("info", "vpn", "phone received 10.8.0.44"),
    ("warn", "vpn", "battery saver asked for the VPN to pause"),
    ("error", "crash", "FatalException: Activity was destroyed while the vpn page loaded"),
    ("info", "app", "app came back from the background; VPN still connected"),
    ("error", "vpn", "VPN did not start: another VPN app was active"),
    ("info", "vpn", "VPN restarted after Android boot"),
    ("warn", "update", "update check saw version 3.2.71; ready when on Wi-Fi"),
    ("info", "page", "device page opened at /phone/devices"),
    ("error", "page", "no answer from the server; showing Try again"),
    ("info", "agent", "status sent from PHONE to server.example.com"),
    ("warn", "agent", "no answer from server.example.com; will retry"),
    ("info", "app", "notification channel created for alerts"),
    ("info", "app", "OpsDesk VPN for Android closed"),
]


def lines(now=None, server_version=SERVER_VERSION, app_version=APP_VERSION):
    """Return exactly 60 sample entries, oldest first, with unique refs per app+device."""
    now = float(time.time() if now is None else now)
    rows = (
        ("server", "", SERVER_VERSION, _SERVER),
        ("web", "browser", app_version, _WEB),
        ("windows", "LAPTOP", app_version, _WINDOWS),
        ("android", "PHONE", app_version, _ANDROID),
    )
    out = []
    index = 0
    for app, device, version, items in rows:
        for _offset, (level, part, text) in enumerate(items):
            index += 1
            if "%s" in text:
                text = text % (server_version if app == "server" else app_version)
            # Newest line 3 minutes ago, oldest about 31 hours ago.
            at = now - (60 - index) * 1800.0 - 180.0
            out.append(
                {
                    "at": at,
                    "app": app,
                    "device": device,
                    "version": version,
                    "level": level,
                    "part": part,
                    "text": text,
                    "ref": "demo:%02d" % index,
                }
            )
    return out
