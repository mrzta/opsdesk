"""What both servers are asked, by area. Each area gets two fresh servers, signed in."""

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from parity_tools import Both, totp
from test_passkeys import ORIGIN, Authenticator

INVITE = {
    "result.token": ("invite", "invite"),
    "result.invite_id": ("invite id", "invite id"),
}
ADDED = {"result.invite_token": INVITE["result.token"], "result.invite_id": INVITE["result.invite_id"]}
AT = {"expiry": "at", "at": "2031-05-06T07:08"}


def _name_checks(both: Both, op_id: str, unknown: bool = True, **more: Any) -> None:
    for case, name in (("no name", ""), ("bad name", "a/b"), ("the server", "server"), ("digits", "123")):
        both.op(op_id, {"name": name, **more}, case=case, status=404)
    if unknown:
        both.op(op_id, {"name": "nobody", **more}, case="unknown device", status=404)


def devices(both: Both) -> None:
    op = both.op
    # The device that asks: the test's address counts as a proxy, so it can say who it is.
    phone = {"X-Forwarded-For": "10.8.0.2"}

    for case, body in {
        "bad name": {"name": "a b", "profile": "full"},
        "bad profile": {"name": "tv", "profile": "x"},
        "bad expiry": {"name": "tv", "profile": "full", "expiry": "2d"},
        "no date": {"name": "tv", "profile": "full", "expiry": "at"},
        "bad date": {"name": "tv", "profile": "full", "expiry": "at", "at": "soon"},
        "no profile": {"name": "tv"},
    }.items():
        op("clients.add", body, case=case, status=400)
    op("clients.add", {"name": " tv ", "profile": "full"})
    op("clients.add", {"name": "tablet-2", "profile": "split", "expiry": "7d"}, case="for a week")
    op("clients.add", {"name": "nas", "profile": "split", **AT}, case="until a date")
    op(
        "clients.add",
        {"name": "phone", "profile": "full", "create_invite": True},
        case="with a link",
        learn=ADDED,
    )

    op("clients.set_type", {"name": "phone", "device_type": "spaceship"}, case="bad type", status=400)
    op("clients.set_type", {"name": "phone", "device_type": "tablet"})
    _name_checks(both, "clients.set_type", device_type="tv")
    op("clients.set_place", {"host": "203.0.113.5", "place": "  The   office  "})
    op("clients.set_place", {"host": "203.0.113.5"}, case="cleared")
    op("clients.set_place", {"host": "a b", "place": "x"}, case="bad host", status=400)
    op("clients.set_place", {"host": "2001:db8::1", "place": "é" * 60}, case="long")
    op("clients.rename", {"name": "phone", "display_name": " My\n phone "})
    op("clients.rename", {"name": "phone", "display_name": "phone"}, case="its own name")
    _name_checks(both, "clients.rename")
    op("clients.set_details", {"name": "phone", "note": 'a, "b"', "owner": "Sam"})
    op("clients.set_details", {"name": "nas", "note": "=1+1"}, case="only a note")
    _name_checks(both, "clients.set_details")
    op("clients.set_tunnel", {"name": "nas", "tunnel": "split"})
    op("clients.set_tunnel", {"name": "nas", "tunnel": "half"}, case="bad tunnel", status=400)
    _name_checks(both, "clients.set_tunnel", tunnel="full")

    op("clients.export_csv")
    op("clients.export_csv", {"names": ["nas", "no such"]}, case="one")
    op("clients.sheet_live", query="?name=phone")
    op("clients.sheet_live", case="again", query="?name=phone")
    op("clients.sheet_live", case="split", query="?name=nas")
    op("clients.sheet_live", case="unknown", query="?name=nobody", status=404)
    op("clients.get_config", query="?name=phone")
    op("clients.get_config", case="written down", query="?name=phone&log_as=download")
    op("clients.get_config", case="bad name", query="?name=server", status=404)

    op("clients.set_lan_access", {"name": "nas", "enabled": True}, case="off for all", status=400)
    op("clients.set_lan_access", {"name": "phone", "enabled": True}, case="full tunnel", status=400)
    op("clients.set_usage_cap", {"name": "phone", "cap_gib": "12.5"})
    for text in ("", "0", " 1e2 ", "0.0004"):
        op("clients.set_usage_cap", {"name": "phone", "cap_gib": text}, case=f"cap {text!r}")
    for text in ("many", "-1", "nan", "inf", "0x10", "2000", "1e-12"):
        op("clients.set_usage_cap", {"name": "phone", "cap_gib": text}, case=f"cap {text}", status=400)
    _name_checks(both, "clients.set_usage_cap", cap_gib="1")

    op("clients.set_expiry", {"name": "phone", **AT})
    for at in ("2031-05-06", "2031-05-06 07:08:09", "2031-05-06T07:08:09+02:00", "2031-05-06T07:08Z"):
        op("clients.set_expiry", {"name": "phone", "expiry": "at", "at": at}, case=at)
    op("clients.set_expiry", {"name": "phone"}, case="never")
    op("clients.set_expiry", {"name": "phone", "expiry": "30d"}, case="a month")
    _name_checks(both, "clients.set_expiry", unknown=False)
    past = {"expiry": "at", "at": "2021-05-06T07:08"}
    op("clients.set_expiry", {"name": "nas", **past}, case="in the past")
    op("clients.enable", {"name": "nas"}, case="ended", status=400)
    op("clients.bulk", {"action": "enable", "names": ["nas", "phone"]}, case="one ended")
    op("clients.enable", {"name": "nas", "expiry": "never"}, case="ended, now never")
    op("clients.enable", {"name": "nas"})
    _name_checks(both, "clients.enable", unknown=False)
    op("clients.disable", {"name": "phone"}, case="its own", status=409, headers=phone)
    op("clients.bulk", {"action": "disable", "names": ["phone", "nas"]}, case="its own too", headers=phone)
    op("clients.disable", {"name": "phone"})
    _name_checks(both, "clients.disable", unknown=False)

    names = ["phone", " nas ", "phone", "", "nobody", "a/b" * 20]
    op("clients.bulk", {"action": "explode", "names": names}, case="bad action", status=400)
    op("clients.bulk", {"action": "enable", "names": [" "]}, case="none", status=400)
    op("clients.bulk", {"action": "remove", "names": names, "confirm": "3"}, case="wrong count", status=400)
    op("clients.bulk", {"action": "expiry", "names": names, "expiry": "x"}, case="bad expiry", status=400)
    op("clients.bulk", {"action": "expiry", "names": names, **AT}, case="expiry")
    op("clients.bulk", {"action": "enable", "names": names})
    op("clients.bulk", {"action": "disable", "names": names}, case="disable")
    op("clients.bulk", {"action": "rewrite-dns", "names": names}, case="dns")

    op("clients.remove", {"name": "phone", "confirm": "x"}, case="not confirmed", status=400)
    op("clients.remove", {"name": "phone", "confirm": "phone"})
    op("clients.bulk", {"action": "remove", "names": names, "confirm": "4"}, case="remove")
    op("clients.list", case="at the end")


def invites(both: Both) -> None:
    op = both.op

    def of(name: str, **more: Any) -> Any:
        return lambda side: {"token": side.values[name], **more}

    _name_checks(both, "invites.create")
    op("invites.revoke", {"name": "phone"}, case="none yet")
    op("invites.create", {"name": "phone", "ttl": "9y"}, case="unknown time", learn=INVITE)
    op("invites.lookup", of("invite"), case="made")
    op("invites.create", {"name": "phone", "ttl": "1h"}, learn=INVITE)
    op("invites.get_config", of("invite"), case="not opened", status=403)
    both.ask("invites.open is private", "POST", "/api/v1/ops/invites.open", {"token": "x"}, status=404)
    op("invites.lookup", {"token": "x" * 43}, case="unknown", status=404)
    op("invites.get_config", of("invite", granted_at=1), case="too late", status=403)
    link = "/i/{invite}"
    form = {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "Test 1",
        "Accept": "text/html",
    }
    both.ask("link: QR code too early", "GET", link + "/qr.svg", status=403)
    both.ask("link: page", "GET", link, headers=form, status=200)
    both.ask("link: no such link", "GET", "/i/xyz", status=404)
    both.ask("link: wrong csrf", "POST", link + "/open", "csrf=x", form, status=400)
    both.ask("link: open", "POST", link + "/open", lambda side: "csrf=" + side.csrf, form, status=200)
    both.ask("link: page again", "GET", link, status=200)
    both.ask("link: QR code", "GET", link + "/qr.svg", status=200)
    both.ask("link: file", "GET", link + "/download", status=200)
    both.ask("link: open twice", "POST", link + "/open", lambda side: "csrf=" + side.csrf, form, status=200)
    both.ask("link: elsewhere", "GET", link, headers={"Cookie": "a=b"}, status=200)
    both.ask("link: file elsewhere", "GET", link + "/download", headers={"Cookie": "a=b"}, status=403)
    op("invites.lookup", of("invite"), case="used")
    op("invites.get_config", lambda side: {"token": side.values["invite"], "granted_at": side.last_time})
    op("invites.revoke", {"name": "phone"})
    op("invites.lookup", of("invite"), case="revoked")
    op("invites.create", {"name": "nas", "ttl": "7d"}, case="another", learn=INVITE)
    op("clients.disable", {"name": "nas"}, case="ends the link")
    op("invites.lookup", of("invite"), case="device off")


def devices_refused(both: Both) -> None:
    """The root helper says no."""
    op = both.op
    op("clients.add", {"name": "tv", "profile": "full"}, case="refused", status=502)
    op("clients.enable", {"name": "phone"}, case="refused", status=502)
    op("clients.disable", {"name": "phone"}, case="refused", status=502)
    op("clients.remove", {"name": "phone", "confirm": "phone"}, case="refused", status=502)
    op("clients.get_config", case="refused", query="?name=phone", status=404)
    op("clients.set_lan_access", {"name": "nas", "enabled": True}, case="refused", status=502)
    op("clients.sheet_live", case="no profile", query="?name=phone")
    for action in ("enable", "disable", "rewrite-dns"):
        op("clients.bulk", {"action": action, "names": ["phone", "nas"]}, case=f"{action} refused")


WIREGUARD_FILE = """[Interface]
PrivateKey = {key}
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1
PostUp = echo not run

[Peer]
PublicKey = {key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.7:51820
""".format(key="B" * 43 + "=")


def exits(both: Both) -> None:
    op, ask, right = both.op, both.ask, {"password": "correct horse battery staple"}
    account = {"kind": "pia", "username": "p1", "password": "pia-secret"}
    file = {"kind": "file", "name": "office", "file": WIREGUARD_FILE}
    key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

    op("links.list", case="none")
    op("app.status", case="none")
    op("links.provider_places")
    for case, body in {
        "no account": {"kind": "pia", "place": "uk"},
        "no place": account,
        "unknown kind": {"kind": "x"},
        "no name": {**file, "name": ""},
        "a device's name": {**file, "name": "Phone"},
        "no file": {**file, "file": ""},
        "bad key": {**file, "file": WIREGUARD_FILE.replace("B=", "=")},
        "not all traffic": {**file, "file": WIREGUARD_FILE.replace("0.0.0.0/0", "10.0.0.0/8")},
        "only IPv6": {**file, "file": WIREGUARD_FILE.replace("10.2.0.2/32, ", "")},
        "no server": {**file, "file": WIREGUARD_FILE.replace("198.51.100.7", "")},
        "two servers": {**file, "file": WIREGUARD_FILE + "[Peer]\n"},
        "too long": {**file, "file": WIREGUARD_FILE + "#" * 8192},
    }.items():
        op("links.provider_add", body, case=case, status=400)
    op("links.provider_add", {**account, "place": "uk"})
    op("links.provider_add", {"kind": "pia", "place": "uk"}, case="again, saved account")
    op("links.provider_add", file, case="a file")
    op("links.provider_places", case="account saved")
    op("links.list", case="three")

    op("links.set_exit", {"device": "nobody", "node": "office"}, case="unknown device", status=404)
    op("links.set_exit", {"device": "phone", "node": "nowhere"}, case="unknown node", status=400)
    op(
        "links.set_exit",
        {"device": "phone", "node": "office", "fallback": "x"},
        case="wrong type",
        status=400,
    )
    op("links.set_exit", {"device": "phone", "node": "office", "fallback": True})
    op("links.set_exit", {"device": "nas", "node": "PIA-UK-London", "fallback": False}, case="new config")
    op("links.list", case="two in use")
    op("app.status", case="signed in")
    op("app.set_exit", {"exit": "office"}, case="signed in", status=403)

    phone = {"X-Forwarded-For": "10.8.0.2", "X-OpsDesk-Device": "1", "Cookie": "a=b"}
    device, choose = "/api/v1/device", "/api/v1/device/exit"
    ask("device", "GET", device, headers=phone, status=200)
    for case, headers in {
        "no header": {**phone, "X-OpsDesk-Device": ""},
        "switched off": {**phone, "X-Forwarded-For": "10.8.0.3"},
        "elsewhere": {**phone, "X-Forwarded-For": "203.0.113.9"},
    }.items():
        ask(f"device: {case}", "GET", device, headers=headers, status=403)
        ask(f"device's exit: {case}", "POST", choose, {"exit": ""}, headers, status=403)
    ask("device's exit: nothing", "POST", choose, {}, phone, status=400)
    ask("device's exit: unknown", "POST", choose, {"exit": "nowhere"}, phone, status=404)
    ask("device's exit", "POST", choose, {"exit": "PIA-UK-London"}, phone, status=200)
    ask(
        "device's exit: bad key",
        "POST",
        choose,
        {"exit": "PIA-UK-London", "public_key": "x"},
        phone,
        status=400,
    )
    ask("device goes direct", "POST", choose, {"exit": "PIA-UK-London", "public_key": key}, phone, status=200)
    ask(
        "device goes direct again",
        "POST",
        choose,
        {"exit": "PIA-UK-London", "public_key": key},
        phone,
        status=200,
    )
    ask("device, direct", "GET", device, headers=phone, status=200)
    op("links.list", case="direct")
    ask(
        "device: a file is not direct",
        "POST",
        choose,
        {"exit": "office", "public_key": key},
        phone,
        status=200,
    )
    ask("device: this server", "POST", choose, {"exit": "", "public_key": key}, phone, status=200)
    op("links.list", case="phone back")

    token = {"result.token": ("app token", "token"), "result.app.id": ("token id", "token id")}
    more = {"name": "App1", "expires_days": 90, "scope": "exit", "device": "phone"}
    op("app_tokens.create", {**right, **more}, learn=token)

    def app(ip: str) -> dict[str, Any]:
        return {"Authorization": lambda side: "Bearer " + side.values["app token"], "X-Forwarded-For": ip}

    op("app.status", case="app", headers=app("10.8.0.2"))
    op("app.status", case="app elsewhere", headers=app("203.0.113.9"))
    op("app.set_exit", {"exit": "nowhere"}, case="unknown", headers=app("10.8.0.2"), status=404)
    op("app.set_exit", {"exit": "office"}, headers=app("10.8.0.2"))
    op("app.set_exit", {"exit": "office"}, case="elsewhere", headers=app("203.0.113.9"), status=403)
    op("links.set_exit", {"device": "phone"}, case="app may not", headers=app("10.8.0.2"), status=403)

    op("links.provider_remove", {"name": "nowhere"}, case="unknown", status=400)
    for name in ("office", "PIA-UK-London", "PIA-UK-London-2"):
        op("links.provider_remove", {"name": name})
    op("links.provider_places", case="account forgotten")
    op("links.list", case="none left")


def exits_refused(both: Both) -> None:
    both.op("links.provider_add", {"kind": "file", "name": "gate", "file": WIREGUARD_FILE})
    both.op("links.set_exit", {"device": "nas", "node": "gate"}, case="half done", status=400)
    both.op("links.list", case="as before")


DNS_CHANGES: list[tuple[str, dict[str, Any]]] = [
    ("dns.fix_stale", {}),
    ("dns.check", {"servers": [" 9.9.9.9 ", "", "1.1.1.1"], "test_name": " "}),
    ("dns.save", {"dns1": " 9.9.9.9 ", "dns2": "1.1.1.1", "override": True}),
    ("dns.rewrite", {"clients": ["phone", "nas"]}),
    ("dns.zone_enable", {"zone": " Int.Demo.Example. "}),
    ("dns.zone_disable", {}),
    ("dns.zone_reconcile", {}),
    ("dns.zone_add_record", {"name": " nas ", "answer": "192.168.0.50", "rtype": "a"}),
    ("dns.zone_delete_record", {"name": "nas", "answer": "192.168.0.50"}),
    ("dns.zone_update_record", {"name": "NAS", "new_answer": "192.168.0.51"}),
    ("dns.zone_apply_client_dns", {"clients": ["phone"], "split_clients": ["nas"]}),
    ("dns.server_save", {"part": "upstreams", "upstreams": ["9.9.9.9"]}),
    ("dns.lists_update", {}),
    ("dns.lookup", {"name": " ads.example.com "}),
    ("dns.pause", {"choice": "60"}),
    ("dns.allow_site", {"name": " Shop.Example. "}),
]


def dns(both: Both) -> None:
    op = both.op
    op("network.summary", case="before")
    for op_id, body in DNS_CHANGES:
        op(op_id, body)
    op("dns.check", {"servers": []}, case="none")
    op("dns.rewrite", {"clients": []}, case="none", status=400)
    op("dns.rewrite", {"clients": ["phone", "a b"]}, case="bad name", status=400)
    op("dns.zone_enable", {}, case="no zone given")
    op("dns.zone_delete_record", {"name": "nas"}, case="any answer")
    for case, body in {
        "no such record": {"name": "tv"},
        "no name": {"name": ""},
        "automatic": {"name": "phone"},
        "other answer": {"name": "nas", "answer": "192.168.0.9"},
    }.items():
        op("dns.zone_update_record", body, case=case, status=404)
    op("dns.zone_update_record", {"name": "nas", "rtype": "a"}, case="nothing new")
    op("dns.zone_apply_client_dns", {}, case="no devices")
    op("dns.zone_apply_client_dns", {"clients": ["a b"]}, case="bad name", status=400)
    block = {"part": "blocking", "blocking": True, "lists": ["https://example.org/l"]}
    op("dns.server_save", block, case="blocking")
    op("dns.server_save", {"part": "allow"}, case="allow nothing")
    op("dns.server_save", {"part": "x"}, case="unknown part", status=400)
    op("dns.pause", {"choice": "resume"}, case="resume")
    op("dns.pause", {"choice": "7"}, case="unknown", status=400)
    op("dns.allow_site", {"name": " . "}, case="no name", status=400)


def dns_refused(both: Both) -> None:
    for op_id, body in DNS_CHANGES:
        both.op(op_id, body, case="refused", status=None)
    both.op("network.summary", case="nothing answers")


def dns_half(both: Both) -> None:
    both.op("dns.zone_update_record", {"name": "nas", "new_name": "tv"}, case="half done", status=502)
    both.op("dns.zone_apply_client_dns", {"clients": ["phone"]}, case="half done", status=502)


SERVER_CHANGES: list[tuple[str, dict[str, Any]]] = [
    ("server.restart", {"ack": True}),
    ("server.dns_apply", {}),
    ("server.cert_renew", {}),
    ("server.cert_settings_save", {"email": " a@example.com ", "token": " cf-token "}),
    ("server.cert_token_test", {}),
    ("server.settings", {}),
    ("server.setup", {"host": " vpn.example.net ", "lan_interface": "eth0", "subnet": "10.9.0.0/24"}),
    ("server.settings_save", {"host": "vpn.example.net ", "port": "51820", "keepalive": "25"}),
    ("network.apply", {"lan_access": True, "client_to_client": True, "split_clients": ["nas"]}),
    ("network.test_host", {"host": " 192.168.1.50 ", "port": "445"}),
    ("network.adopt_c2c", {"ack": True}),
    ("domains.list", {}),
    ("domains.add", {"domain": " Lab.Example.Test. ", "token": " cf-token "}),
    ("domains.set", {"domain": "lab.example.test", "devices": True}),
    ("domains.set_key", {"domain": "lab.example.test", "token": "cf-token"}),
    ("domains.certificate", {"domain": "lab.example.test"}),
    ("domains.certificate_files", {"domain": "lab.example.test"}),
    ("domains.remove", {"domain": "lab.example.test"}),
]


def server(both: Both) -> None:
    op = both.op
    for op_id, body in SERVER_CHANGES:
        op(op_id, body)
    op("server.restart", {}, case="not confirmed", status=400)
    op("server.cert_settings_save", {"clear_token": True}, case="cleared")
    op("server.cert_settings_save", {}, case="kept")
    apply = {"lan_access": False, "client_to_client": False}
    op("network.apply", {**apply, "split_clients": ["a b"]}, case="bad name", status=400)
    op("network.apply", {**apply, "lan_subnet": " 203.0.113.0/24 ", "exact": True}, case="all off")
    op("network.adopt_c2c", {}, case="not confirmed", status=400)
    op("domains.add", {"domain": "x.test", "no_certificate": True, "devices": True}, case="no key")
    op("domains.set", {"domain": "x.test"}, case="off")
    op("network.summary")


def server_refused(both: Both) -> None:
    for op_id, body in SERVER_CHANGES:
        both.op(op_id, body, case="refused", status=None)
    both.op("network.summary", case="nothing answers")


def _busy(*commands: str) -> dict[str, Any]:
    return {"fail_map": {c: "it is busy" for c in commands}}


def pages(both: Both) -> None:
    """What is no operation: the app's page, static files, a device's files and what is not there."""
    ask = both.ask
    ask("home", "GET", "/", status=302)
    ask("app", "GET", "/app")
    ask("app, deeper", "GET", "/app/devices/phone")
    ask("manifest", "GET", "/manifest.webmanifest", status=200)
    for name in ("site.css", "icon.svg", "icon-192.png", "login.js"):
        ask(f"static {name}", "GET", f"/static/{name}", status=200)
    ask("static, stamped", "GET", "/static/site.css?v=1", status=200)
    for name in ("none.css", "", "app", "../app.py", "%2e%2e/app.py"):
        ask(f"static {name!r}", "GET", f"/static/{name}", status=404)
    files = "/api/v1/files/clients/"
    ask("device's QR code", "GET", files + "phone/qr.svg", status=200)
    ask("device's file", "GET", files + "phone/config", status=200)
    ask("unknown device's file", "GET", files + "server/config", status=404)
    ask("no such page", "GET", "/nothing", status=404)
    ask("no such answer", "GET", "/api/nothing", status=404)
    ask("no such answer, v1", "GET", "/api/v1/nothing", status=404)
    ask("wrong way", "GET", "/logout", status=405)
    ask("wrong way, app", "POST", "/app", {}, status=405)
    ask("sign-in page while signed in", "GET", "/login")
    ask("signed out: a page to come back to", "GET", "/app/devices", headers={"Cookie": "a=b"}, status=302)


def passkeys(both: Both) -> None:
    op, right = both.op, {"password": "correct horse battery staple"}
    new = {
        "result.publicKey.challenge": ("challenge", "challenge"),
        "result.publicKey.user.id": ("passkey user", "passkey user"),
    }
    asked = {"result.publicKey.challenge": ("challenge", "challenge")}
    phone, laptop, stick = Authenticator(), Authenticator(-257), Authenticator(-8)

    def made(key: Authenticator, name: str = "Phone", **how: Any) -> Any:
        return lambda side: {"name": name, "credential": key.create(side.values, **how)}

    def used(key: Authenticator, count: int, **how: Any) -> Any:
        return lambda side: {"credential": key.get(side.values, count=count, **how)}

    op("security.view", case="no passkeys")
    op("security.confirm_begin", {}, case="none here")
    op("security.passkey_begin", {"password": "wrong"}, case="wrong password", status=403)
    op("security.passkey_add", {"name": "x", "credential": {}}, case="not asked for", status=400)
    op("security.passkey_add", {"name": "x", "credential": "x"}, case="wrong type", status=400)
    bad: dict[str, dict[str, Any]] = {
        "other address": {"origin": "https://evil.example"},
        "other party": {"rp": "example.org"},
        "person not checked": {"flags": 0x41},
        "no key in it": {"flags": 0x05},
    }
    for case, how in bad.items():
        op("security.passkey_begin", right, case=f"for {case}", learn=new)
        op("security.passkey_add", made(phone, **how), case=case, status=400)
    op("security.passkey_add", made(phone), case="request spent", status=400)
    op("security.passkey_begin", right, case="for a bad name", learn=new)
    op("security.passkey_add", made(phone, "bad\nname"), case="bad name", status=400)
    for key, name in ((phone, "Phone"), (laptop, "Laptop"), (stick, "Key")):
        op("security.passkey_begin", right, learn=new)
        op("security.passkey_add", made(key, name))
    op("security.passkey_begin", right, case="twice", learn=new)
    op("security.passkey_add", made(phone), case="twice", status=400)
    op("security.view", case="three passkeys")

    op("security.confirm_begin", {}, learn=asked)
    op("security.confirm", used(phone, 1, forge=True), case="forged", status=403)
    op("security.confirm", used(phone, 1), case="request spent", status=403)
    op("security.confirm", {}, case="nothing", status=403)
    op("security.confirm_begin", {}, case="again", learn=asked)
    op("security.confirm", used(phone, 2))
    op("security.confirm_begin", {}, case="for a copy", learn=asked)
    op("security.confirm", used(phone, 2), case="counter stayed", status=403)
    op("security.confirm", right, case="password")

    page = {"csrf": ("csrf", "csrf")}
    form = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    session = {"result.csrf": ("csrf", "csrf")}
    both.ask("sign out", "POST", "/logout", "", form)
    for case, key, how, status in (
        ("laptop", laptop, {}, 200),
        ("key", stick, {}, 200),
        ("forged", phone, {"forge": True}, 401),
        ("unknown", Authenticator(), {}, 401),
    ):
        both.ask("sign-in form", "GET", "/login", None, form, learn=page, status=200)
        options = {"publicKey.challenge": ("challenge", "challenge")}
        both.ask(f"passkey options, {case}", "POST", "/login/passkey/options", {}, learn=options, status=200)
        both.ask(f"passkey sign-in, {case}", "POST", "/login/passkey", used(key, 5, **how), status=status)
        if status == 200:
            both.ask("session", "GET", "/api/v1/session", learn=session, status=200)
            if key is laptop:
                both.ask("sign out", "POST", "/logout", "", form)
            else:
                op("security.passkey_remove", {"id": "x", **right}, case="unknown", status=404)
                op("security.passkey_remove", {"id": "x", "password": "no"}, case="wrong", status=403)
                op("security.passkey_remove", {"id": _id(phone), **right})
                op("security.view", case="two left")
                both.ask("sign out", "POST", "/logout", "", form)
    both.ask("no request waiting", "POST", "/login/passkey", {}, status=401)


def _id(key: Authenticator) -> str:
    return str(key.create({"challenge": ""})["id"])


def pcs(both: Both) -> None:
    """A PC with the app, from its one-time code to its confirmed key."""
    op, ask, right = both.op, both.ask, {"password": "correct horse battery staple"}
    key = "A" * 43 + "="
    known = {"result.pc_code": ("pc code", "pc code")}

    def recovery(n: int, **more: Any) -> Any:
        return lambda side: {**right, "code": side.values["recovery code"][n], **more}

    def join(**more: Any) -> Any:
        return lambda side: {"code": side.values["pc code"], "public_key": key, **more}

    def bearer(ip: str) -> dict[str, Any]:
        return {"Authorization": lambda side: "Bearer " + side.values["pc token"], "X-Forwarded-For": ip}

    op("clients.pc_code", {"name": "phone", **right}, case="no two-factor yet", status=400)
    op("server.announce_move", {}, case="nothing to take back")
    secret = {"result.key": ("2fa key", "2fa key")}
    op("security.start_2fa", right, learn=secret)
    codes = {"result.codes": ("recovery code", "recovery code")}
    op("security.confirm_2fa", lambda side: {"code": totp(side)}, learn=codes)

    op("clients.pc_code", {"name": "nobody", **right}, case="unknown device", status=400)
    op("clients.pc_code", {"name": "phone", "password": "no"}, case="wrong password", status=403)
    op("clients.pc_code", {"name": "phone", **right, "code": "1"}, case="wrong code", status=403)
    op("clients.pc_code", recovery(0, name="phone"), learn=known)
    for case, move in {
        "no port": {"endpoint": "vpn.example.com"},
        "bad port": {"endpoint": "vpn.example.com:70000"},
        "bad host": {"endpoint": "-x:51820"},
        "bad key": {"endpoint": "vpn.example.com:51820", "public_key": "x"},
    }.items():
        op("server.announce_move", {**move, **right}, case=case, status=400)
    moved = {"endpoint": " new.example.com:51820 "}
    op("server.announce_move", {**moved, "password": "no"}, case="wrong password", status=403)
    op("server.announce_move", recovery(1, **moved))

    ask("join: no key", "POST", "/pc/join", join(public_key="x"), status=400)
    ask("join: nothing", "POST", "/pc/join", "", status=400)
    ask("join: too much", "POST", "/pc/join", join(more="x" * 1100), status=400)
    ask("join: wrong code", "POST", "/pc/join", {"code": "X", "public_key": key}, status=403)
    token = {"token": ("pc token", "token"), "file app-tokens.json.3.id": ("pc token id", "token id")}
    ask("join", "POST", "/pc/join", join(), learn=token, status=200)
    ask("join: code used", "POST", "/pc/join", join(), status=403)
    op("app_tokens.list", case="on trial")

    agent = "/api/agent/vpn/"
    ask("settings", "GET", agent + "settings", headers=bearer("10.8.0.2"), status=200)
    ask("settings: elsewhere", "GET", agent + "settings", headers=bearer("10.8.0.3"), status=403)
    ask("settings: no token", "GET", agent + "settings", status=403)
    ask("prepare", "POST", agent + "prepare", {"public_key": key}, bearer("10.8.0.2"), status=200)
    ask("confirm: elsewhere", "POST", agent + "confirm", {"public_key": key}, bearer("10.8.0.2"), status=409)
    ask("confirm", "POST", agent + "confirm", {"public_key": key}, bearer("10.8.0.9"), status=200)
    ask("token elsewhere", "GET", "/api/v1/ops/clients.list", headers=bearer("10.8.0.2"), status=403)
    op("app_tokens.list", case="kept")
    op("server.announce_move", {}, case="taken back")
    ask("settings: not moving", "GET", agent + "settings", headers=bearer("10.8.0.2"), status=200)
    for n in range(4):
        ask(f"join: attempt {n}", "POST", "/pc/join", {"code": "X", "public_key": key})
    ask("join: too many", "POST", "/pc/join", {"code": "X", "public_key": key}, status=429)
    op("security.disable_2fa", recovery(2))
    ask("settings: two-factor off", "GET", agent + "settings", headers=bearer("10.8.0.2"), status=403)


FEED = {
    "releases": [
        {
            "tag_name": "desktop-v90.1.0",
            "assets": [
                {"name": "SHA256SUMS"},
                {
                    "name": "OpsDesk-90.1.0-x64.msi",
                    "browser_download_url": "https://x.example/d/OpsDesk-90.1.0-x64.msi",
                },
                {"name": "OpsDesk-90.1.0-x64.msi.sig"},
            ],
        },
        {"tag_name": "desktop-v91.0.0", "assets": [{"name": "OpsDesk-91.0.0-x64.msi"}]},
        {"tag_name": "v90.0.0", "name": "Ninety", "body": "One<br>two\n\n\n\n```\nsum\n```\nend"},
        {"tag_name": "v95.0.0", "prerelease": True, "created_at": "2026-12-01T00:00:00Z"},
        {"tag_name": "v96.0.0", "draft": True},
        {"tag_name": "v1.0.0"},
    ],
    "tags": [
        {"name": "v90.10.0", "commit": {"created": "2026-12-02T00:00:00Z"}},
        {"name": "v90.0.0"},
        {"name": "app-v99.0.0"},
        {"name": "nightly"},
    ],
    "contents/CHANGELOG.md": {
        "content": base64.b64encode(b"# News\n## [90.10.0] - now\n- New\n\n## 90.1.0\n- Old\n").decode()
    },
}


class _Feed(BaseHTTPRequestHandler):
    """A Gitea server with releases, for whoever has the token."""

    def do_GET(self) -> None:
        found = FEED.get(self.path.split("?")[0].removeprefix("/api/v1/repos/me/vpn/"))
        allowed = self.headers.get("Authorization") == "token feed-secret"
        self.send_response(200 if found and allowed else 404)
        self.end_headers()
        self.wfile.write(json.dumps(found if allowed else {}).encode())

    def log_message(self, *_args: Any) -> None:
        pass


def updates(both: Both) -> None:
    """The check for new versions, and then the work of one minute."""
    op = both.op
    feed = ThreadingHTTPServer(("127.0.0.1", 0), _Feed)
    threading.Thread(target=feed.serve_forever, daemon=True).start()
    try:
        source = {"server_url": f" http://127.0.0.1:{feed.server_port}/ ", "repo": " me/vpn "}
        op("updates.overview", case="never checked")
        op("updates.save_settings", {**source, "server_url": "ftp://x"}, case="bad address", status=400)
        op("updates.save_settings", {**source, "repo": "vpn"}, case="bad name", status=400)
        op("updates.save_settings", source, case="no token", status=400)
        op("updates.save_settings", {**source, "save_anyway": True}, case="anyway")
        op("updates.check", {}, case="refused")
        op("updates.save_settings", {**source, "token": " feed-secret "})
        op("updates.check", {})
        op("updates.overview")
        op("updates.save_settings", {**source, "include_prereleases": True}, case="early ones too")
        op("updates.check", {}, case="early ones too")
        op("app.status", case="with the app")
        op("app.status", case="newest app", query="?newest_app=true")

        for side in (both.py, both.go):
            meta = json.loads((side.state / "clients.json").read_text(encoding="utf-8"))
            meta["clients"].setdefault("phone", {})["expires_at"] = 1_700_000_000
            (side.state / "clients.json").write_text(json.dumps(meta), encoding="utf-8")
            lines = "2026-12-20 10:00:00,125 WARNING opsdesk.helper [-] slow password=x\n"
            lines += "  more\njob x failed\nhalf"
            (side.state / "system.log").write_text(lines, encoding="utf-8")
        both.jobs("first minute")
        time.sleep(1.1)  # samples are kept by the second, and Go does both minutes within one
        both.jobs("second minute")
        op("logs.list", case="from the system log")
        op("updates.save_settings", {"token_clear": True}, case="no source")
        op("updates.overview", case="no source")
    finally:
        feed.shutdown()


def logs(both: Both) -> None:
    op = both.op
    line = {"at": 1_790_000_000.5, "level": "warn", "part": "vpn", "text": "one", "ref": "a:1"}
    send = {"app": "windows", "device": " pc ", "version": "4.2.0"}
    for case, body in {
        "unknown app": {"app": "x", "lines": [line]},
        "no reference": {**send, "lines": [{**line, "ref": ""}]},
        "bad time": {**send, "lines": [{**line, "at": "now"}]},
        "no time": {**send, "lines": [{**line, "at": True}]},
        "bad level": {**send, "lines": [{**line, "level": "loud"}]},
        "bad part": {**send, "lines": [{**line, "part": "x"}]},
        "no text": {**send, "lines": [{**line, "text": 1}]},
        "no line": {**send, "lines": ["x"]},
        "too many": {**send, "lines": [line] * 201},
        "too long": {**send, "lines": [{**line, "text": "x" * 270_000}]},
    }.items():
        op("logs.send", body, case=case, status=400)
    secrets = "GET https://a.example/x?key=1 Bearer abc password=hunter2 " + "A" * 43 + "=\r\n\tat y\x07"
    more = [
        line,
        {**line, "ref": "a:2", "level": " ERROR ", "text": secrets, "at": 1_790_000_100},
        {**line, "ref": "a:3", "level": "info", "text": "x" * 2100, "at": 1_790_000_100},
        {**line, "ref": "a:4", "at": 1_000_000_000, "text": "too old"},
    ]
    op("logs.send", {**send, "lines": more})
    op("logs.send", {**send, "lines": more}, case="again")
    op("logs.send", {"app": "Android", "lines": [line]}, case="android")
    op("logs.send", {**send, "lines": []}, case="nothing")
    op("logs.list")
    for case, query in {
        "one app": "?app=android",
        "one device": "?device=pc&limit=1",
        "warnings": "?level=warn",
        "information": "?level=info",
        "text": "?q=BEARER",
        "older": "?before=2",
        "older than nothing": "?before=99",
        "newer": "?after=1&limit=2",
    }.items():
        op("logs.list", case=case, query=query)
    op("logs.list", case="bad level", query="?level=loud", status=400)
    op("logs.list", case="bad number", query="?limit=x", status=400)

    crash = {
        "where": " page\n",
        "message": "broke token=abc /i/code",
        "stack": "at x\n at y",
        "version": "4.2.0",
    }
    op("client.report_error", crash)
    op("client.report_error", {**crash, "app": "app", "stack": ""}, case="windows")
    op("client.report_error", {"where": "", "message": "", "app": "x"}, case="empty")
    op("client.report_error", {"where": "x"}, case="no message", status=400)
    op("logs.list", case="with the errors", query="?level=error")
    for n in range(20):
        op("client.report_error", {"where": "x", "message": str(n)}, case=f"number {n}")
    op("logs.list", case="not all of them", query="?q=x:")

    right = {"password": "correct horse battery staple", "expires_days": 90}
    for scope in ("look", "exit"):
        learn = {
            "result.token": (f"{scope} token", "token"),
            "result.app.id": (f"{scope} token id", "token id"),
        }
        new = {**right, "name": scope, "scope": scope, "device": "phone" if scope == "exit" else ""}
        op("app_tokens.create", new, case=scope, learn=learn)

    def app(scope: str) -> dict[str, Any]:
        return {"Authorization": lambda side: "Bearer " + side.values[f"{scope} token"]}

    op("logs.send", {**send, "lines": [line]}, case="look", headers=app("look"), status=403)
    op("app.set_exit", {"exit": ""}, case="look", headers=app("look"), status=403)
    op("logs.send", {**send, "lines": [line]}, case="its own device", headers=app("exit"))
    op("logs.list", case="app", headers=app("exit"), status=403)
    op("logs.list", case="phone", query="?device=phone")


def backups(both: Both) -> None:
    op, ask, files = both.op, both.ask, "/api/v1/files/backup"
    staged = "upload-20261212-101500-0a1b2c3d"

    def upload(data: str, name: str = "b.tar.gz", field: str = "archive") -> tuple[str, dict[str, str]]:
        body = (
            f'--XX\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\n'
            f"Content-Type: application/gzip\r\n\r\n{data}\r\n--XX--\r\n"
        )
        return body, {"Content-Type": "multipart/form-data; boundary=XX"}

    ask("backup", "GET", files)
    ask("backup uploaded", "POST", files, *upload("abc"))
    ask("backup uploaded: empty", "POST", files, *upload(""), status=400)
    ask("backup uploaded: other field", "POST", files, *upload("abc", field="file"), status=400)
    ask("backup uploaded: no form", "POST", files, {}, status=400)
    op("backups.preview", query=f"?backup_id={staged}", status=None)
    op("backups.preview", case="bad id", query="?backup_id=x", status=404)
    op("backups.restore", {"backup_id": staged}, case="not confirmed", status=400)
    op("backups.restore", {"backup_id": "../x", "ack": True}, case="bad id", status=404)
    op("backups.restore", {"backup_id": staged, "ack": True}, status=None)
    op("backups.discard", {"backup_id": staged}, status=None)
    op("backups.discard", {"backup_id": "pre-restore-20261212-101600-0a1b2c3d"}, case="automatic")
    op("backups.discard", {"backup_id": "x"}, case="bad id", status=404)


REFUSED = {
    verb: "no: " + verb for verb in ("add", "on", "off", "remove", "conf", "net-status", "dns-rewrite")
}
AREAS: dict[str, tuple[Any, dict[str, Any]]] = {
    "devices": (devices, {}),
    "invites": (invites, {}),
    "refused": (devices_refused, {"fail_map": REFUSED}),
    "exits": (exits, {"backend": "fake"}),
    "exits refused": (exits_refused, {"fail_map": {"client-allowed": "it is busy"}}),
    "dns": (dns, {}),
    "dns refused": (
        dns_refused,
        _busy(
            *("dns-fix-stale", "dns-check", "dns-save", "dns-rewrite", "dns-server-save", "dns-lists-update"),
            *("dns-lookup", "dns-pause", "zone-enable", "zone-disable", "zone-reconcile", "zone-add"),
            *("zone-delete", "zone-status", "dns-status", "dns-server-status", "server-dns-status"),
        ),
    ),
    "dns half done": (dns_half, _busy("zone-delete", "dns-rewrite")),
    "server": (server, {}),
    "server refused": (
        server_refused,
        _busy(
            *("restart", "server-dns-apply", "cert-renew", "cert-settings-save", "cert-token-test"),
            *("server-settings", "server-init", "server-save", "net-apply", "net-test-host"),
            *("net-adopt-c2c", "domains-status", "domain-add", "domain-set", "domain-key", "cert-files"),
            *("domain-remove", "status", "info", "net-status"),
        ),
    ),
    "updates": (updates, {}),
    "logs": (logs, {}),
    "backups": (backups, {}),
    "backups refused": (
        backups,
        _busy("backup-create", "backup-stage", "backup-preview", "backup-restore", "backup-discard"),
    ),
    "pages": (pages, {}),
    "pcs": (pcs, {}),
    "passkeys": (passkeys, {"canonical": ORIGIN}),
}
