"""What both servers are asked, by area. Each area gets two fresh servers, signed in."""

from typing import Any

from parity_tools import Both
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
    op(
        "invites.get_config",
        lambda side: {"token": side.values["invite"], "granted_at": side.last_time, "log_as": "invite_qr"},
    )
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


REFUSED = {
    verb: "no: " + verb for verb in ("add", "on", "off", "remove", "conf", "net-status", "dns-rewrite")
}
AREAS: dict[str, tuple[Any, dict[str, Any]]] = {
    "devices": (devices, {}),
    "invites": (invites, {}),
    "refused": (devices_refused, {"fail_map": REFUSED}),
    "passkeys": (passkeys, {"canonical": ORIGIN}),
}
