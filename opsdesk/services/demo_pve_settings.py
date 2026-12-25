"""The demo's half of the Proxmox settings forms (fake backend): a small description of our own, in
the shape of a host's apidoc.js, and the few `pvesh` calls the forms make, answered from the demo's
state. The checks are the helper's own (opsdesk/helper.py), so the demo refuses what a host would."""

from typing import Any

from opsdesk import helper as hp
from opsdesk.errors import HelperError

GIB = 1 << 30
_LEVELS = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "nolog"]
_POLICY = ["ACCEPT", "REJECT", "DROP"]


def _p(kind="string", help_="", **more):
    return dict({"type": kind, "description": help_, "optional": 1}, **more)


def _flag(help_, default=0):
    return _p("boolean", help_, default=default)


def _disk(extra):
    fmt = {"size": _p(help_="Volume size (read only)."), "ro": _flag("Read-only")}
    fmt.update(extra)
    return fmt


def _common():
    return {
        "description": _p(help_="Notes about the guest.", maxLength=8192),
        "tags": _p(help_="Tags, separated by ';'."),
        "onboot": _flag("Start when the server starts."),
        "startup": _p(help_="Start order and delays, e.g. order=1,up=30."),
        "protection": _flag("Protect the guest and its disks against deletion."),
        "cores": _p("integer", "Cores per socket.", minimum=1, maximum=128, default=1),
        "memory": _p("integer", "Memory in MiB.", minimum=16, default=512),
        "nameserver": _p(help_="DNS server addresses."),
        "searchdomain": _p(help_="DNS search domain."),
        "hookscript": _p(help_="Script run during the guest's life."),
        "demo-new-setting": _p(help_="A setting OpsDesk does not know yet.", enum=["off", "on"]),
    }


def _qemu():
    drive = {"file": _p(default_key=1), "volume": {"alias": "file"}, "media": _p(enum=["cdrom", "disk"])}
    drive.update({"discard": _p(enum=["ignore", "on"]), "iothread": _flag("IO thread")})
    drive.update({"backup": _flag("Include in backups", 1), "import-from": _p(help_="Import a disk.")})
    net: dict[str, Any] = {"model": _p(default_key=1, enum=["virtio", "e1000", "rtl8139"])}
    net.update({m: {"alias": "macaddr", "keyAlias": "model"} for m in ("virtio", "e1000", "rtl8139")})
    net.update(
        {
            "macaddr": _p(pattern="(?^i:[a-f0-9]{2}(?::[a-f0-9]{2}){5})"),
            "bridge": _p(),
            "firewall": _flag("Use the firewall"),
            "tag": _p("integer", "VLAN", minimum=1, maximum=4094),
        }
    )
    return dict(
        _common(),
        name=_p(help_="Name of the VM.", pattern="[A-Za-z0-9][A-Za-z0-9.-]*"),
        sockets=_p("integer", "CPU sockets.", minimum=1, default=1),
        cpu=_p(help_="CPU model.", default="x86-64-v2-AES"),
        balloon=_p("integer", "Least memory in MiB, 0 to switch ballooning off.", minimum=0),
        scsihw=_p(enum=["virtio-scsi-single", "virtio-scsi-pci", "lsi"]),
        boot=_p(help_="Boot order."),
        agent=_p(format={"enabled": _flag("Guest agent") | {"default_key": 1}, "type": _p()}),
        vga=_p(format={"type": _p(default_key=1, enum=["std", "virtio", "qxl", "serial0", "none"])}),
        ciuser=_p(help_="Cloud-init user."),
        cipassword=_p(help_="Cloud-init password."),
        sshkeys=_p(help_="Public SSH keys, one per line.", format="urlencoded"),
        **{
            "scsi[n]": _p(format=_disk(drive)),
            "ide[n]": _p(format=_disk(drive)),
            "unused[n]": _p(format={"file": _p(default_key=1)}),
            "net[n]": _p(format=net),
            "ipconfig[n]": _p(help_="Cloud-init address, e.g. ip=dhcp."),
            "hostpci[n]": _p(help_="PCI device of the server."),
            "usb[n]": _p(help_="USB device of the server."),
        },
    )


def _lxc():
    features = {n: _flag(n) for n in ("nesting", "keyctl", "fuse", "mknod", "force_rw_sys")}
    features["mount"] = _p(pattern="[a-zA-Z0-9_; ]+")
    volume = {"volume": _p(default_key=1)}
    net = {k: _p() for k in ("name", "bridge", "ip", "gw", "ip6", "gw6", "hwaddr")}
    net.update({"firewall": _flag("Use the firewall"), "type": _p(enum=["veth"])})
    net["tag"] = _p("integer", "VLAN", minimum=1, maximum=4094)
    return dict(
        _common(),
        hostname=_p(help_="Host name.", maxLength=255),
        swap=_p("integer", "Swap in MiB.", minimum=0, default=512),
        features=_p(format=features),
        unprivileged=_flag("Run as an unprivileged user."),
        timezone=_p(help_="Time zone, or 'host'."),
        rootfs=_p(format=_disk(volume)),
        **{
            "mp[n]": _p(format=_disk(volume | {"mp": _p(), "backup": _flag("Include in backups")})),
            "unused[n]": _p(format={"volume": _p(default_key=1)}),
            "net[n]": _p(format=net),
            "dev[n]": _p(format={"path": _p(default_key=1), "gid": _p("integer")}),
        },
    )


def _need(kind="string", **more):
    return {"type": kind} | more


def _tree():
    """The description as apidoc.js has it: a list of nodes with path, info and children."""
    nodes = []
    name = _need(pattern="[A-Za-z][A-Za-z0-9\\-\\_]+")
    rule = {
        "enable": _p("integer", "1 to switch the rule on.", minimum=0),
        "comment": _p(),
        "source": _p(),
        "dest": _p(),
        "proto": _p(),
        "dport": _p(),
        "sport": _p(),
        "log": _p(enum=_LEVELS),
        "macro": _p(),
        "iface": _p(),
    }
    options = {
        "enable": _flag("Firewall on"),
        "dhcp": _flag("Allow DHCP"),
        "policy_in": _p(enum=_POLICY),
        "policy_out": _p(enum=_POLICY),
        "log_level_in": _p(enum=_LEVELS),
    }
    for kind, props in (("qemu", _qemu()), ("lxc", _lxc())):
        base = "/nodes/{node}/%s" % kind
        create = dict(props, vmid=_need("integer", minimum=100))
        if kind == "qemu":
            create["ostype"] = _p(enum=["l26", "win11", "other"])
        else:
            create["ostemplate"] = _need()
            create["password"] = _p(help_="Root password.", minLength=5)
            create["ssh-public-keys"] = _p(help_="Public SSH keys, one per line.")
        migrate = {"target": _need(), "online" if kind == "qemu" else "restart": _flag("While running")}
        rule_add = dict(rule, pos=_p("integer", minimum=0), type=_need(enum=["in", "out", "group"]))
        rule_add["action"] = _need(maxLength=20)
        rule_change = dict(rule, type=_p(enum=["in", "out", "group"]), action=_p(maxLength=20))
        rule_change["moveto"] = _p("integer", minimum=0)
        for tail, method, fields in (
            ("", "POST", create),
            ("/{vmid}/config", "PUT", props),
            ("/{vmid}/migrate", "POST", migrate),
            ("/{vmid}/firewall/options", "PUT", options),
            ("/{vmid}/firewall/rules", "POST", rule_add),
            ("/{vmid}/firewall/rules/{pos}", "PUT", rule_change),
            ("/{vmid}/firewall/aliases", "POST", {"name": name, "cidr": _need(), "comment": _p()}),
            ("/{vmid}/firewall/aliases/{name}", "PUT", {"cidr": _need(), "comment": _p(), "rename": _p()}),
            ("/{vmid}/firewall/ipset", "POST", {"name": name, "comment": _p()}),
            (
                "/{vmid}/firewall/ipset/{name}",
                "POST",
                {"cidr": _need(), "comment": _p(), "nomatch": _flag("Exclude")},
            ),
        ):
            nodes.append({"path": base + tail, "info": {method: {"parameters": {"properties": fields}}}})
    return nodes


SCHEMA = {"version": "9.3.1", "kinds": hp.pve_trim_schema(_tree())}


def new_firewall():
    return {
        "options": {"enable": 1, "policy_in": "DROP", "policy_out": "ACCEPT"},
        "rules": [
            {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "enable": 1, "comment": "SSH"},
            {"type": "in", "action": "ACCEPT", "source": "+office", "enable": 1},
            {"type": "in", "action": "DROP", "proto": "tcp", "dport": "23", "enable": 0},
        ],
        "aliases": [{"name": "router", "cidr": "10.8.0.1", "comment": "gateway"}],
        "ipsets": {"office": {"comment": "Office", "entries": [{"cidr": "10.8.0.0/24"}]}},
        "log": [{"n": 1, "t": "100 6 tap102i0-IN DROP: SRC=10.8.0.9 DST=10.8.0.30 PROTO=TCP DPT=23"}],
    }


class DemoApi:
    """`api(verb, path, params)` against a DemoPve's state."""

    def __init__(self, demo):
        self.demo = demo

    def _guest(self, parts):
        return self.demo._guest(parts[1], parts[2], int(parts[3]))

    def __call__(self, verb, path, params=None):
        hp.pve_allowed(verb, path)
        params = dict(params or {})
        parts = path.strip("/").split("/")
        state = self.demo.state
        if path == "/version":
            return {"version": "9.3.1"}
        if path == "/nodes":
            return [{"node": "pve"}, {"node": "pve2"}]
        if len(parts) > 2 and parts[2] in ("qemu", "lxc"):
            return self._on_guest(verb, self._guest(parts), parts[4:], params)
        tail = "/".join(parts[2:])
        if tail == "network":
            return [{"iface": "vmbr0", "type": "bridge"}, {"iface": "vmbr1", "type": "bridge"}]
        if tail == "storage":
            return [dict(s) for s in state["storages"]]
        if tail.startswith("storage/"):
            return self.demo._content_items(parts[3], params.get("content"))
        if tail == "hardware/usb":
            return [{"vendid": "0bda", "prodid": "9210", "busnum": 2, "port": 1, "product": "USB disk"}]
        if tail == "hardware/pci":
            return [{"id": "0000:00:02.0", "vendor_name": "Intel", "device_name": "Graphics"}]
        if tail == "capabilities/qemu/cpu":
            return [{"name": n} for n in ("host", "x86-64-v2-AES", "x86-64-v3")]
        raise HelperError("The demo does not answer %s %s." % (verb, path))

    def _on_guest(self, verb, g, tail, params):
        config = g["config"]
        waiting = g.setdefault("pending_next", {})
        if tail == ["config"] and verb == "get":
            return dict(config) if params.get("current") else {**config, **waiting}
        if tail == ["pending"]:
            return [
                {"key": k, "value": v, **({"pending": waiting[k]} if k in waiting else {})}
                for k, v in config.items()
                if k != "digest"
            ]
        if tail == ["config"]:
            return self._set(g, params)
        if tail == ["snapshot"]:
            return g.get("snapshots") or []
        if tail[:1] == ["snapshot"]:
            for snap in g.get("snapshots") or []:
                if snap["name"] == tail[1]:
                    snap["description"] = params["description"]
            return None
        if tail == ["cloudinit"]:
            return None
        if tail[:1] == ["firewall"]:
            fw = self.demo.state.setdefault("firewall", {}).setdefault(g["vmid"], new_firewall())
            return self._firewall(verb, fw, tail[1:], params)
        raise HelperError("The demo does not answer that for a guest.")

    def _set(self, g, params):
        config, waiting = g["config"], g["pending_next"]
        if params.pop("digest", config.get("digest")) != config.get("digest"):
            raise HelperError("detected modified configuration")
        for key in [k for k in str(params.pop("delete", "")).split(",") if k]:
            old = config.pop(key, None)
            waiting.pop(key, None)
            if old and hp.PVE_DISK_KEY.match(key) and not key.startswith("unused") and "cdrom" not in old:
                n = next(i for i in range(256) if "unused%d" % i not in config)
                config["unused%d" % n] = old.split(",")[0]
        for key, value in params.items():
            if g["status"] == "running" and key in ("cores", "memory", "cpu", "sockets"):
                waiting[key] = value
            else:
                config[key] = value
        g["name"] = config.get("name") or config.get("hostname") or g["name"]
        g["pending"] = sorted(waiting)
        config["digest"] = self.demo._digest(config)
        return None

    def _firewall(self, verb, fw, tail, params):
        what, rest = tail[0], tail[1:]
        removed = [k for k in str(params.pop("delete", "")).split(",") if k]
        params.pop("digest", None)
        if what == "log":
            return fw["log"]
        if what == "options":
            if verb == "get":
                return dict(fw["options"])
            fw["options"].update(params)
            for key in removed:
                fw["options"].pop(key, None)
            return None
        if what == "rules":
            if verb == "get":
                return [dict(r, pos=i) for i, r in enumerate(fw["rules"])]
            if verb == "create":
                fw["rules"].insert(int(params.pop("pos", 0)), params)
                return None
            pos = int(rest[0])
            if pos >= len(fw["rules"]):
                raise HelperError("There is no rule at that position.")
            if verb == "delete":
                del fw["rules"][pos]
                return None
            moveto = params.pop("moveto", None)
            fw["rules"][pos].update(params)
            for key in removed:
                fw["rules"][pos].pop(key, None)
            if moveto is not None:
                at = int(moveto)  # in front of the rule that is there now
                fw["rules"].insert(at - 1 if at > pos else at, fw["rules"].pop(pos))
            return None
        if what == "aliases":
            if verb == "get":
                return [dict(a) for a in fw["aliases"]]
            if verb == "create":
                fw["aliases"].append(params)
                return None
            if verb == "delete":
                fw["aliases"] = [a for a in fw["aliases"] if a["name"] != rest[0]]
                return None
            for alias in fw["aliases"]:
                if alias["name"] == rest[0]:
                    alias.update(params)
                    alias["name"] = alias.pop("rename", alias["name"])
            return None
        sets = fw["ipsets"]
        if not rest:
            if verb == "get":
                return [{"name": n, "comment": s.get("comment", "")} for n, s in sets.items()]
            sets[params["name"]] = {"comment": params.get("comment", ""), "entries": []}
            return None
        if rest[0] not in sets:
            raise HelperError("There is no such IP set.")
        entries = sets[rest[0]]["entries"]
        if verb == "get":
            return [dict(e) for e in entries]
        if verb == "create":
            entries.append(params)
        elif len(rest) > 1:
            entries[:] = [e for e in entries if e["cidr"].replace("/", "%2F") != rest[1]]
        elif entries:
            raise HelperError("The IP set is not empty.")
        else:
            del sets[rest[0]]
        return None


def _start(demo, verb, path, params):
    """A long change: done at once in the demo's state, then shown running like any job."""
    hp.pve_allowed(verb, path)
    parts = path.strip("/").split("/")
    g = demo._guest(parts[1], parts[2], int(parts[3]))
    what = parts[4]
    if what == "migrate":
        g["node"] = params["target"]
        detail = "Migrated %s to %s" % (g["name"], params["target"])
    elif what == "template":
        del demo.state["guests"][g["vmid"]]
        detail = "%s is a template now" % g["name"]
    else:
        key = params.get("disk") or params.get("volume")
        old = str(g["config"][key])
        g["config"][key] = params["storage"] + ":" + old.split(":", 1)[-1]
        g["config"]["digest"] = demo._digest(g["config"])
        detail = "Moved %s to %s" % (key, params["storage"])
    return demo._new_job(detail)


def _answer(demo, op, req):
    api = DemoApi(demo)
    if op == "pve-schema":
        return hp.pve_schema_run(SCHEMA, str(req.get("kind") or ""))
    if op == "pve-config":
        return hp.pve_config_run(api, SCHEMA, req)
    if op == "pve-config-set":
        return hp.pve_config_set_run(api, SCHEMA, req)
    if op == "pve-action":
        return hp.pve_action_run(api, SCHEMA, req, lambda v, p, a: _start(demo, v, p, a))
    if op == "pve-firewall":
        return hp.pve_firewall_run(api, req)
    return hp.pve_choices_run(api, req)


SETTINGS_OPS = ("pve-schema", "pve-config", "pve-config-set", "pve-action", "pve-firewall", "pve-choices")


def settings_call(demo, op, req):
    """One settings op, answered as the host's helper would."""

    def run():
        hp._pve_reject_dash(req)
        return _answer(demo, op, req)

    try:
        return hp.pve_answer(run)
    except hp.DieExit as e:
        raise HelperError(e.msg) from None


def create(demo, req):
    """A creation with `extra`: the same checks, then the demo's job with those settings added."""
    extra, accept = req.pop("extra", None), req.pop("accept", None)
    params: dict[str, str] = {}
    if extra:

        def check():
            hp._pve_reject_dash(extra)
            return {"params": hp.pve_create_extra(SCHEMA, dict(req, accept=accept), extra)}

        got = hp.pve_answer(check)
        if got.get("ok") is False:
            return got
        params = got["params"]
    detail = demo._apply_do(req)
    if params:
        config = demo.state["guests"][int(req["vmid"])]["config"]
        config.update(params)
        config["digest"] = demo._digest(config)
    return {"ok": True, "job": demo._new_job(detail)}
