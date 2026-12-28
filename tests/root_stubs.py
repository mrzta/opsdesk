"""Until every part of internal/root is written: the old helper's functions of the other parts do exactly what
the Go placeholders do. Goes away with the last placeholder."""

import os
from types import SimpleNamespace


def others(h, own):
    """Replace what belongs to the parts that are not `own` (devices, network, dns, dnsserver)."""

    def answered(server, name=h.DNS_TEST_NAME, *_a, **_k):
        return {
            **{
                "server": server,
                "test_name": name,
                "reachable": True,
                "protocol": "udp",
                "ms": 1,
                "rcode": 0,
            },
            **{"answers": [], "detail": "NOERROR via UDP in 1 ms"},
        }

    parts = {
        "devices": {
            "_end_new_keys": lambda: None,
            "_with_new_keys": lambda text: text,
            "restart_checked": lambda: ({}, [], None),
        },
        "network": {"apply_network": lambda st: None},
        "dns": {
            "dns_query": answered,
            "dns_self_check": lambda server: answered(server, h.DNS_SELF_TEST_NAME),
            "save_client_dns": lambda args: {},
            "desired_zone_records": lambda: [],
            "_reconcile_auto_records": lambda force=False: {"added": [], "removed": [], "records": []},
        },
        "dnsserver": {
            "_dns_pid": lambda slot=0: 1 if not slot and os.path.exists(h.DNS_MAIN_CONF) else 0,
            "_dns_restart": lambda: SimpleNamespace(returncode=0, stdout="", stderr=""),
            "dns_apply": lambda st=None, restart=True: {"ok": True, "restarted": False, "blocked": 0},
            "exit_dns_apply": lambda st=None: None,
            "exit_dns_state": lambda st, home: {},
            "dns_server_dict": lambda: {
                "running": os.path.exists(h.DNS_MAIN_CONF),
                "ready": os.path.exists(h.DNS_MAIN_CONF),
                "vpn_ip": h.dns_vpn_ip(),
            },
        },
    }
    for part, functions in parts.items():
        if part != own:
            vars(h).update(functions)
