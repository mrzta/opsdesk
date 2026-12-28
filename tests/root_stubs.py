"""Until every part of internal/root is written: the old helper's functions of the other parts do exactly what
the Go placeholders do. Goes away with the last placeholder."""

import os
from types import SimpleNamespace


def others(h, own):
    """Replace what belongs to the parts that are not `own` (network, dnsserver)."""

    parts = {
        "network": {"apply_network": lambda st: None},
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
