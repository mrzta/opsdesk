"""What every part builds on: the list of devices and what the interface asks for all the time."""

from root_tools import Both


def seeded(both: Both) -> None:
    both.ask("list")
    both.ask("snapshot")
    both.ask()
    both.ask("nonsense")


def no_vpn_yet(both: Both) -> None:
    for name in (
        "etc/opsdesk-vpn/server.conf",
        "etc/wireguard/configs/clients.txt",
        "etc/wireguard/wg0.conf",
    ):
        both.remove(name)
    both.ask("list")


SCENARIOS = {"seeded server": seeded, "no VPN yet": no_vpn_yet}
