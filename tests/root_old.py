"""The old root helper in a sandbox folder, to compare internal/root with: python root_old.py DIR COMMAND...

Only its paths are changed, so that it finds everything where the new one does. A module in root_cases can
change more with old(h, dir): what asks the internet, for example."""

import importlib
import os
import sys
import types
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]


def load(root):
    source = (HERE.parent / "opsdesk" / "helper.py").read_text(encoding="utf-8")
    for was, now in (
        ('"/etc/opsdesk-vpn', '"%s/etc/opsdesk-vpn'),
        ('"/etc/wireguard', '"%s/etc/wireguard'),
        ('"/etc/resolv.conf"', '"%s/etc/resolv.conf"'),
        ('"/var/lib/opsdesk-vpn', '"%s/state'),
        ('"/var/log/opsdesk-vpn', '"%s/log'),
        ('"/run/', '"%s/run/'),
        ('"/proc/sys/', '"%s/sys/'),
        ('"/usr/sbin/', '"%s/bin/'),
        ('"/usr/bin/', '"%s/bin/'),
        ('"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', '"%s/bin"'),
        ('path="/usr/sbin:/usr/bin:/sbin:/bin"', 'path="%s/bin"'),
        ('path="/usr/sbin:/usr/bin"', 'path="%s/bin"'),
    ):
        source = source.replace(was, now % root)
    h: Any = types.ModuleType("opsdesk_old_helper")
    h.__file__ = str(HERE.parent / "opsdesk" / "helper.py")
    exec(compile(source, h.__file__, "exec"), h.__dict__)  # noqa: S102 - our own helper
    h.LEGO = "%s/bin/lego" % root
    h.ROOT_OWNER = (os.getuid(), os.getgid())
    h.RESTART_VERIFY_SECS = 1.0
    if os.environ.get("SANDBOX_DNS_PORT"):
        h.DNS_PORT = int(os.environ["SANDBOX_DNS_PORT"])
    if os.environ.get("SANDBOX_HTTP"):
        h.CHECKIP_URL = os.environ["SANDBOX_HTTP"] + "/ip"
    cases = importlib.import_module("root_cases." + os.environ["ROOT_CASES"])
    if hasattr(cases, "old"):
        cases.old(h, root)
    return h


def main(root, *argv):
    os.environ.update(
        OPSDESK_VPN_STATE=root + "/state", OPSDESK_VPN_DNS_PROCESS="1", OPSDESK_VPN_CONTAINER="1"
    )
    h = load(root)
    try:
        h.dispatch(list(argv))
    except SystemExit as e:
        if why := getattr(e, "msg", ""):  # once more: what was done after it may have written to the log
            sys.stderr.write(why + "\n")
        raise
    except Exception as e:  # noqa: BLE001 - as the daemon answers
        sys.stderr.write("helper failed: %s\n" % e)
        sys.exit(1)


if __name__ == "__main__":
    main(*sys.argv[1:])
