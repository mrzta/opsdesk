"""Dependency-aware order for "Update all" (docs/PATCHING.md §11).

What OpsDesk already knows says who depends on whom:
- a Proxmox guest depends on its Proxmox host (rebooting the host stops the guest);
- a host that mounts a share depends on the host that serves it (Mounts tab);
- every other host depends on this server (they reach OpsDesk through its VPN).

Consumers are patched first and providers after, so a provider's reboot never interrupts
a consumer that still has work to do; this server is always last. Hosts tagged "canary"
go first as their own wave; the main wave follows after a soak. A dependency cycle (two
hosts mounting each other's shares, say) cannot be ordered: the plan refuses and says why.

"Reaches OpsDesk through the VPN" is only a preference, never a reason to refuse. When it clashes
with a real dependency, the real one wins: if this server is itself a guest of a Proxmox host (or
mounts a share from one), that host is still ordered before this server, which stays last, and the
plan warns that rebooting that host stops OpsDesk.
"""

import logging

from opsdesk.patching_store import is_own_host

log = logging.getLogger(__name__)

SOAK_HOURS_DEFAULT = 24


SOFT = "reaches OpsDesk"  # reason prefix of the one preference edge (see dependencies)


class CycleError(ValueError):
    pass


def _mount_rows(svc):
    from opsdesk.mounts_store import MountStore

    try:
        store = MountStore(svc.store.path)
        try:
            return store.list()
        finally:
            store.close()
    except Exception as e:  # noqa: BLE001 - no mounts table yet: no mount dependencies
        log.warning("reading mounts for the update order failed: %s: %s", type(e).__name__, e)
        return []


def dependencies(svc, hosts, mounts=None):
    """{consumer_id: {provider_id: [reason, ...]}} among `hosts`."""
    ids = {h["id"]: h for h in hosts}
    deps: dict[str, dict[str, list[str]]] = {h["id"]: {} for h in hosts}

    def add(consumer, provider, why):
        if consumer in ids and provider in ids and consumer != provider:
            deps[consumer].setdefault(provider, []).append(why)

    local = next((h for h in hosts if is_own_host(h)), None)
    for link in svc.store.guest_links():
        if link.get("kind") in ("qemu", "lxc"):
            pve = ids.get(link["pve_host_id"])
            add(
                link["host_id"],
                link["pve_host_id"],
                "%s %d on %s"
                % ("VM" if link["kind"] == "qemu" else "CT", link["vmid"], (pve or {}).get("name", "?")),
            )
    for m in _mount_rows(svc) if mounts is None else mounts:
        src = ids.get(m.get("source_host_id"))
        add(
            m.get("dest_host_id"),
            m.get("source_host_id"),
            "mounts %s from %s" % (m.get("source_path"), (src or {}).get("name", "?")),
        )
    if local:
        for h in hosts:
            if h["id"] != local["id"] and not deps[h["id"]].get(local["id"]):
                # Only when nothing else already orders it: keeps reasons short.
                deps[h["id"]].setdefault(local["id"], []).append(
                    "%s through the VPN on %s" % (SOFT, local["name"])
                )
    return deps


def order(hosts, deps):
    """Consumers before providers (Kahn's algorithm on consumer -> provider edges).
    Ties: name, this server last. Raises CycleError naming the hosts in a cycle."""
    by_id = {h["id"]: h for h in hosts}
    # waiting[p] = consumers of p not yet placed; p can go once all its consumers are done.
    waiting = {h["id"]: {c for c, ps in deps.items() if h["id"] in ps and c in by_id} for h in hosts}
    out: list[dict] = []
    placed: set[str] = set()

    def key(hid):
        h = by_id[hid]
        return (is_own_host(h), h["name"])

    while len(out) < len(hosts):
        ready = sorted((hid for hid in by_id if hid not in placed and not (waiting[hid] - placed)), key=key)
        if not ready:
            left = [hid for hid in by_id if hid not in placed]
            raise CycleError(_explain_cycle(left, deps, by_id))
        out.append(by_id[ready[0]])
        placed.add(ready[0])
    return out


def _hard(deps, local_id=None):
    """deps without the VPN preference; with `local_id`, also without this server's own
    requirements (so it can still go last when it is a guest of a host that must go before it)."""
    out: dict[str, dict[str, list[str]]] = {}
    for c, ps in deps.items():
        if c == local_id:
            out[c] = {}
            continue
        out[c] = {p: r for p, r in ps.items() if any(not x.startswith(SOFT) for x in r)}
    return out


def resolve(hosts, deps):
    """(ordered hosts, the deps that were honoured, this server's providers it had to be put
    after). Tries every link, then only the real ones, then also frees this server's own
    requirements; an order is taken only when this server is last. Raises CycleError for a cycle
    among real links."""
    local = next((h for h in hosts if is_own_host(h)), None)

    def last(ordered):
        return not local or ordered[-1]["id"] == local["id"]

    for attempt in (deps, _hard(deps)):
        try:
            ordered = order(hosts, attempt)
        except CycleError:
            continue
        if last(ordered):
            return ordered, attempt, []
    if local:
        freed = _hard(deps, local["id"])
        try:
            return order(hosts, freed), freed, sorted(deps.get(local["id"], {}))
        except CycleError:
            pass
    return order(hosts, _hard(deps)), _hard(deps), []  # raises CycleError for a cycle of real links


def _explain_cycle(left, deps, by_id):
    """Find one cycle among the unplaceable hosts and say it in words."""
    start = sorted(left, key=lambda i: by_id[i]["name"])[0]
    path, seen = [start], {start}
    cur = start
    while True:
        nxt = sorted((p for p in deps.get(cur, {}) if p in left), key=lambda i: by_id[i]["name"])
        if not nxt:
            break
        cur = nxt[0]
        if cur in seen:
            path = path[path.index(cur) :] + [cur]
            break
        path.append(cur)
        seen.add(cur)
    steps = []
    for a, b in zip(path, path[1:], strict=False):
        steps.append("%s depends on %s (%s)" % (by_id[a]["name"], by_id[b]["name"], "; ".join(deps[a][b])))
    return (
        "These hosts depend on each other, so no order is safe: %s. Remove one of those links "
        "(a share, or the Proxmox guest choice), or update these hosts one by one from their pages."
        % ", ".join(steps)
    )


def plan(svc, update_hosts, reboot_hosts, soak_hours=SOAK_HOURS_DEFAULT, mounts=None):
    """The rollout as the plan page shows it: waves, order and the reason for each place."""
    everyone = [h for h in svc.store.hosts() if not h.get("detached") and not svc.is_app(h)]
    rows = _mount_rows(svc) if mounts is None else mounts
    deps = dependencies(svc, everyone, rows)
    names = {h["id"]: h["name"] for h in everyone}
    try:
        ordered, used, local_after = resolve(everyone, deps)
    except CycleError as e:
        return {"error": str(e), "waves": [], "reboots": [], "soak_hours": soak_hours}
    # Restarting what this server runs on stops OpsDesk too, also through a VM inside a host.
    by_hand = set(local_after)
    look = list(by_hand)
    while look:
        for p, reasons in deps.get(look.pop(), {}).items():
            if p not in by_hand and any(r.startswith(("VM ", "CT ")) for r in reasons):
                by_hand.add(p)
                look.append(p)
    upd = {h["id"] for h in update_hosts}
    reb = {h["id"] for h in reboot_hosts}

    def entry(h):
        after = [names[c] for c, ps in used.items() if h["id"] in ps and c in upd | reb]
        loses = sorted(
            {
                "%s (%s)" % (names.get(m.get("dest_host_id"), "?"), m.get("dest_path"))
                for m in rows
                if m.get("source_host_id") == h["id"]
            }
        )
        guests = [
            names[c]
            for c, ps in deps.items()
            if h["id"] in ps and any(r.startswith(("VM ", "CT ")) for r in ps[h["id"]])
        ]
        why = []
        if is_own_host(h):
            why.append("this server goes last: updating or rebooting it restarts OpsDesk and drops the VPN")
        elif after:
            why.append(
                "after %s, which depend%s on it" % (", ".join(sorted(after)), "s" if len(after) == 1 else "")
            )
        for p, reasons in deps[h["id"]].items():
            if names.get(p) and p in upd | reb and not is_own_host(h):
                why.extend(r for r in reasons if not r.startswith(SOFT))
        if h["id"] in by_hand:
            why.append(
                "this server runs on it: rebooting it stops OpsDesk itself, "
                "so reboot it by hand after this run"
            )
        return {
            "id": h["id"],
            "name": h["name"],
            "wave": "canary" if h.get("wave") == "canary" and not is_own_host(h) else "main",
            "update": h["id"] in upd,
            "reboot": h["id"] in reb and h["id"] not in by_hand,
            "why": why,
            "loses_mounts": loses,
            "stops_guests": sorted(guests),
        }

    picked = [entry(h) for h in ordered if h["id"] in upd | reb]
    canary = [e for e in picked if e["wave"] == "canary"]
    main = [e for e in picked if e["wave"] == "main"]
    waves = []
    if canary:
        waves.append({"name": "canary", "hosts": canary})
    if main:
        waves.append({"name": "main", "hosts": main})
    soak = soak_hours if canary and main else 0
    return {"error": "", "waves": waves, "soak_hours": soak, "by_hand": sorted(by_hand)}
