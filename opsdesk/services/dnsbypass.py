"""DNS labels for the Overview device table and the client page.

Pure functions of one client's entry in the helper's `dns-bypass-status` facts (its
config's DNS line against this server's DNS) and its tunnel metadata. No Flask, no I/O."""


def classify_dns(entry, meta=None):
    """`entry`: {dns: [...], full_tunnel, via_server} for the client (or {}). `meta`: the
    clientmeta entry (carries tunnel). Returns the label fields the templates show."""
    entry = entry or {}
    meta = meta or {}
    if meta.get("tunnel") == "split" or entry.get("full_tunnel") is False:
        # A LAN-only (split tunnel) device, typically a server: only VPN/LAN traffic uses the
        # tunnel and it keeps its own resolver on purpose. Nothing is leaking.
        key, label = "own", "own DNS"
    elif entry.get("via_server"):
        key, label = "via", "this server"
    elif entry.get("dns"):
        key, label = "other", "other DNS"
    else:
        key, label = "unknown", "—"
    return {"dns_state": key, "dns_label": label, "dns_config": list(entry.get("dns") or [])}


def by_name(bypass):
    """{client name: entry} from the helper's dns-bypass-status answer."""
    return {c.get("name"): c for c in (bypass or {}).get("clients") or [] if isinstance(c, dict)}
