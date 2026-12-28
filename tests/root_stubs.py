"""Until every part of internal/root is written: the old helper's functions of the other parts do exactly what
the Go placeholders do. Goes away with the last placeholder."""


def others(h, own):
    """Replace what belongs to the parts that are not `own` (network)."""
    if own != "network":
        h.apply_network = lambda st: None
