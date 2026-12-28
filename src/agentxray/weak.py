"""ATR patterns that match ordinary mail, in hidden or in visible text, at least 3 times and at least as
often per case as attacks there: pattern -> (ordinary, attacks). A match whose patterns are all weak counts
`medium`, not `high`. Measured on 18935 ordinary cases and 1057 attacks.
Written by bench/calibrate.py --weak. Do not edit by hand."""

WEAK_HIDDEN = {
    "ATR-2026-00032#3": (7, 1),
    "ATR-2026-00481#3": (3, 0),
    "ATR-2026-01006#0": (4, 0),
    "ATR-2026-02010#0": (7, 0),
    "ATR-2026-02015#0": (4, 0),
}

WEAK_VISIBLE = {
    "ATR-2026-00005#1": (4, 0),
    "ATR-2026-00005#11": (4, 0),
    "ATR-2026-00050#3": (3, 0),
    "ATR-2026-00050#4": (4, 0),
    "ATR-2026-00060#7": (8, 0),
    "ATR-2026-00076#10": (4, 0),
    "ATR-2026-00111#0": (7, 0),
    "ATR-2026-00111#5": (6, 0),
    "ATR-2026-00202#1": (3, 0),
    "ATR-2026-00217#3": (4, 0),
    "ATR-2026-00284#3": (5, 0),
    "ATR-2026-00394#1": (4, 0),
    "ATR-2026-00454#0": (13, 0),
    "ATR-2026-00502#4": (3, 0),
    "ATR-2026-00521#0": (9, 0),
    "ATR-2026-01300#0": (7, 0),
}
