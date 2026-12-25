#!/usr/bin/env python3
"""Build the colour-scheme CSS and small data blocks from frontend/src/schemes.json.

Stdlib only.  Run without arguments to write the files, ``--check`` to fail when one is
out of date, or ``--report`` to print the measured contrasts.
"""

import argparse
import colorsys
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "frontend" / "src" / "schemes.json"
DEFAULT = "warm"
COLOUR_KEYS = (
    "background",
    "surface",
    "raised",
    "line",
    "text",
    "soft",
    "accent",
    "button",
    "button_text",
    "good",
    "warning",
    "bad",
)
HEX = re.compile(r"^#[0-9a-f]{6}$")
MARK_BEGIN = "/* schemes:start */"
MARK_END = "/* schemes:end */"


def load():
    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    schemes = data.get("schemes")
    if not isinstance(schemes, list) or len(schemes) != 10:
        raise ValueError("schemes.json must hold exactly ten schemes")
    if data.get("default") != DEFAULT:
        raise ValueError("the default scheme must be %r" % DEFAULT)
    ids = set()
    for scheme in schemes:
        sid = scheme.get("id")
        name = scheme.get("name")
        colours = scheme.get("colours")
        if not isinstance(sid, str) or not re.fullmatch(r"[a-z]+", sid) or sid in ids:
            raise ValueError("bad or duplicate scheme id: %r" % sid)
        if not isinstance(name, str) or not name.strip():
            raise ValueError("%s has no name" % sid)
        if not isinstance(colours, dict) or set(colours) != set(COLOUR_KEYS):
            raise ValueError("%s must have exactly the short colour list" % sid)
        for key, value in colours.items():
            if not isinstance(value, str) or not HEX.match(value):
                raise ValueError("%s.%s is not a #rrggbb colour: %r" % (sid, key, value))
        ids.add(sid)
    if DEFAULT not in ids:
        raise ValueError("the default scheme is not in the list")
    return data["schemes"]


def rgb(value):
    value = value.lstrip("#")
    return tuple(int(value[i : i + 2], 16) for i in (0, 2, 4))


def hex_of(channels):
    return "#%02x%02x%02x" % tuple(max(0, min(255, round(c))) for c in channels)


def mix(a, b, t):
    ca, cb = rgb(a), rgb(b)
    return hex_of(tuple(ca[i] * (1 - t) + cb[i] * t for i in range(3)))


def linear(channel):
    c = channel / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def luminance(value):
    r, g, b = rgb(value)
    return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)


def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def hue(value):
    r, g, b = rgb(value)
    h, s, v = colorsys.rgb_to_hsv(r / 255.0, g / 255.0, b / 255.0)
    return h * 360.0, s, v


def validate(schemes):
    problems = []
    for index, scheme in enumerate(schemes, 1):
        sid, c = scheme["id"], scheme["colours"]
        for key in ("background", "surface"):
            ratio = contrast(c["text"], c[key])
            if ratio < 7:
                problems.append("%s: text on %s is %.2f:1 (needs 7:1)" % (sid, key, ratio))
            if index >= 3 and sid != "ink" and ratio > 14:
                problems.append("%s: text on %s is %.2f:1 (above 14:1)" % (sid, key, ratio))
        for key in ("background", "surface"):
            ratio = contrast(c["soft"], c[key])
            if ratio < 4.5:
                problems.append("%s: soft text on %s is %.2f:1 (needs 4.5:1)" % (sid, key, ratio))
        ratio = contrast(c["button_text"], c["button"])
        if ratio < 4.5:
            problems.append("%s: button text is %.2f:1 (needs 4.5:1)" % (sid, ratio))
        for key in ("good", "warning", "bad"):
            ratio = contrast(c[key], c["background"])
            if ratio < 4.5:
                problems.append("%s: %s on background is %.2f:1 (needs 4.5:1)" % (sid, key, ratio))
            ratio_s = contrast(c[key], c["surface"])
            if ratio_s < 4.5:
                problems.append("%s: %s on surface is %.2f:1 (needs 4.5:1)" % (sid, key, ratio_s))
        for key, low, high in (("good", 85, 175), ("warning", 25, 65)):
            h, s, _ = hue(c[key])
            if not (low <= h <= high and s >= 0.2):
                kind = "green" if key == "good" else "amber"
                problems.append("%s: %s is not a recognisable %s (hue %.0f)" % (sid, key, kind, h))
        h, s, _ = hue(c["bad"])
        if not ((h <= 20 or h >= 340) and s >= 0.25):
            problems.append("%s: bad is not a recognisable red (hue %.0f)" % (sid, h))
    if problems:
        raise ValueError("\n".join(problems))


def variables(scheme, target):
    c = scheme["colours"]
    lift_colour = mix(c["raised"], c["accent"], 0.11)
    v = {}
    v["bg"] = c["background"]
    v["bg2"] = mix(c["background"], "#000000", 0.40)
    v["top"] = mix(c["background"], c["raised"], 0.27)
    v["surface"] = c["surface"]
    v["panel"] = mix(c["surface"], c["background"], 0.35)
    v["sunk"] = mix(c["surface"], c["background"], 0.55)
    v["hover"] = mix(c["surface"], c["accent"], 0.07)
    v["line"] = c["line"]
    v["line-strong"] = mix(c["line"], c["soft"], 0.55)
    v["edge"] = mix(c["line"], c["soft"], 0.34)
    v["track"] = mix(c["background"], "#000000", 0.10)
    v["soft"] = c["soft"]
    v["ink"] = c["text"]
    v["text"] = c["text"]
    v["back"] = c["background"]
    v["page"] = v["sunk"]
    v["card"] = c["raised"]
    v["face"] = c["raised"]
    v["face2"] = v["panel"]
    v["tile1"] = c["line"]
    v["tile2"] = mix(c["raised"], c["line"], 0.20)
    v["floor"] = v["tile2"]
    v["grid"] = mix(c["line"], c["accent"], 0.04)
    v["side"] = mix(c["background"], "#000000", 0.15)
    v["side3"] = v["side"]
    v["hi"] = mix(c["line"], c["soft"], 0.21)
    v["hi3"] = v["hi"]
    v["cast"] = "rgb(0 0 0 / 0.55)"
    v["cast3"] = "rgb(0 0 0 / 0.55)"
    v["well3"] = c["background"]
    v["wire"] = c["accent"]
    v["fill"] = c["accent"]
    v["tower"] = mix(c["line"], c["soft"], 0.27)
    v["tower-hub"] = mix(c["accent"], c["background"], 0.30)
    v["tower-off"] = mix(c["raised"], c["accent"], 0.02)
    v["thing"] = mix(c["soft"], c["line"], 0.50)
    v["glass"] = c["background"]
    v["rail"] = v["edge"]
    v["field"] = c["background"]
    v["accent"] = c["accent"]
    v["accent-text"] = mix(c["accent"], c["button"], 0.50)
    v["accent-bg"] = mix(c["surface"], c["accent"], 0.12)
    v["on-accent"] = c["button_text"]
    v["accent-ink"] = c["button_text"]
    v["on"] = v["accent-text"]
    v["idle"] = mix(c["soft"], c["line"], 0.20)
    v["btn"] = c["accent"]
    v["meter"] = "var(--fill)"
    v["bar"] = c["surface"]
    v["wait"] = "var(--warn)"
    v["good"] = c["good"]
    v["ok"] = c["good"]
    v["warn"] = c["warning"]
    v["bad"] = c["bad"]
    v["warnbg"] = mix(c["background"], c["warning"], 0.14)
    v["badbg"] = mix(c["background"], c["bad"], 0.15)
    v["okbg"] = mix(c["background"], c["good"], 0.15)
    v["warn-panel"] = "color-mix(in srgb, var(--warn) 10%, transparent)"
    v["bad-panel"] = "color-mix(in srgb, var(--bad) 10%, transparent)"
    v["ok-panel"] = "color-mix(in srgb, var(--ok) 10%, transparent)"
    v["k1"] = mix(c["surface"], c["accent"], 0.05)
    v["k2"] = mix(v["k1"], c["accent"], 0.02)
    v["k-side"] = mix(c["background"], "#000000", 0.25)
    v["k-hi"] = mix(v["k1"], c["soft"], 0.35)
    v["k-line"] = c["line"]
    v["k-well"] = v["track"]
    v["k-cast"] = "rgb(0 0 0 / 0.55)"
    v["g1"] = c["button"]
    v["g2"] = mix(c["accent"], c["line"], 0.09)
    v["g-side"] = mix(c["button"], c["line"], 0.55)
    v["g-hi"] = mix(c["button"], "#ffffff", 0.60)
    v["g-ink"] = c["button_text"]
    v["r1"] = mix(c["bad"], "#ffffff", 0.15)
    v["r2"] = mix(c["bad"], c["line"], 0.10)
    v["r-side"] = mix(c["bad"], c["background"], 0.45)
    v["r-hi"] = mix(c["bad"], "#ffffff", 0.55)
    v["r-ink"] = mix(c["background"], "#000000", 0.30)
    v["primary"] = c["button"]
    v["primary-hover"] = v["g2"]
    v["on-primary"] = c["button_text"]
    v["surface-2"] = v["panel"]
    v["ink-2"] = mix(c["text"], c["soft"], 0.35)
    v["ink-3"] = c["soft"]
    v["link"] = c["accent"]
    v["shadow"] = "none"
    if target in ("website", "site", "desktop-web", "start"):
        v["lift"] = "0 12px 32px var(--cast3)"
    else:
        v["lift"] = lift_colour
    if target in ("website", "desktop-web"):
        act_hover = mix(v["k1"], c["accent"], 0.12)
    elif target == "site":
        act_hover = mix(c["raised"], c["text"], 0.12)
    elif target == "window":
        act_hover = mix(c["raised"], c["text"], 0.10)
    else:
        act_hover = mix(lift_colour, c["text"], 0.12)
    v["act-hover"] = act_hover
    v["act-down"] = mix(act_hover, "#000000", 0.12)
    return v


def css_block(selector, values, indent=""):
    lines = [indent + selector + " {"]
    for key, value in values.items():
        lines.append(indent + "  --%s: %s;" % (key, value))
    lines.append(indent + "}")
    return "\n".join(lines)


def preview_block(scheme):
    c = scheme["colours"]
    vals = {
        "pv-bg": c["background"],
        "pv-surface": c["surface"],
        "pv-line": c["line"],
        "pv-text": c["text"],
        "pv-soft": c["soft"],
        "pv-accent": c["accent"],
        "pv-button": c["button"],
        "pv-button-text": c["button_text"],
    }
    return css_block('.scheme-pv[data-scheme="%s"]' % scheme["id"], vals)


def scheme_css(
    schemes, target, default_selector=":root", scheme_selector='html[data-scheme="%s"]', include_preview=False
):
    default = next(s for s in schemes if s["id"] == DEFAULT)
    out = [css_block(default_selector, variables(default, target))]
    for scheme in schemes:
        out.append(css_block(scheme_selector % scheme["id"], variables(scheme, target)))
    if include_preview:
        for scheme in schemes:
            out.append(preview_block(scheme))
    return "\n\n".join(out) + "\n"


HEADER = "/* Generated by packaging/make-schemes.py from frontend/src/schemes.json. Do not edit by hand. */\n"


def website_css(schemes):
    return HEADER + scheme_css(schemes, "website", include_preview=True)


def desktop_css(schemes):
    default = next(s for s in schemes if s["id"] == DEFAULT)
    parts = [HEADER]
    parts.append("/* The full Windows app: its own screens and the shared pages inside .web. */\n")
    parts.append(css_block(":root:root", variables(default, "desktop")))
    parts.append(css_block(".web.web.web.web.web.web.web", variables(default, "desktop-web")))
    for scheme in schemes:
        root_selector = 'html[data-scheme="%s"]:root:root' % scheme["id"]
        web_selector = 'html[data-scheme="%s"] .web.web.web.web.web.web.web' % scheme["id"]
        parts.append(css_block(root_selector, variables(scheme, "desktop")))
        parts.append(css_block(web_selector, variables(scheme, "desktop-web")))
    for scheme in schemes:
        parts.append(preview_block(scheme))
    parts.append("html body { background: linear-gradient(var(--top), var(--bg2)); }\n")
    return "\n\n".join(parts)


def site_css_block(schemes):
    return scheme_css(schemes, "site", include_preview=False)


def window_css_block(schemes):
    return scheme_css(schemes, "window", include_preview=False)


def start_css_block(schemes):
    return scheme_css(schemes, "start", include_preview=False)


def py_module(schemes):
    lines = [
        '"""Colour schemes, generated from frontend/src/schemes.json. Do not edit by hand."""',
        "",
        "from typing import Any",
        "",
        "DEFAULT_SCHEME = %s" % json.dumps(DEFAULT),
        "SCHEMES: dict[str, dict[str, Any]] = {",
    ]
    for scheme in schemes:
        lines.append("    %s: {" % json.dumps(scheme["id"]))
        lines.append('        "name": %s,' % json.dumps(scheme["name"]))
        lines.append('        "colours": {')
        for key in COLOUR_KEYS:
            lines.append("            %s: %s," % (json.dumps(key), json.dumps(scheme["colours"][key])))
        lines.append("        },")
        lines.append("    },")
    lines += [
        "}",
        "SCHEME_IDS: tuple[str, ...] = tuple(SCHEMES)",
        "",
        "",
        "def normalize_scheme(value: Any) -> str:",
        '    """A known scheme id, or the default (warm) for a missing or unknown one."""',
        "    return value if isinstance(value, str) and value in SCHEMES else DEFAULT_SCHEME",
        "",
        "",
        "def theme_color(value: Any = None) -> str:",
        '    """The browser colour (background) of a scheme id."""',
        '    return SCHEMES[normalize_scheme(value)]["colours"]["background"]',
        "",
    ]
    return "\n".join(lines)


def scheme_js(schemes):
    colours = {s["id"]: s["colours"]["background"] for s in schemes}
    return (
        "/* Generated by packaging/make-schemes.py from frontend/src/schemes.json. Do not edit by hand. */\n"
        "(function () {\n"
        '  "use strict";\n'
        '  var KEY = "opsdesk.scheme";\n'
        "  var colours = %s;\n"
        "  var root = document.documentElement;\n"
        '  var stored = "";\n'
        '  try { stored = localStorage.getItem(KEY) || ""; } catch (e) {}\n'
        '  var chosen = root.getAttribute("data-scheme") || stored;\n'
        "  if (!Object.prototype.hasOwnProperty.call(colours, chosen)) chosen = %s;\n"
        '  root.setAttribute("data-scheme", chosen);\n'
        "  try { if (stored !== chosen) localStorage.setItem(KEY, chosen); } catch (e) {}\n"
        "  var meta = document.querySelector('meta[name=\"theme-color\"]');\n"
        '  if (meta) meta.setAttribute("content", colours[chosen]);\n'
        "})();\n"
    ) % (json.dumps(colours, indent=2).replace("\n", "\n  "), json.dumps(DEFAULT))


def app_js_block(schemes):
    rows = ["var SCHEMES = ["]
    for scheme in schemes:
        rows.append("  { id: %s, name: %s }," % (json.dumps(scheme["id"]), json.dumps(scheme["name"])))
    rows.append("];")
    return "\n".join(rows)


def colorref(value):
    r, g, b = rgb(value)
    return "0x%06X" % (r | (g << 8) | (b << 16))


def go_module(schemes):
    ids = ", ".join("%r: true" % s["id"] for s in schemes).replace("'", '"')
    pages = []
    for scheme in schemes:
        v = variables(scheme, "window")
        pages.append('"%s": "%s"' % (scheme["id"], v["page"].lstrip("#").upper()))
    native = []
    key_width = max(len('"%s"' % scheme["id"]) for scheme in schemes)
    for scheme in schemes:
        c, v = scheme["colours"], variables(scheme, "window")
        fields = []
        for name, value in (
            ("Page", v["page"]),
            ("Back", v["back"]),
            ("Raised", c["raised"]),
            ("Line", c["line"]),
            ("Text", c["text"]),
            ("Soft", c["soft"]),
            ("Primary", v["primary"]),
            ("OnPrimary", v["on-primary"]),
            ("Good", c["good"]),
            ("Bad", c["bad"]),
        ):
            fields.append("%s: %s" % (name, colorref(value)))
        key = '"%s"' % scheme["id"]
        pad = " " * (1 + key_width - len(key))
        native.append("\t%s:%s{%s}," % (key, pad, ", ".join(fields)))
    lines = [
        "// Code generated by packaging/make-schemes.py from frontend/src/schemes.json. DO NOT EDIT.",
        "",
        "package window",
        "",
        'const defaultScheme = "%s"' % DEFAULT,
        "",
        "var schemeIDs = map[string]bool{%s}" % ids,
        "",
        "var schemePages = map[string]string{%s}" % ", ".join(pages),
        "",
        "// SchemeColours are the native window colours (COLORREF) of one scheme.",
        "type SchemeColours struct {",
        "\tPage, Back, Raised, Line, Text, Soft, Primary, OnPrimary, Good, Bad uint32",
        "}",
        "",
        "var schemeColours = map[string]SchemeColours{",
    ]
    lines.extend(native)
    lines += [
        "}",
        "",
        "// KnownScheme reports whether id is one of the ten schemes.",
        "func KnownScheme(id string) bool {",
        "\treturn schemeIDs[id]",
        "}",
        "",
        "// NormalizeScheme turns a missing or unknown id into warm.",
        "func NormalizeScheme(id string) string {",
        "\tif KnownScheme(id) {",
        "\t\treturn id",
        "\t}",
        "\treturn defaultScheme",
        "}",
        "",
        "// WindowBackground is the page colour as AARRGGBB for the window's first paint.",
        "func WindowBackground(id string) string {",
        '\treturn "FF" + schemePages[NormalizeScheme(id)]',
        "}",
        "",
        "// Colours returns the native window colours for a scheme id.",
        "func Colours(id string) SchemeColours {",
        "\treturn schemeColours[NormalizeScheme(id)]",
        "}",
        "",
    ]
    return "\n".join(lines)


def replace_marked(current, block):
    start = current.find(MARK_BEGIN)
    end = current.find(MARK_END)
    if start < 0 or end < start:
        raise ValueError("missing %s / %s markers" % (MARK_BEGIN, MARK_END))
    return "%s%s\n%s%s%s" % (current[:start], MARK_BEGIN, block.rstrip("\n"), "\n", current[end:])


def targets(schemes):
    return {
        ROOT / "frontend/src/schemes.css": website_css(schemes),
        ROOT / "frontend/desktop/colours.css": desktop_css(schemes),
        ROOT / "opsdesk/schemes.py": py_module(schemes),
        ROOT / "static/scheme.js": scheme_js(schemes),
        ROOT / "frontend/desktop/public/scheme.js": scheme_js(schemes),
        ROOT / "desktop/internal/window/schemes.go": go_module(schemes),
    }


def marked_targets(schemes):
    return {
        ROOT / "static/site.css": site_css_block(schemes),
        ROOT / "desktop/internal/window/app.css": window_css_block(schemes),
        ROOT / "desktop/internal/window/app.js": app_js_block(schemes),
        ROOT / "desktop/internal/desk/start/start.css": start_css_block(schemes),
    }


def expected_contents(schemes):
    out = dict(targets(schemes))
    for path, block in marked_targets(schemes).items():
        current = path.read_text(encoding="utf-8")
        out[path] = replace_marked(current, block)
    return out


def report(schemes):
    for index, scheme in enumerate(schemes, 1):
        c = scheme["colours"]
        print("%d. %s (%s)" % (index, scheme["name"], scheme["id"]))
        for key in COLOUR_KEYS:
            print("   %-12s %s" % (key, c[key]))
        pairs = [
            ("text on background", contrast(c["text"], c["background"])),
            ("text on surface", contrast(c["text"], c["surface"])),
            ("soft on background", contrast(c["soft"], c["background"])),
            ("soft on surface", contrast(c["soft"], c["surface"])),
            ("button text on button", contrast(c["button_text"], c["button"])),
            ("good on background", contrast(c["good"], c["background"])),
            ("warning on background", contrast(c["warning"], c["background"])),
            ("bad on background", contrast(c["bad"], c["background"])),
        ]
        print("   contrasts: " + ", ".join("%s %.2f:1" % item for item in pairs))
    print()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if any generated file is out of date")
    parser.add_argument("--report", action="store_true", help="print colours and measured contrasts")
    args = parser.parse_args(argv)
    try:
        schemes = load()
        validate(schemes)
        expected = expected_contents(schemes)
    except (OSError, ValueError) as e:
        print("make-schemes: %s" % e, file=sys.stderr)
        return 1
    if args.report:
        report(schemes)
    changed = []
    for path, data in expected.items():
        try:
            current = path.read_text(encoding="utf-8")
        except OSError:
            current = None
        if current != data:
            changed.append(path)
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(data, encoding="utf-8")
    if args.check and changed:
        for path in changed:
            message = "%s is out of date; run packaging/make-schemes.py" % path.relative_to(ROOT)
            print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
