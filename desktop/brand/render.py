"""Fills the Windows resource and installer files from brand.json:
render.py <brand.json> <version> <icon> [stage]

Writes app.winres.json and app.manifest.generated into desktop/. With a stage folder it also writes
the installer's source, its licence text and its two pictures there. Prints the app's file name, the
service's and the installer's, one per line. Used by build.sh only."""

import json
import os
import re
import struct
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
GUID = re.compile(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}")
NAMES = (
    "name",
    "full_name",
    "publisher",
    "tray",
    "exe",
    "registry",
    "run_value",
    "shortcut",
    "service",
    "service_exe",
    "service_folder",
)
# One component each; the identifier follows from the upgrade code and this name.
COMPONENTS = (
    "app",
    "service",
    "driver",
    "licence",
    "driverlicence",
    "startup",
    "choices",
    "startmenu",
    "desktop",
)
SLATE = (0x33, 0x41, 0x55)
WHITE = (0xFF, 0xFF, 0xFF)


def fill(text: str, fields: dict) -> str:
    for mark, value in fields.items():
        text = text.replace(mark, value)
    return text


def guid(upgrade: str, name: str) -> str:
    return str(uuid.uuid5(uuid.UUID(upgrade), name)).upper()


def resources(brand: dict, version: str, numbers: tuple, icon: Path) -> dict:
    """The icon, manifest and version details inside the app, for go-winres."""
    number = ".".join([*numbers, "0"])
    return {
        "RT_GROUP_ICON": {"#1": {"0409": Path(os.path.relpath(icon, ROOT)).as_posix()}},
        "RT_MANIFEST": {"#1": {"0409": "app.manifest.generated"}},
        "RT_VERSION": {
            "#1": {
                "0409": {
                    "fixed": {"file_version": number, "product_version": number},
                    "info": {
                        "0409": {
                            "CompanyName": brand["publisher"],
                            "FileDescription": brand["full_name"] + " tray",
                            "FileVersion": version,
                            "InternalName": brand["tray"],
                            "OriginalFilename": brand["exe"],
                            "ProductName": brand["tray"],
                            "ProductVersion": version,
                        }
                    },
                }
            }
        },
    }


def rtf(text: str) -> str:
    out = []
    for c in text.replace("\r", ""):
        if c in "\\{}":
            out.append("\\" + c)
        elif c == "\n":
            out.append("\\par\n")
        elif ord(c) < 128:
            out.append(c)
        else:
            units = struct.unpack("<%dh" % (len(c.encode("utf-16-le")) // 2), c.encode("utf-16-le"))
            out.extend("\\u%d?" % u for u in units)
    return "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Tahoma;}}\\f0\\fs16\n" + "".join(out) + "}\n"


def bitmap(width: int, height: int, colour) -> bytes:
    """A plain 24-bit BMP; colour(x, y) counts from the top left."""
    pad = b"\0" * (-width * 3 % 4)
    rows = bytearray()
    for y in reversed(range(height)):
        for x in range(width):
            r, g, b = colour(x, y)
            rows += bytes((b, g, r))
        rows += pad
    head = struct.pack("<2sIHHI", b"BM", 54 + len(rows), 0, 0, 54)
    info = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(rows), 2835, 2835, 0, 0)
    return head + info + bytes(rows)


def banner(accent) -> bytes:
    # The dialogs write their titles on the left, so that part stays white.
    def colour(x, y):
        edge = x + y // 2
        if edge >= 450:
            return SLATE
        if edge >= 436:
            return accent
        return WHITE

    return bitmap(493, 58, colour)


def side(accent) -> bytes:
    # A slate panel with a blue edge and the icon's shield; the text is on the white to its right.
    def shield(x, y):
        if not -56 <= y <= 57:
            return False
        wide = min(48, (y + 56) * 48 / 18) if y <= -2 else 48 * (1 - ((y + 2) / 59) ** 2.1) ** 0.75
        return abs(x) <= wide

    def keyhole(x, y):
        return x * x + (y + 9) ** 2 <= 13**2 or -2 <= y <= 24 and abs(x) <= 6.6 + (y + 2) * 0.18

    def colour(x, y):
        if x >= 170:
            return WHITE
        if x >= 164:
            return accent
        # Four times four points in each pixel keep the edge smooth.
        points = [(x - 82 + a / 4, y - 120 + b / 4) for a in range(4) for b in range(4)]
        part = sum(shield(a, b) and not keyhole(a, b) for a, b in points) / 16
        if part:
            return tuple(round(s + (c - s) * part) for s, c in zip(SLATE, accent, strict=True))
        return SLATE

    return bitmap(493, 312, colour)


def main() -> None:
    brand = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    version, icon = sys.argv[2], Path(sys.argv[3]).resolve()
    stage = Path(sys.argv[4]).resolve() if len(sys.argv) > 4 else None
    for field in NAMES:
        if not PLAIN.fullmatch(brand.get(field, "")):
            raise SystemExit("brand.json: %r is missing or not usable" % field)
    upgrade = brand.get("upgrade_code", "")
    if not GUID.fullmatch(upgrade):
        raise SystemExit("brand.json: 'upgrade_code' is not an upper-case GUID")
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", brand.get("accent", "")):
        raise SystemExit("brand.json: 'accent' is not a #rrggbb colour")
    if '"' in str(icon) or not icon.is_file():
        raise SystemExit("no icon: %s" % icon)
    numbers = ("0", "0", "0")
    if version != "dev":
        m = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version)
        if not m:
            raise SystemExit("not a semantic version: " + version)
        numbers = m.groups()
        # Windows Installer's own limits.
        if int(numbers[0]) > 255 or int(numbers[1]) > 255 or int(numbers[2]) > 65535:
            raise SystemExit("too large for an installer: " + version)
    package = "%s-%s-x64.msi" % (brand["full_name"].replace(" ", "-"), version)
    fields = {
        "__VERSION__": version,
        "__ICON__": icon.as_posix(),
        "__PUBLISHER__": brand["publisher"],
        "__FULL__": brand["full_name"],
        "__TRAY__": brand["tray"],
        "__EXE__": brand["exe"],
        "__ID__": brand["name"].replace(" ", ""),
    }
    text = (ROOT / "OpsDeskTray.manifest").read_text(encoding="utf-8")
    (ROOT / "app.manifest.generated").write_text(fill(text, fields), encoding="utf-8")
    (ROOT / "app.winres.json").write_text(
        json.dumps(resources(brand, version, numbers, icon)), encoding="utf-8"
    )
    if stage:
        stage.mkdir(parents=True, exist_ok=True)
        product = version if version != "dev" else "0.0.1"
        fields.update(
            {
                "__VERSION__": product,
                "__PRODUCT__": guid(upgrade, product),
                "__UPGRADE__": upgrade,
                "__STAGE__": stage.as_posix(),
                "__SERVICE__": brand["service"],
                "__SERVICE_EXE__": brand["service_exe"],
                "__FOLDER__": brand["service_folder"],
                "__REGISTRY__": brand["registry"],
                "__RUN__": brand["run_value"],
                "__SHORTCUT__": brand["shortcut"],
            }
        )
        fields.update({"__G_%s__" % c.upper(): guid(upgrade, c) for c in COMPONENTS})
        source = fill((ROOT / "installer" / "app.wxs").read_text(encoding="utf-8"), fields)
        left = re.findall(r"__[A-Z][A-Z_]*__", source)
        if left:
            raise SystemExit("installer/app.wxs: not filled: %s" % ", ".join(sorted(set(left))))
        (stage / "app.wxs").write_text(source, encoding="utf-8")
        licence = (ROOT.parent / "LICENSE").read_text(encoding="utf-8")
        (stage / "LICENSE.txt").write_bytes(licence.replace("\n", "\r\n").encode("utf-8"))
        (stage / "License.rtf").write_text(rtf(licence), encoding="ascii")
        accent = tuple(bytes.fromhex(brand["accent"][1:]))
        (stage / "banner.bmp").write_bytes(banner(accent))
        (stage / "side.bmp").write_bytes(side(accent))
    print(brand["exe"], brand["service_exe"], package, sep="\n")


main()
