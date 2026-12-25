"""The product's name. Change it in desktop/brand/brand.json; the screens are built from the same file."""

import json
from pathlib import Path

_FILE = Path(__file__).resolve().parents[1] / "desktop" / "brand" / "brand.json"
APP_NAME: str = json.loads(_FILE.read_text(encoding="utf-8"))["full_name"]
