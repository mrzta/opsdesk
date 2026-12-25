"""Colour schemes, generated from frontend/src/schemes.json. Do not edit by hand."""

from typing import Any

DEFAULT_SCHEME = "warm"
SCHEMES: dict[str, dict[str, Any]] = {
    "slate": {
        "name": "Slate",
        "colours": {
            "background": "#0a0e16",
            "surface": "#1c2637",
            "raised": "#212c3f",
            "line": "#2a374d",
            "text": "#eef1f6",
            "soft": "#a9b4c6",
            "accent": "#adc0ea",
            "button": "#a9c4f7",
            "button_text": "#0b1220",
            "good": "#34d399",
            "warning": "#fbbf24",
            "bad": "#fb7185",
        },
    },
    "warm": {
        "name": "Warm",
        "colours": {
            "background": "#14110e",
            "surface": "#26201b",
            "raised": "#2a241e",
            "line": "#3a3128",
            "text": "#f4ece2",
            "soft": "#bfb1a0",
            "accent": "#e6d3b3",
            "button": "#f4e6cc",
            "button_text": "#21180c",
            "good": "#63cfae",
            "warning": "#f3bf5b",
            "bad": "#ff8264",
        },
    },
    "soft": {
        "name": "Soft",
        "colours": {
            "background": "#1e1c1a",
            "surface": "#292623",
            "raised": "#33302b",
            "line": "#3d3934",
            "text": "#d6d0c7",
            "soft": "#b0aaa0",
            "accent": "#cdbb9b",
            "button": "#d6c7aa",
            "button_text": "#221b12",
            "good": "#84b59a",
            "warning": "#d4b26a",
            "bad": "#dc8d7f",
        },
    },
    "grey": {
        "name": "Graphite",
        "colours": {
            "background": "#1d1e1e",
            "surface": "#282a29",
            "raised": "#323534",
            "line": "#3c403e",
            "text": "#d0d3d1",
            "soft": "#a3a8a5",
            "accent": "#a3c2b2",
            "button": "#b7d2c5",
            "button_text": "#16211c",
            "good": "#72b795",
            "warning": "#d1b36f",
            "bad": "#dd8b82",
        },
    },
    "forest": {
        "name": "Forest",
        "colours": {
            "background": "#0f1a15",
            "surface": "#182820",
            "raised": "#1f3329",
            "line": "#294234",
            "text": "#d5e2da",
            "soft": "#9bb3a6",
            "accent": "#8fc7a8",
            "button": "#a7d8ba",
            "button_text": "#102016",
            "good": "#72d39f",
            "warning": "#e0b568",
            "bad": "#f08d7e",
        },
    },
    "ocean": {
        "name": "Ocean",
        "colours": {
            "background": "#0c1720",
            "surface": "#132433",
            "raised": "#1a3043",
            "line": "#234058",
            "text": "#d3e2ee",
            "soft": "#98b3c8",
            "accent": "#7fb8d6",
            "button": "#9ed0e8",
            "button_text": "#0c1c28",
            "good": "#6fc9a8",
            "warning": "#e0b76c",
            "bad": "#ef8d86",
        },
    },
    "plum": {
        "name": "Plum",
        "colours": {
            "background": "#1a1220",
            "surface": "#261b30",
            "raised": "#31233e",
            "line": "#413052",
            "text": "#e2d5ec",
            "soft": "#b3a1c2",
            "accent": "#c39bd8",
            "button": "#d6b3e8",
            "button_text": "#23122d",
            "good": "#77c6a0",
            "warning": "#ddb36f",
            "bad": "#ee8b8f",
        },
    },
    "sand": {
        "name": "Sand",
        "colours": {
            "background": "#1e1a14",
            "surface": "#2a251c",
            "raised": "#352f23",
            "line": "#453d2e",
            "text": "#e4dccb",
            "soft": "#b5ab97",
            "accent": "#d3b57a",
            "button": "#e3c98f",
            "button_text": "#261d0d",
            "good": "#7fc19a",
            "warning": "#e6b766",
            "bad": "#e98d7c",
        },
    },
    "ink": {
        "name": "Ink",
        "colours": {
            "background": "#08090a",
            "surface": "#121416",
            "raised": "#191c1f",
            "line": "#252a2e",
            "text": "#f2f4f5",
            "soft": "#aeb6bc",
            "accent": "#7fa6e0",
            "button": "#a8c4f0",
            "button_text": "#081018",
            "good": "#4fd3a1",
            "warning": "#f0c060",
            "bad": "#ff8a8a",
        },
    },
    "rose": {
        "name": "Rose",
        "colours": {
            "background": "#1e1418",
            "surface": "#2a1c22",
            "raised": "#34232b",
            "line": "#45303a",
            "text": "#ecd9df",
            "soft": "#bfa4ae",
            "accent": "#d39ab3",
            "button": "#e6b3c7",
            "button_text": "#28121c",
            "good": "#78c29f",
            "warning": "#dfb56f",
            "bad": "#ff8b7a",
        },
    },
}
SCHEME_IDS: tuple[str, ...] = tuple(SCHEMES)


def normalize_scheme(value: Any) -> str:
    """A known scheme id, or the default (warm) for a missing or unknown one."""
    return value if isinstance(value, str) and value in SCHEMES else DEFAULT_SCHEME


def theme_color(value: Any = None) -> str:
    """The browser colour (background) of a scheme id."""
    return SCHEMES[normalize_scheme(value)]["colours"]["background"]
