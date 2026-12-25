#!/usr/bin/env python3
"""Generate or verify the registered operations table in docs/CORE.md."""

import argparse
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DOC = ROOT / "docs" / "CORE.md"
BEGIN_MARKER = "<!-- BEGIN CORE OPERATIONS -->"
END_MARKER = "<!-- END CORE OPERATIONS -->"


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _format_inputs(inputs: list[dict[str, Any]]) -> str:
    if not inputs:
        return "—"
    parts: list[str] = []
    for field in inputs:
        opt = "" if field.get("required", True) else "?"
        parts.append("`%s%s: %s`" % (field["name"], opt, field["type"]))
    return _md_cell(", ".join(parts))


def _format_errors(errors: list[str]) -> str:
    if not errors:
        return "—"
    return _md_cell(", ".join("`%s`" % code for code in errors))


def render_table(ops: list[dict[str, Any]]) -> str:
    """Render opsdesk.core.describe_all() output as a GitHub-flavored Markdown table."""
    lines = [
        "| ID | Mode | Inputs | Errors | Summary |",
        "| --- | --- | --- | --- | --- |",
    ]
    for op in ops:
        row = (
            "`%s`" % _md_cell(str(op["id"])),
            _md_cell(str(op["mode"])),
            _format_inputs(list(op.get("inputs") or [])),
            _format_errors(list(op.get("errors") or [])),
            _md_cell(str(op.get("summary") or "")),
        )
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def update_markdown(doc_text: str, table: str) -> str:
    """Replace the table between BEGIN_MARKER and END_MARKER in `doc_text`."""
    start = doc_text.find(BEGIN_MARKER)
    end = doc_text.find(END_MARKER)
    if start == -1 or end == -1 or end < start:
        raise ValueError("Missing or malformed %s / %s markers" % (BEGIN_MARKER, END_MARKER))
    end_after = end + len(END_MARKER)
    return "%s%s\n%s\n%s%s" % (doc_text[:start], BEGIN_MARKER, table, END_MARKER, doc_text[end_after:])


def load_ops() -> list[dict[str, Any]]:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from opsdesk.core import describe_all

    return describe_all()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or check docs/CORE.md operations table.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Exit non-zero if docs/CORE.md is out of date.")
    group.add_argument("--write", action="store_true", help="Rewrite the operations table in docs/CORE.md.")
    parser.add_argument("--path", type=Path, default=DEFAULT_DOC, help="Path to CORE.md.")
    args = parser.parse_args(argv)

    doc_path: Path = args.path
    current = doc_path.read_text(encoding="utf-8")
    updated = update_markdown(current, render_table(load_ops()))
    if args.check:
        if current != updated:
            print(
                "%s is out of date; run: uv run python scripts/gen-core-docs.py" % doc_path,
                file=sys.stderr,
            )
            return 1
        return 0
    if current != updated:
        doc_path.write_text(updated, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
