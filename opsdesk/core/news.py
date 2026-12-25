"""World news for the Overview, from the saved file and its background refresh."""

from dataclasses import dataclass
from typing import Any

from opsdesk.core.context import OpContext
from opsdesk.core.registry import operation


@dataclass(frozen=True)
class WorldNewsInput:
    pass


@dataclass(frozen=True)
class WorldNewsResult:
    items: list[dict[str, Any]]
    source: str
    updated: int
    error: str


@operation(
    "news.world",
    mode="read",
    summary="Read the latest world news headlines",
    input_type=WorldNewsInput,
    output_type=WorldNewsResult,
)
def world_news(ctx: OpContext, _inp: WorldNewsInput) -> WorldNewsResult:
    data = ctx.container.world_news.current()
    return WorldNewsResult(
        items=list(data["items"]),
        source=str(data["source"]),
        updated=int(data["updated"]),
        error=str(data["error"]),
    )
