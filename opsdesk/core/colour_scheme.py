"""Colour scheme preference (Flask-free): the signed-in person's choice, one of the ten known ids."""

from dataclasses import dataclass

from opsdesk.core.context import OpContext
from opsdesk.core.errors import CoreError
from opsdesk.core.registry import operation
from opsdesk.schemes import SCHEME_IDS, normalize_scheme


@dataclass(frozen=True)
class SchemeInput:
    pass


@dataclass(frozen=True)
class SchemeResult:
    scheme: str


@dataclass(frozen=True)
class SetSchemeInput:
    scheme: str


@dataclass(frozen=True)
class SetSchemeResult:
    scheme: str


@operation(
    "settings.scheme",
    mode="read",
    summary="The signed-in person's colour scheme id (warm when none has been chosen).",
    input_type=SchemeInput,
    output_type=SchemeResult,
)
def settings_scheme(ctx: OpContext, _inp: SchemeInput) -> SchemeResult:
    return SchemeResult(scheme=normalize_scheme(ctx.container.accounts.scheme()))


@operation(
    "settings.set_scheme",
    mode="write",
    summary="Save the signed-in person's colour scheme, accepting only a known scheme id.",
    input_type=SetSchemeInput,
    output_type=SetSchemeResult,
    errors=("invalid_scheme",),
)
def settings_set_scheme(ctx: OpContext, inp: SetSchemeInput) -> SetSchemeResult:
    if inp.scheme not in SCHEME_IDS:
        raise CoreError("invalid_scheme", "That colour scheme is not known.", status=400)
    ctx.container.accounts.set_scheme(inp.scheme)
    ctx.log_action("colour_scheme", name=inp.scheme)
    return SetSchemeResult(scheme=inp.scheme)
