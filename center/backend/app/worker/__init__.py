"""Worker entrypoints for background-capable jobs."""

from collections.abc import Callable
from functools import wraps
from typing import ParamSpec

_Params = ParamSpec("_Params")


def queue_handler(handler: Callable[_Params, object]) -> Callable[_Params, None]:
    """Preserve the actor name and exceptions. Durable results stay in the database."""
    @wraps(handler)
    def consume(*args: _Params.args, **kwargs: _Params.kwargs) -> None:
        handler(*args, **kwargs)

    return consume

