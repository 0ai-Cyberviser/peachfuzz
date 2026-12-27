"""Fuzz targets registry.

`src/peachfuzz_ai/targets/` shadows `src/peachfuzz_ai/targets.py`, so this
package re-exports the original target implementations and adds json_loose.
"""
from __future__ import annotations

import importlib.util
from collections.abc import Callable
from pathlib import Path

from .json_loose import json_loose_target

_MODULE_PATH = Path(__file__).resolve().parent.parent / "targets.py"
_SPEC = importlib.util.spec_from_file_location("peachfuzz_ai._targets_module", _MODULE_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"Unable to load fuzz targets from {_MODULE_PATH}")
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)

bytes_target = _MODULE.bytes_target
findings_target = _MODULE.findings_target
graphql_target = _MODULE.graphql_target
json_api_target = _MODULE.json_api_target
openapi_target = _MODULE.openapi_target
webhook_target = _MODULE.webhook_target

_TARGETS: dict[str, Callable[[bytes], None]] = dict(_MODULE._TARGETS)
_TARGETS["json_loose"] = json_loose_target


def get_target(name: str) -> Callable[[bytes], None]:
    """Return a target callable by name."""
    try:
        return _TARGETS[name]
    except KeyError as exc:
        raise ValueError(f"Unknown fuzz target: {name}") from exc


def target_names() -> list[str]:
    return sorted(_TARGETS)


__all__ = [
    "bytes_target",
    "findings_target",
    "get_target",
    "graphql_target",
    "json_api_target",
    "json_loose_target",
    "openapi_target",
    "target_names",
    "webhook_target",
]
