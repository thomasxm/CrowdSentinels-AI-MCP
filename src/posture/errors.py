"""Expected, user-facing posture errors. Messages name files and fields, never secret values."""

from __future__ import annotations

import string


class PostureError(Exception):
    """Base class: the CLI prints these and exits 2; MCP tools return them as tool errors."""


class ConfigError(PostureError, ValueError):
    """A configuration file is missing, unreadable or invalid."""


class InventoryError(PostureError, RuntimeError):
    """Inventory sources are missing, or `ansible-inventory` failed.

    `detail` holds tool output (e.g. ansible-inventory stderr). It can echo plugin configuration,
    so it is shown to the operator on the CLI and logged, but never returned to MCP clients.
    """

    def __init__(self, message: str, detail: str | None = None) -> None:
        super().__init__(message)
        self.detail = detail


class SelectorError(PostureError, ValueError):
    """A host selector is not one of the accepted forms."""


class ToolStoreError(PostureError, RuntimeError):
    """A pinned tool could not be installed, or failed verification."""


class ExecutorError(PostureError, RuntimeError):
    """A run could not be carried out. It is recorded in the ledger as `run_finished` with status error."""


class LedgerError(PostureError, RuntimeError):
    """The activity ledger is damaged; nothing more is appended until it is investigated."""

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.line = line


class HoldsError(PostureError, RuntimeError):
    """IR host holds could not be read safely. Host selection stops rather than ignore them."""


class FindingsError(PostureError, RuntimeError):
    """A findings batch is invalid or stale, or the findings store cannot be used."""


class StoreError(PostureError, RuntimeError):
    """Elasticsearch could not be reached or refused a request. Never carries a key or a body."""


_SAFE_KEY = frozenset(string.ascii_letters + string.digits + "_")


def _location(parts: tuple[object, ...]) -> str:
    """Field path of a validation error. Keys come from the input file, so anything that is not a
    plain short identifier is replaced: errors must not carry terminal escapes or injected text."""
    shown = [
        str(part)
        if isinstance(part, int) or (isinstance(part, str) and 0 < len(part) <= 40 and set(part) <= _SAFE_KEY)
        else "<key>"
        for part in parts
    ]
    return ".".join(shown)


def validation_problems(exc: Exception, *, limit: int = 10) -> str:
    """'field.path: message; ...' from a pydantic ValidationError, never echoing input values."""
    errors = exc.errors(include_url=False, include_input=False, include_context=False)  # type: ignore[attr-defined]
    return "; ".join(f"{_location(tuple(e['loc'])) or '(top level)'}: {e['msg']}" for e in errors[:limit])
