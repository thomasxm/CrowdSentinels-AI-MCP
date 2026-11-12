"""Expected, user-facing posture errors. Messages name files and fields, never secret values."""

from __future__ import annotations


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
