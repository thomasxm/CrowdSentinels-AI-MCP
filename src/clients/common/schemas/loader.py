"""Data-driven schema loading.

A new log-source feed should be a new *file*, not new Python code. This module
registers :class:`LogSourceSchema` definitions from JSON (and YAML, when PyYAML
is available) files, so operators can extend schema coverage without touching
the package.

Load order (later may override earlier, by ``schema_id``):

1. **Python built-ins** — already registered by :mod:`registry` before this runs.
   Packaged defs never override a built-in (the curated schemas win).
2. **Packaged defs** — ``defs/*.json`` shipped inside this package.
3. **User dirs** — colon/`os.pathsep`-separated paths in the
   ``CROWDSENTINEL_SCHEMA_DIR`` env var. These MAY override anything, since
   supplying them is explicit operator intent.

Every file is parsed defensively: a malformed or invalid file is logged and
skipped, never raised, so one bad file cannot break server start-up.
"""

import json
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .base import LogSourceSchema

logger = logging.getLogger(__name__)

_DEFS_DIR = Path(__file__).parent / "defs"
_USER_DIR_ENV = "CROWDSENTINEL_SCHEMA_DIR"
_SUFFIXES = (".json", ".yaml", ".yml")


def _parse_file(path: Path) -> dict[str, Any] | None:
    """Parse a single schema file to a dict, or None if unparseable/unsupported."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(text)
    # .yaml / .yml — PyYAML is optional; skip gracefully if it is absent.
    try:
        import yaml
    except ImportError:
        logger.warning("Skipping %s: PyYAML not installed (use a .json schema, or `pip install pyyaml`)", path.name)
        return None
    return yaml.safe_load(text)


def load_schema_files(directory: Path) -> list[LogSourceSchema]:
    """Load every schema file in ``directory`` into LogSourceSchema objects.

    Files are processed in sorted order for determinism. A file that fails to
    parse or does not describe a valid schema is logged and skipped — it never
    aborts loading of the others.
    """
    schemas: list[LogSourceSchema] = []
    if not directory.is_dir():
        return schemas
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix.lower() not in _SUFFIXES:
            continue
        try:
            data = _parse_file(path)
            if not isinstance(data, dict):
                if data is not None:
                    logger.warning("Schema file %s is not a mapping; skipping", path.name)
                continue
            schemas.append(LogSourceSchema.from_dict(data))
        except Exception as exc:  # noqa: BLE001 — one bad file must not break start-up
            logger.warning("Failed to load schema file %s: %s", path.name, exc)
    return schemas


def _user_dirs() -> list[Path]:
    raw = os.environ.get(_USER_DIR_ENV, "")
    return [Path(p) for p in raw.split(os.pathsep) if p.strip()]


def register_file_schemas(
    register_fn: Callable[[LogSourceSchema], None],
    existing_ids: set[str],
    defs_dir: Path | None = None,
) -> list[str]:
    """Register packaged and user file-based schemas.

    Args:
        register_fn: Callback that registers one schema (e.g. ``register_schema``).
        existing_ids: Schema ids already present (Python built-ins). Packaged defs
            with an id in this set are skipped so a curated built-in always wins.
        defs_dir: Override the packaged defs directory (for tests).

    Returns:
        The list of schema ids that were registered (packaged + user), in order.
    """
    registered: list[str] = []
    seen = set(existing_ids)

    # Packaged defs never shadow a Python built-in.
    for schema in load_schema_files(defs_dir or _DEFS_DIR):
        if schema.schema_id in seen:
            logger.debug("Packaged schema '%s' shadowed by a built-in; skipping", schema.schema_id)
            continue
        register_fn(schema)
        seen.add(schema.schema_id)
        registered.append(schema.schema_id)

    # User dirs may override anything (explicit operator intent).
    for directory in _user_dirs():
        for schema in load_schema_files(directory):
            register_fn(schema)
            seen.add(schema.schema_id)
            registered.append(schema.schema_id)

    return registered
