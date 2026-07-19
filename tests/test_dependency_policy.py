"""Locked-dependency policy: optional extras must never degrade the shared crypto stack.

Regression anchor (Codex review of PR #21): adding the `deobf` extra let chepy's stale
`pyOpenSSL~=23.2` pin cap `cryptography<42` inside uv's universal lock, silently downgrading
cryptography 49.0.0 → 41.0.7 (EOL, known CVEs) for EVERY install — extras or not — and
backtracking pyvelociraptor 0.1.14 → 0.1.9. For a security tool the TLS stack is
load-bearing; these floors make any future transitive cap fail loudly in CI.
"""

from pathlib import Path

import pytest
import tomllib

_LOCK = Path(__file__).resolve().parent.parent / "uv.lock"


def _locked_version(package: str) -> tuple[int, ...] | None:
    lock = tomllib.loads(_LOCK.read_text())
    for entry in lock.get("package", []):
        if entry.get("name") == package:
            return tuple(int(part) for part in entry["version"].split(".") if part.isdigit())
    return None


@pytest.mark.skipif(not _LOCK.exists(), reason="uv.lock not present (installed package)")
def test_cryptography_not_downgraded_by_any_extra():
    version = _locked_version("cryptography")
    assert version is not None, "cryptography must be locked (TLS stack)"
    assert version >= (46,), (
        f"uv.lock pins cryptography {version} — below the 46.x floor. A transitive cap "
        "(historically chepy→pyOpenSSL~=23.2) is downgrading the shared crypto stack."
    )


@pytest.mark.skipif(not _LOCK.exists(), reason="uv.lock not present (installed package)")
def test_pyvelociraptor_not_backtracked():
    version = _locked_version("pyvelociraptor")
    if version is None:
        pytest.skip("pyvelociraptor not in the lock")
    assert version >= (0, 1, 14), (
        f"uv.lock pins pyvelociraptor {version} — backtracked below 0.1.14, "
        "usually a symptom of a cryptography cap elsewhere in the graph."
    )
