"""Approval signatures ("approver identity: OS user + optional signing key").

With `remediation.approver_keys` set, an approval is valid only with an SSH signature
(`ssh-keygen -Y sign`, namespace NAMESPACE) by one of those keys over the approval record, so
whoever can run posture's CLI (an agent's shell included) cannot approve without the approver's
key. A FIDO key (`sk-ssh-ed25519@openssh.com`) also needs a touch: proof a person was there.
Without keys, the CLI accepts approval only from an interactive terminal (cli_remediate.py).
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any

from src.posture.errors import PostureError

NAMESPACE = "crowdsentinel-posture-approval"
SIGN_TIMEOUT = 120  # a hardware key waits for its touch
_SIGNATURE_MAX = 16 << 10


class ApprovalError(PostureError):
    """An approval cannot be signed or does not verify."""


def _keygen(args: list[str], message: bytes, timeout: int) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["ssh-keygen", *args], input=message, capture_output=True, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise ApprovalError("ssh-keygen (OpenSSH) is needed to sign and verify approvals") from exc
    except subprocess.TimeoutExpired as exc:
        raise ApprovalError("ssh-keygen did not finish (key not touched or agent not answering)") from exc


def sign(key_file: Path, message: bytes) -> bytes:
    """An SSH signature over `message` with the approver's key (private key file, or its .pub
    when the private key is in ssh-agent or on a hardware token)."""
    done = _keygen(["-Y", "sign", "-q", "-f", str(key_file), "-n", NAMESPACE], message, SIGN_TIMEOUT)
    if done.returncode != 0 or not done.stdout.startswith(b"-----BEGIN SSH SIGNATURE-----"):
        reason = done.stderr.decode(errors="replace").strip().splitlines()[-1:] or ["no signature"]
        raise ApprovalError(f"signing failed: {reason[0][:200]}")
    return done.stdout


def _allowed_signers(keys: tuple[Any, ...]) -> str:
    return "".join(f'{k.identity} namespaces="{NAMESPACE}" {k.key}\n' for k in keys)


def fingerprint(key: str) -> str:
    """The SHA256 fingerprint of a public-key line, for display, or '' if ssh-keygen cannot read it.
    This is public information (it names which key must sign); no private key is read. It is a
    display helper, so a missing or slow ssh-keygen yields '' rather than breaking the caller (the
    approval request): signing and verification keep their hard ssh-keygen requirement elsewhere."""
    try:
        done = _keygen(["-lf", "-"], key.encode(), 5)
    except ApprovalError:
        return ""
    for token in done.stdout.decode(errors="replace").split():
        if token.startswith("SHA256:"):
            return token
    return ""


def authorized(keys: tuple[Any, ...]) -> list[dict[str, str]]:
    """The approver identities allowed to sign, each with its key fingerprint — what the approval
    request shows so the operator knows which key to sign with (never where the private key lives)."""
    return [{"identity": k.identity, "fingerprint": fingerprint(k.key)} for k in keys]


def signer_of(keys: tuple[Any, ...], signature: bytes, message: bytes) -> str | None:
    """The configured identity whose key made `signature` over `message`, or None."""
    if not keys or len(signature) > _SIGNATURE_MAX:
        return None
    with tempfile.TemporaryDirectory(prefix="posture-approval-") as scratch:
        allowed, sig = Path(scratch) / "allowed_signers", Path(scratch) / "approval.sig"
        allowed.write_text(_allowed_signers(keys))
        sig.write_bytes(signature)
        for key in keys:
            args = ["-Y", "verify", "-f", str(allowed), "-I", key.identity, "-n", NAMESPACE, "-s", str(sig)]
            if _keygen(args, message, 30).returncode == 0:
                return key.identity
    return None
