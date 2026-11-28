"""The approval request names which approver key must sign (identity + fingerprint), so the operator
is not left with a bare `<your approver key>` placeholder. The gate still never knows the private
key's location, and non-remediation actions (no signers passed) keep the generic wording."""

from __future__ import annotations

from types import SimpleNamespace

from src.posture import approval_gate
from src.posture.remediation import approvals

# a public key line (lab key, not a secret): ssh-keygen computes its fingerprint
PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDqeIrzePfhPqb9uyOMOu+W6hnYGONHeS799SJjsO4Zb demo-approver"


def test_authorized_lists_each_identity_with_its_fingerprint():
    keys = (SimpleNamespace(identity="alice", key=PUBKEY),)
    out = approvals.authorized(keys)
    assert out[0]["identity"] == "alice" and out[0]["fingerprint"].startswith("SHA256:")


def test_sign_instruction_names_the_approver_not_a_bare_placeholder():
    signers = [{"identity": "alice", "fingerprint": "SHA256:abc"}]
    assert approval_gate._who(signers) == "the approver key for alice (SHA256:abc)"
    cmd = approval_gate.sign_command(b"msg", "apr-0", "remediate_approve", signers)
    assert "alice" in cmd and "SHA256:abc" in cmd


def test_without_signers_the_wording_is_unchanged():
    # scope-import, token, setup, ... pass no signers: keep the generic placeholder, as before
    assert approval_gate._who([]) == "your approver key"
    assert approval_gate._who(None) == "your approver key"
    assert "<your approver key>" in approval_gate.sign_command(b"m", "apr-0", "scope_import")


def test_several_approvers_are_all_listed():
    signers = [{"identity": "a", "fingerprint": "SHA256:x"}, {"identity": "b", "fingerprint": "SHA256:y"}]
    who = approval_gate._who(signers)
    assert "a, b" in who and "one of" in who
