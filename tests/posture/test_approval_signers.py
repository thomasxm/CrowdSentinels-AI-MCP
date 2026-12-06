"""The approval request names which approver key must sign (identity + fingerprint), so the operator
is not left with a bare `<your approver key>` placeholder; when that key pair sits on the controller
next to the keys posture was set up with (or in ~/.ssh), the command names the private key's file."""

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


def _pair(folder, name="posture-approver"):
    import subprocess

    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", str(folder / name)], check=True)
    return (folder / f"{name}.pub").read_text().strip()


def test_the_sign_command_names_the_key_file_found_next_to_the_setup_keys(tmp_path):
    """2026-12-03: the demo printed `--key <path to demo-approver key>`; the pair was in
    ~/posture-demo/keys next to posture-scan.pub, which setup names."""
    keys = tmp_path / "keys"
    public = _pair(keys)
    (keys / "posture-scan.pub").write_text(_pair(tmp_path / "other", "scan"))
    config = SimpleNamespace(onboarding=SimpleNamespace(scan_public_key_file=str(keys / "posture-scan.pub"),
                                                        patch_public_key_file=None, ssh_user_ca_file=None))  # fmt: skip
    signers = approvals.authorized((SimpleNamespace(identity="demo-approver", key=public.replace(" lab", " other")),),
                                   approvals.key_folders(config))  # fmt: skip
    assert signers[0]["key_file"] == str(keys / "posture-approver"), "matched on the key, not its comment"
    assert approval_gate._key(signers) == str(keys / "posture-approver")
    cmd = approval_gate.sign_command(b"m", "apr-0", "remediate_approve", signers)
    assert f"-f {keys / 'posture-approver'}" in cmd and "<" not in cmd.split("-f ", 1)[1]


def test_no_key_file_when_only_the_public_key_is_there(tmp_path):
    keys = tmp_path / "keys"
    public = _pair(keys)
    (keys / "posture-approver").unlink()
    signers = approvals.authorized((SimpleNamespace(identity="a", key=public),), (keys,))
    assert "key_file" not in signers[0] and approval_gate._key(signers).startswith("<")


def test_private_key_file_finds_the_pair_by_its_key_in_any_folder(tmp_path):
    """The key decides, not the file name or the folder order: another pair comes first, the
    approver's pair has its own name; a key with no pair, or a folder that is not there, gives None."""
    first, second = tmp_path / "first", tmp_path / "second"
    _pair(first, "someone-else")
    public = _pair(second, "my-signing-key")
    missing = tmp_path / "missing"
    assert approvals.private_key_file(public, (missing, first, second)) == second / "my-signing-key"
    assert approvals.private_key_file(_pair(tmp_path / "loose", "loose"), (first, second)) is None
