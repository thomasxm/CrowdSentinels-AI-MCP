"""Guidance for Active Directory findings imported from PingCastle, Locksmith and BloodHound (plan
§10.7: finding -> recommended change, from the tool's own text, Locksmith's technique, BloodHound's
path). Guidance only, like posture's own AD guidance (src/posture/remediation/ad_guidance.py): posture
never writes to the directory.

Where the tool reports an issue posture's own AD checks know (Locksmith's ESC1-4, ESC9 and ESC15;
BloodHound's unconstrained delegation and Kerberoastable tier-zero accounts; a few PingCastle rules),
the same change is given. Locksmith's other techniques and BloodHound's other paths have their own
entry here. Anything else gets the tool's own explanation (its report's text: untrusted, cleaned,
never a command) and where to read the tool's full advice.

Object names in example commands are PowerShell single-quoted strings (`quoted`) and are only ever
assigned to a variable or passed as a parameter value, never put inside a double-quoted string.
"""

from __future__ import annotations

from typing import Any

from src.posture.remediation.ad_guidance import GUIDANCE, quoted

LOCKSMITH_DOCS = "https://github.com/jakehildreth/Locksmith (Mode 4 writes the fix script for each issue)"
PINGCASTLE_DOCS = "https://www.pingcastle.com/PingCastleFiles/ad_hc_rules_list.html"
BLOODHOUND_DOCS = "https://bloodhound.specterops.io/resources/edges/overview"
_ACL = ("$n = {who}; $o = Get-ADObject -Filter 'sAMAccountName -eq $n -or Name -eq $n'; "
        "(Get-Acl ('AD:' + $o.DistinguishedName)).Access | Format-Table IdentityReference, ActiveDirectoryRights, "
        "ObjectType")  # fmt: skip
_DOMAIN_ACL = ("(Get-Acl ('AD:' + (Get-ADDomain).DistinguishedName)).Access | Format-Table IdentityReference, "
               "ActiveDirectoryRights, ObjectType")  # fmt: skip
_DCSYNC = ("(Get-Acl ('AD:' + (Get-ADDomain).DistinguishedName)).Access | Where-Object {{ $_.ObjectType -in "
           "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', "
           "'00000000-0000-0000-0000-000000000000' -or $_.ActiveDirectoryRights -match "
           "'GenericAll|WriteDacl|WriteOwner' }} | Format-Table IdentityReference, ActiveDirectoryRights, ObjectType")  # fmt: skip

# Locksmith's technique -> posture's own rule (the same issue), or a change and an example command
LOCKSMITH_SAME = {f"locksmith.esc{n}": f"adcs.esc{n}" for n in (1, 2, 3, 4, 9, 15)}
LOCKSMITH: dict[str, tuple[str, str | None]] = {
    "locksmith.esc5": ("Remove write rights for broad groups on the PKI objects (the CA's computer and AD objects, "
                       "NTAuthCertificates, the Certificate Templates container): only PKI administrators.", _ACL),
    "locksmith.esc6": ("Turn off EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA (run on the CA), then restart Certificate "
                       "Services.", "certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2; "
                       "Restart-Service certsvc"),
    "locksmith.esc7": ("Remove Manage CA and Manage Certificates from broad groups on the CA (CA console, Security "
                       "tab): only PKI administrators.", None),
    "locksmith.esc8": ("Turn off HTTP certificate enrolment (Web Enrollment, CES), or require HTTPS with Extended "
                       "Protection for Authentication and turn off NTLM on those endpoints.", None),
    "locksmith.esc11": ("Require encrypted RPC certificate requests on the CA (run on the CA), then restart "
                        "Certificate Services.", "certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST; "
                        "Restart-Service certsvc"),
    "locksmith.esc13": ("Unlink the issuance policy from its group (msDS-OIDToGroupLink), or allow enrolment on "
                        "templates with that policy only to the group's intended members.", None),
    "locksmith.esc16": ("Stop disabling the certificate security extension on the CA (run on the CA) and enforce "
                        "strong certificate mapping on the domain controllers.",
                        "certutil -setreg policy\\DisableExtensionList -1.3.6.1.4.1.311.25.2; Restart-Service certsvc"),
    "locksmith.auditing": ("Turn on Certificate Services auditing on the CA (all events) and the Audit Certification "
                           "Services policy.", "certutil -setreg CA\\AuditFilter 127; Restart-Service certsvc"),
}  # fmt: skip
BLOODHOUND_SAME = {"bloodhound.unconstrained_delegation": "ad.unconstrained_delegation",
                   "bloodhound.kerberoastable_tier_zero": "ad.kerberoastable_privileged"}  # fmt: skip
BLOODHOUND: dict[str, tuple[str, str | None]] = {
    "bloodhound.dcsync": ("Remove Replicating Directory Changes and Replicating Directory Changes All from every "
                          "account that is not a domain controller.", _DCSYNC),
    "bloodhound.everyone_controls": ("Remove the control rights (GenericAll, GenericWrite, WriteDacl, WriteOwner, ...) "
                                     "that Everyone, Authenticated Users, Domain Users or Domain Computers hold on "
                                     "the object.", _ACL),
    "bloodhound.adcs_escalation": ("Break the path: fix the template or CA it goes through (see the AD CS guidance "
                                   "for its ESC), or remove the account's enrolment rights.", None),
}  # fmt: skip
BLOODHOUND_TARGET = {"bloodhound.everyone_controls"}  # the change is on the object controlled
# PingCastle rule ids with the same issue as posture's own checks (domain-wide: no account command)
PINGCASTLE_SAME = {"pingcastle.A-Krbtgt": "ad.krbtgt_password_old", "pingcastle.S-ADRegistration": "ad.machine_account_quota",
                   "pingcastle.A-LAPS-Not-Installed": "ad.laps_absent", "pingcastle.P-Kerberoasting": "ad.kerberoastable_privileged",
                   "pingcastle.P-UnconstrainedDelegation": "ad.unconstrained_delegation",
                   "pingcastle.A-CertTempCustomSubject": "adcs.esc1",
                   "pingcastle.P-SchemaAdmin": "ad.schema_or_enterprise_admins_not_empty"}  # fmt: skip
_DOMAIN_COMMANDS = ("ad.machine_account_quota", "ad.laps_absent")  # their commands need no account name


def principal(label: str, domain: str) -> str:
    """BloodHound's NAME@DOMAIN (users, groups) -> NAME; a computer's FQDN in the domain -> HOST$;
    anything else (the domain itself, an unexpected label) unchanged."""
    if "@" in label:
        return label.split("@", 1)[0]
    lowered, suffix = label.lower(), "." + domain.lower()
    if domain and lowered.endswith(suffix) and lowered != domain.lower():
        return label[: -len(suffix)].split(".", 1)[0] + "$"
    return label


def _own(rule: str, who: str | None, domain: str) -> tuple[str, str | None]:
    change, command = GUIDANCE[rule]
    if command and ("{who}" in command and who is None):
        command = None  # the report names no account: the change, without a command
    return change, command.format(who=quoted(who or ""), domain=quoted(domain)) if command else None


def item(finding: dict[str, Any]) -> dict[str, Any] | None:
    """Guidance for one imported finding, or None if it is not from PingCastle, Locksmith or BloodHound."""
    rule = str((finding.get("rule") or {}).get("id") or "")
    source = rule.split(".", 1)[0]
    scanners = {str(s.get("scanner")) for s in (finding.get("posture") or {}).get("sources") or []}
    if source not in ("pingcastle", "locksmith", "bloodhound") or source not in scanners:
        return None  # only what posture's own importer for that tool filed (a batch cannot claim it)
    domain = str((finding.get("host") or {}).get("id") or "").removeprefix("ad:")
    subject = str((finding.get("package") or {}).get("name") or "")
    if source == "bloodhound":  # "source -> target": the object to fix is the target when the rule names one
        named, _, target = subject.rpartition(" -> ")
        label = (target if rule in BLOODHOUND_TARGET else named) if named else subject
        who = principal(label, domain) or None
    else:
        who = subject or None
    same = {**LOCKSMITH_SAME, **BLOODHOUND_SAME, **PINGCASTLE_SAME}.get(rule)
    if same and (source != "pingcastle" or same in _DOMAIN_COMMANDS or "{who}" not in str(GUIDANCE[same][1])):
        change, command = _own(same, who if source != "pingcastle" else None, domain)
    elif same:
        change, command = GUIDANCE[same][0], None
    elif rule in LOCKSMITH or rule in BLOODHOUND:
        change, template = {**LOCKSMITH, **BLOODHOUND}[rule]
        if template == _ACL and (who or "").lower() == domain.lower():
            template = _DOMAIN_ACL  # the domain object itself
        command = template.format(who=quoted(who or domain), domain=quoted(domain)) if template else None
    else:
        change, command = (
            f"Follow {source}'s advice for {rule.split('.', 1)[1]} (see `tool_says` and `reference`).",
            None,
        )
    return {
        "fingerprint": finding["posture"]["fingerprint"], "domain": domain, "source": source, "rule": rule,
        "severity": (finding.get("rule") or {}).get("severity", "unknown"), "object": subject or domain,
        "change": change, "example_command": command,
        "tool_says": str((finding.get("posture") or {}).get("untrusted", {}).get("title") or "")[:300] or None,
        "reference": {"pingcastle": PINGCASTLE_DOCS, "locksmith": LOCKSMITH_DOCS, "bloodhound": BLOODHOUND_DOCS}[source],
        "references": list(finding["posture"].get("control_refs") or []),
    }  # fmt: skip
