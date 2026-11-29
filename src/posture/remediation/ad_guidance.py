"""Active Directory remediation guidance: for each open `active_directory` finding,
what to change and an example command for an administrator to review and run. Guidance only:
posture never writes to the directory, and nothing here contacts a host. Account names come from
the findings store (only findings of posture's own AD scanner) and are quoted for PowerShell's
single-quoted strings: every character PowerShell takes as a single quote (' and the typographic
U+2018, U+2019, U+201A, U+201B) is doubled, so a name cannot end the string it sits in.
"""

from __future__ import annotations

from typing import Any

from src.posture.service import ServiceContext, findings_query, make_filters

NOTE = ("Guidance only: posture never writes to Active Directory. Review each change against the "
        "account's purpose and run it yourself (Active Directory module for PowerShell).")  # fmt: skip
MAX_ITEMS = 500

# an AD CS template ({who}: its quoted name) with its flags, EKUs and access rules
_TEMPLATE = ("$t = Get-ADObject -SearchBase ('CN=Certificate Templates,CN=Public Key Services,CN=Services,' + "
             "(Get-ADRootDSE).configurationNamingContext) -Filter * -Properties * | Where-Object cn -eq {who}; "
             "$t | Select-Object cn, msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, msPKI-RA-Signature, "
             "pKIExtendedKeyUsage")  # fmt: skip
_TEMPLATE_ACL = (_TEMPLATE.split("; $t |")[0] + "; (Get-Acl ('AD:' + $t.DistinguishedName)).Access | "
                 "Format-Table IdentityReference, ActiveDirectoryRights, ObjectType")  # fmt: skip

# rule -> (the change, an example command; {who} is the quoted account, {domain} the quoted domain)
GUIDANCE: dict[str, tuple[str, str | None]] = {
    "ad.asrep_roastable": ("Require Kerberos pre-authentication for the account.",
                           "Set-ADAccountControl -Identity {who} -DoesNotRequirePreAuth $false"),
    "ad.kerberoastable": ("Run the service as a group managed service account (gMSA), or give the account a long "
                          "random password (25+ characters) and remove service principal names it does not need.",
                          "Get-ADUser -Identity {who} -Properties servicePrincipalName | Select-Object -ExpandProperty "
                          "servicePrincipalName"),
    "ad.kerberoastable_privileged": ("Take the service principal names off the privileged account: run the service "
                                     "as a gMSA or a dedicated unprivileged account.",
                                     "Get-ADUser -Identity {who} -Properties servicePrincipalName,memberOf"),
    "ad.unconstrained_delegation": ("Replace unconstrained delegation with constrained or resource-based constrained "
                                    "delegation for the services that need it.",
                                    "Set-ADAccountControl -Identity {who} -TrustedForDelegation $false"),
    "ad.reversible_password": ("Stop storing the password with reversible encryption, then reset the password.",
                               "Set-ADUser -Identity {who} -AllowReversiblePasswordEncryption $false"),
    "ad.password_not_required": ("Require a password for the account (and make sure it has one).",
                                 "Set-ADUser -Identity {who} -PasswordNotRequired $false"),
    "ad.des_only": ("Allow AES Kerberos keys for the account; DES is broken.",
                    "Set-ADAccountControl -Identity {who} -UseDESKeyOnly $false"),
    "ad.privileged_password_never_expires": ("Let the privileged account's password expire, or manage it (PAM, "
                                             "LAPS for local accounts, gMSA for services).",
                                             "Set-ADUser -Identity {who} -PasswordNeverExpires $false"),
    "ad.stale_privileged_account": ("Disable the unused privileged account, or take it out of privileged groups.",
                                    "Disable-ADAccount -Identity {who}"),
    "ad.krbtgt_password_old": ("Reset the krbtgt password twice, waiting for replication between the resets "
                               "(Microsoft's New-KrbtgtKeys.ps1 does it safely).", None),
    "ad.machine_account_quota": ("Set the machine account quota to 0 and delegate computer joins to a group.",
                                 "Set-ADDomain -Identity {domain} -Replace @{{'ms-DS-MachineAccountQuota'=0}}"),
    "ad.laps_absent": ("Deploy Windows LAPS: extend the schema, then set the policy for managed computers.",
                       "Update-LapsADSchema"),
    "ad.guest_enabled": ("Disable the domain Guest account.", "Disable-ADAccount -Identity Guest"),
    "ad.schema_or_enterprise_admins_not_empty": ("Remove standing members; add them only for a change and remove "
                                                 "them afterwards.",
                                                 "Get-ADGroupMember -Identity {who}"),
    "ad.functional_level_old": ("Raise the domain functional level once no older domain controller remains.",
                                "Get-ADDomainController -Filter * | Select-Object Name, OperatingSystem"),
    "ad.rbcd_configured": ("Review the principals allowed to act on its behalf "
                           "(PrincipalsAllowedToDelegateToAccount) and clear it if the delegation is not needed.",
                           "$n = {who}; Get-ADObject -Filter 'sAMAccountName -eq $n' "
                           "-Properties PrincipalsAllowedToDelegateToAccount, msDS-AllowedToActOnBehalfOfOtherIdentity"),
    "ad.weak_kerberos_encryption": ("Set the account's supported encryption types to AES only (remove RC4 and DES), "
                                    "then have it change its password.",
                                    "Set-ADUser -Identity {who} -KerberosEncryptionType AES128,AES256"),
    "ad.weak_password_policy": ("Strengthen the policy: enable complexity, set a minimum length of at least 14, and a "
                                "lockout threshold. For a fine-grained policy, review the Password Settings object.",
                                "Get-ADFineGrainedPasswordPolicy -Filter * | Select-Object Name, ComplexityEnabled, "
                                "MinPasswordLength, LockoutThreshold"),
    # AD CS: the template, its flags and its access rules, to review before changing it (Certificate
    # Templates console, certtmpl.msc); every change applies to certificates issued afterwards
    "adcs.esc1": ("Clear 'Supply in the request' (Subject Name) on the template, or require CA certificate manager "
                  "approval, and allow enrolment only to the accounts that need it.", _TEMPLATE),
    "adcs.esc2": ("Give the template only the application policies (EKUs) it needs (never Any Purpose or none), or "
                  "require approval, and narrow who may enrol.", _TEMPLATE),
    "adcs.esc3": ("Allow Certificate Request Agent enrolment only to the enrolment agents that need it, and restrict "
                  "enrolment agents on the CA (Restrict Enrollment Agents).", _TEMPLATE),
    "adcs.esc4": ("Remove Full Control, Write, Write permissions and Write owner for broad groups on the template: "
                  "only PKI administrators should change templates.", _TEMPLATE_ACL),
    "adcs.esc9": ("Remove the No Security Extension flag (msPKI-Enrollment-Flag 0x80000) and enforce strong "
                  "certificate mapping on the domain controllers (StrongCertificateBindingEnforcement = 2).",
                  _TEMPLATE),
    "adcs.esc15": ("Supersede the schema version 1 template with a duplicate (version 2 or later) or clear 'Supply in "
                   "the request', and install the November 2024 updates (CVE-2024-49019).", _TEMPLATE),
}  # fmt: skip


SINGLE_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")  # PowerShell's IsSingleQuote set


def quoted(text: str) -> str:
    """A PowerShell single-quoted string: every single-quote character inside is doubled, so none
    can end the string."""
    for mark in SINGLE_QUOTES:
        text = text.replace(mark, mark * 2)
    return "'" + text + "'"


def _own_item(finding: dict[str, Any]) -> dict[str, Any] | None:
    """Only findings of posture's own AD scanner: their object names come from posture's LDAP read."""
    if not any(s.get("scanner") == "posture-ad" for s in finding["posture"].get("sources") or []):
        return None
    return _item(finding)


def _item(finding: dict[str, Any]) -> dict[str, Any] | None:
    rule = (finding.get("rule") or {}).get("id")
    if rule not in GUIDANCE:
        return None
    change, command = GUIDANCE[rule]
    host = str((finding.get("host") or {}).get("id") or "")
    domain = host.removeprefix("ad:")
    subject = str((finding.get("package") or {}).get("name") or "")
    return {
        "fingerprint": finding["posture"]["fingerprint"],
        "domain": domain,
        "source": "posture",
        "rule": rule,
        "severity": finding["rule"].get("severity", "unknown"),
        "object": subject or domain,
        "change": change,
        "example_command": command.format(who=quoted(subject), domain=quoted(domain)) if command else None,
        "references": list(finding["posture"].get("control_refs") or []),
    }


def guidance(ctx: ServiceContext, hosts: tuple[str, ...] = (), severities: tuple[str, ...] = ()) -> dict[str, Any]:
    """Guidance for the open AD findings (of these `ad:<domain>` hosts and severities), most severe
    first: posture's own AD checks, and reports imported from PingCastle, Locksmith and BloodHound
    (src/posture/remediation/ad_guidance_imported.py)."""
    from src.posture.remediation.ad_guidance_imported import item as imported

    result = findings_query(ctx, make_filters(hosts=hosts, layers=("active_directory",), severities=severities,
                                              limit=MAX_ITEMS))  # fmt: skip
    items = [found for found in (_own_item(f) or imported(f) for f in result["findings"]) if found]
    return {"total": result["total"], "returned": len(items), "items": items, "note": NOTE}
