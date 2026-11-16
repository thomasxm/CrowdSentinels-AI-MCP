"""Scan tools: an MCP client can prepare and start read-only scans of in-scope
hosts, follow and cancel them. Nothing here widens the scope, acknowledges an IR hold or changes a
host: prepare shows exactly which hosts would be contacted, start runs only those (re-checked),
and every call is in the ledger with the caller (`mcp:<token subject>` over HTTP).

No `from __future__ import annotations` (FastMCP builds schemas from the hints).
"""

from typing import Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from src.posture import jobs
from src.posture.actors import local_actor
from src.posture.service import ServiceContext
from src.posture.tools.readonly import LOCAL_READ, _guarded

# Changes posture's own state only (queues a job, writes the ledger); the job reads from hosts.
LOCAL_STATE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)
TAGS = {"posture", "scan"}


def mcp_actor() -> str:
    """The caller: the token subject over HTTP, the local user over stdio."""
    try:
        from fastmcp.server.dependencies import get_http_request

        user = getattr(get_http_request(), "user", None)
        subject = getattr(getattr(user, "access_token", None), "client_id", None)
    except (RuntimeError, LookupError):
        subject = None
    return f"mcp:{subject} via {local_actor()}" if subject else f"mcp client via {local_actor()}"


def register_scan_tools(mcp: FastMCP, ctx: ServiceContext) -> None:
    @mcp.tool(name="posture_scan_prepare", annotations=LOCAL_STATE, tags=TAGS)
    def posture_scan_prepare(
        selector: str,
        scanners: list[str] | None = None,
        confirm_all: bool = False,
        layers: list[str] | None = None,
        hold_grant: str | None = None,
    ) -> dict[str, Any]:
        """Prepare a read-only scan of in-scope hosts (Linux over SSH; Windows over PSRP or OpenSSH for
        os_packages and config; FreeBSD over SSH for os_packages only). `layers`: `os_packages` (default: OS package
        vulnerabilities, Trivy and Grype matching on the controller; on Windows hosts the missing Microsoft
        security updates; on FreeBSD hosts the base system and packages against FreeBSD's VuXML) and/or `integrity`
        (unowned SUID files, package files that differ from the package database, unsigned
        package sources, world-writable directories, MAC status) and/or `config` (OpenSCAP
        benchmark, e.g. CIS level 1, with the host's own SCAP Security Guide content; failed rules
        with CIS/NIST references; writes nothing on the host; on Windows hosts HardeningKitty's
        Microsoft security baseline or CIS list for the release, evaluated on the controller from
        registry values the scan identity reads) and/or `network` (nmap from the
        controller: open ports, services, clear-text protocols, and Nuclei on them when enabled; only
        when the scope allows network scanning) and/or `kernel` (kernel-hardening-checker on the
        kernel's sysctls, command line and build configuration) and/or `systemd` (running services
        with little sandboxing, from systemd-analyze security) and/or `binaries` (checksec on service
        executables and setuid/setgid files: missing NX, PIE, RELRO, canary) and/or `lynis` (posture's
        pinned Lynis run unprivileged from a temporary directory on the host, removed afterwards) and/or
        `bloodhound` (posture's pinned SharpHound CE run with DCOnly as the scan identity from a private
        temporary directory on one Windows host per domain, removed afterwards, and its collection
        uploaded to the organisation's BloodHound; no findings of its own: `posture_bloodhound_assess`
        files them; lynis and bloodhound are the layers that place files on a host) and/or `ad`
        (Active Directory posture of the domain a
        selected Windows host belongs to, read over LDAP as its scan identity, a domain account: Kerberoastable
        and AS-REP-roastable accounts, unconstrained delegation, krbtgt password age, machine account quota,
        LAPS; findings under host `ad:<domain>`). `selector`: `group:<name>`,
        `host:<name>`, or `all` (needs `confirm_all=true`). Returns which hosts would be contacted (`will_scan`), which would not
        and why (`not_run`, `refused`: scope, IR holds), whether the vulnerability data is fresh,
        `administrator_connects` (hosts where the `config` layer also connects as their audit identity, an
        administrator account), and a one-use `prepare_token` valid for 15 minutes. Show the user the host list before
        starting. Hosts on an IR hold are scanned only with `hold_grant` (a person-signed grant
        from `posture_hold_ack`). Contacts no host."""
        wanted = tuple(scanners or jobs.SCANNER_TOOLS)
        chosen = tuple(layers or ("os_packages",))

        def prepare() -> dict[str, Any]:
            from src.posture.gated import grant_holds

            actor = mcp_actor()
            held, until = grant_holds(ctx, hold_grant, selector, actor)
            return jobs.prepare(ctx, selector, actor, wanted, confirm_all, chosen, held, until)

        return _guarded(prepare)

    @mcp.tool(name="posture_scan_start", annotations=LOCAL_STATE, tags=TAGS)
    def posture_scan_start(prepare_token: str) -> dict[str, Any]:
        """Start the scan a `posture_scan_prepare` call described. Refused if the scope changed
        or a prepared host is no longer runnable (prepare again). Returns a `job_id`; follow it with
        `posture_run_status`. The scan reads OS identity files and the package database from each
        host; it changes nothing on them."""
        return _guarded(lambda: jobs.start(ctx, prepare_token, mcp_actor()))

    @mcp.tool(name="posture_run_status", annotations=LOCAL_READ, tags=TAGS)
    def posture_run_status(job_id: str) -> dict[str, Any]:
        """A scan job: queued, running, finished (per-host results and ingested findings counts;
        query the findings with `posture_findings_query`), failed (why) or cancelled. Read-only."""
        return _guarded(lambda: jobs.status(ctx, job_id))

    @mcp.tool(name="posture_run_cancel", annotations=LOCAL_STATE, tags=TAGS)
    def posture_run_cancel(job_id: str) -> dict[str, Any]:
        """Cancel a queued or running scan job (a collection already under way on a host may still
        finish; nothing it collects is ingested)."""
        return _guarded(lambda: jobs.cancel(ctx, job_id, mcp_actor()))

    @mcp.tool(name="posture_runs", annotations=LOCAL_READ, tags=TAGS)
    def posture_runs(limit: int = 20) -> dict[str, Any]:
        """Recent scan jobs, newest first. Read-only."""
        return _guarded(lambda: jobs.list_jobs(ctx, limit))

    @mcp.tool(name="posture_leads_export", annotations=LOCAL_STATE, tags=TAGS)
    def posture_leads_export() -> dict[str, Any]:
        """Write the integrity findings (unowned SUID files, package files that differ from the
        package database) as a handoff file for incident response, under the posture home, and
        return its path and counts. Leads, not evidence: a compromised host can show or hide
        anything to a scanner."""
        from src.posture.leads import export

        return _guarded(lambda: export(ctx, mcp_actor()))
