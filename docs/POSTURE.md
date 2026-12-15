# Posture: scan and patch hosts

`crowdsentinel posture` finds what is wrong with hosts (missing security updates, weak
configuration, Active Directory exposures) and fixes it, driven by an AI over MCP or by a person on
the CLI. Every feature is available in both. It is built to be pointed at real networks, so it
refuses more than it allows.

> Status: for security testing, research and education, like the rest of CrowdSentinel. Read the
> safety model below before you use it anywhere that matters.

## Safety model

- **A scope file comes first.** Posture contacts no host until a person imports the rules of
  engagement: who authorised the work, a validity window, and which networks and names are in or
  out. OT/ICS assets are always excluded. Hosts outside the scope are refused, whatever an
  inventory says.
- **A person approves what matters.** The AI can request and drive everything, but when it asks,
  these actions complete only with a person's SSH signature over exactly what will happen:
  approving a remediation (patch) plan, importing a scope, acknowledging an IR hold, creating an
  access token, and applying setup. On the controller's CLI, `scope import`, `token create` and
  `setup` remain administrator commands (in system mode, root's), and plan approval needs the
  approver key or a person at the terminal. Use a FIDO key (`ssh-keygen -t ed25519-sk`): it needs a touch for every
  signature. Each request is good for one use, expires after 30 minutes, names its own id, and is
  carried out only by the caller that asked for it.
- **Incident response comes first.** Hosts on an IR hold are never scanned or changed without a
  person's acknowledgement: with approver keys set, a signed grant for that selector that expires;
  without them, the investigation ids typed again at a terminal (see below).
- **Scans read; plans are checked first.** Scans only read the hosts' files. Three steps also run
  one of posture's own pinned, hash-checked programs from a private temporary directory that they
  remove: Lynis (`--layer lynis`), SharpHound (`--layer bloodhound`), and Syft for the software
  inventory that Linux `os_packages` scans take (`software_inventory.enabled: false` turns it off;
  never on a host under an IR hold). A remediation plan is a check-mode
  run, its SHA-256 is pinned when it is approved, and apply re-checks it. Rollout can go ring by
  ring with a soak period, and rollback plans need approval too.
- **Host output is untrusted.** What hosts return is bounded, parsed defensively and escaped before
  anyone sees it.

### Where the boundary is: user mode and system mode

The approval gate is only as strong as the account separation behind it.

- **System mode** (`--mode system`, set up by root): posture runs as a dedicated service account
  that owns `posture.yaml` (including the approver keys) and all state. Operators, and an AI using
  an operator's shell, reach administrator actions only through the signed gate.
- **User mode** (the default): posture runs as your own account. An AI that has a shell as that
  account can edit `posture.yaml`, approver keys included. In user mode the gate therefore binds an
  AI client that has MCP and no shell.

Without approver keys, the CLI asks for a typed confirmation at an interactive terminal (a plan's
hash, an IR hold's ids). That stops slips and plain scripts, not a program that fakes a terminal.
For anything that matters, configure approver keys.

## Requirements

- A Linux controller with Python 3.11 or later: ansible-core needs it. On 3.10 the extra installs
  without Ansible, and `crowdsentinel posture doctor` says why.
- `ssh` and `ssh-keygen` on the controller (`openssh-client` on Debian/Ubuntu, `openssh-clients` on
  EL): setup stops at its preflight without them.
- Targets:
  - Linux (Debian, Ubuntu LTS, RHEL-family 8–10) and FreeBSD over SSH, with host keys verified;
    posture never accepts an unknown key. To patch a Debian or Ubuntu host it also needs
    `python3-apt`: Ansible's apt module uses it for the dry run, and without it the plan refuses the
    host and says so.
  - Windows Server 2016–2025 over PowerShell remoting (PSRP) with certificate validation.
  - Active Directory, read through a domain-joined Windows host.

## Install

From a CrowdSentinel checkout:

```bash
./setup.sh --with posture      # the IR setup, then posture
./setup.sh --only posture      # posture only
./setup.sh --only posture --non-interactive --answers setup.answers.yaml
```

Or from PyPI:

```bash
pip install 'crowdsentinel-mcp-server[posture]'
crowdsentinel posture setup                # user mode, no root
sudo crowdsentinel posture setup --mode system --answers setup.answers.yaml   # system mode
```

`setup` converges and is safe to re-run. `--check` shows pending changes without making them,
`--rollback` and `--upgrade` move between tool generations, and `--uninstall` removes what setup
created. Kerberos support for Windows targets is a separate extra (`posture-kerberos`): its
dependencies build from source and need `libkrb5-dev` and a compiler.

Posture keeps its state in `~/.crowdsentinel/posture` (or `$CROWDSENTINEL_POSTURE_HOME`) in user
mode, and under `/var/lib/crowdsentinel/posture` in system mode.

## Offline controllers: a signed bundle

A controller with no internet installs from a bundle built on a connected host and signed with
the organisation's SSH key:

```bash
# On a connected host, from a checkout:
crowdsentinel posture bundle build --dir posture-bundle      # wheels, tools, collections, data, EE image
crowdsentinel posture bundle sign posture-bundle --key ~/.ssh/org_ed25519
crowdsentinel posture bundle verify posture-bundle --pubkey ~/.ssh/org_ed25519.pub

# On the offline controller, check the bundle (and so setup.sh) with OpenSSH and coreutils only:
printf 'org namespaces="crowdsentinel-posture-bundle" %s\n' "$(cat org.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I org -n crowdsentinel-posture-bundle \
  -s posture-bundle/SHA256SUMS.sig < posture-bundle/SHA256SUMS
(cd posture-bundle && sha256sum --strict -c SHA256SUMS)
sh posture-bundle/setup.sh --bundle-pubkey org.pub          # then any `posture setup` options
```

- `build` takes `--platform` (`linux-x86_64`, the default, or `linux-aarch64`) and `--python` (the
  offline controller's Python, default 3.13). Every scanner, content pack and collection is checked
  against the lockfile as it is fetched, from `tool_store.mirror` or `local_mirror` when set.
  Posture's own wheel is built from the checkout.
- The bundle also carries fresh vulnerability data: the Trivy and Grype databases and the KEV,
  EPSS, Vulnrichment and endoflife feeds, about 1 GB compressed. This host's own scanners fetch
  it, as `posture data refresh` does. `--feed msrc` and `--feed vuxml` add the opt-in feeds;
  `--no-data` leaves the data out. On the offline controller, setup's data step imports whatever
  is newer than what is installed, with the refresh's own refusals: nothing dated in the future,
  older than the installed data, or a feed much smaller than before. A later bundle brings newer
  data: run its `setup.sh`, or `posture setup --bundle DIR --bundle-pubkey FILE --steps data`.
- The bundle carries the execution-environment image too, as `ee/image.tar`. It is built fresh on
  this host with podman or docker, from the collection tarballs the bundle carries; `--no-ee`
  leaves it out. On an offline controller with podman, setup's image step loads it instead of
  building it. The archive must hold exactly one image tagged only with this release's name.
  Setup loads a private copy rebuilt from just that image's config and layers, so nothing else in
  the archive (an OCI index, other names) reaches the container engine. It keeps the image only
  when its label carries the digest this posture release computes from its own lockfile and its id
  is the archive's; otherwise it removes it and fails. It then records the image in the ledger as
  it records a build. Building the bundle leaves the build host's own image under that name as it
  was.
- `SHA256SUMS` lists every file in the bundle, `manifest.json` and `setup.sh` included, and is
  the file that is signed, so the offline host can check the bundle before posture is installed.
- `setup.sh` repeats those checks itself before it installs anything, on private copies of
  `SHA256SUMS` and the lockfile, and also refuses unlisted files, links and special files, and an
  interpreter that is not the bundle's Python. Only then does it create a virtual environment
  (`POSTURE_VENV`, default `~/.local/share/crowdsentinel-posture/venv`; `POSTURE_PYTHON` names the
  interpreter) and install wheels only, each by its hash and with no package index, posture's own
  included. An existing environment must be a directory only you can write to, and is emptied
  first. Python and pip run isolated from the current directory and from `PYTHON*`/`PIP_*`
  variables. Last, it runs `posture setup --bundle DIR --bundle-pubkey FILE`.
- `setup --bundle` verifies the bundle again before any step runs, and refuses a bundle built for
  another posture release, platform or Python. It installs the Python environment by the hashes in
  posture's own installed lockfile. It sets `tool_store.local_mirror` to the bundle's `mirror/`, so
  scanners, content packs and collections come from the bundle, including later
  `posture tools install` runs. Keep the bundle where it is, or point `local_mirror` at a copy.
- An older signed bundle of the same posture release is still accepted: there is no rollback
  protection. Retire old bundles, or sign with a new key and stop trusting the old one.
- Without podman on the controller, playbooks run in posture's own process and the image is not
  loaded. Data goes stale like any other copy (`posture data status`). Scans need fresh databases,
  so bring a new bundle at least as often as the databases' age limit.
- From an MCP client: `posture_bundle_build` queues a build under `<posture home>/bundles/<name>`,
  and `posture_bundle_verify` checks one against `remediation.approver_keys`. Signing is a person's
  step, as approving is: there is no signing tool.

## Air-gapped sites: internal mirrors only

A controller with no internet access can install tools, refresh vulnerability data and scan,
using only the site's own mirrors. Point every source at them in `posture.yaml`:

```yaml
tool_store:
  mirror: https://mirror.example.internal/tools        # laid out <tool>/<version>/<file>, as a bundle's mirror/
  ca_bundle: /etc/ssl/certs/ca-certificates.crt         # the site CA, for posture's own downloads
data_sources:
  trivy_db: {repository: "registry.example.internal/trivy-db"}       # an OCI copy of ghcr.io/aquasecurity/trivy-db:2
  grype_db: {url: "https://mirror.example.internal/grype/latest.json"} # Anchore's latest.json and the archive it names
  feeds:
    ca_bundle: /etc/ssl/certs/ca-certificates.crt
    kev: {url: "https://mirror.example.internal/feeds/kev.json"}
    epss: {url: "https://mirror.example.internal/feeds/epss.csv.gz"}
    vulnrichment: {url: "https://mirror.example.internal/feeds/vulnrichment.tar.gz"}
    endoflife: {url: "https://mirror.example.internal/feeds/endoflife/"}  # <product>.json per OS
```

What each mirror holds:
- **Tools:** the `mirror/` directory of a bundle (`posture bundle build`). Every tool is still
  checked against the lockfile's SHA-256, so a mirror cannot substitute one.
- **The Trivy database:** an OCI copy of `ghcr.io/aquasecurity/trivy-db:2` in the site
  registry.
- **The Grype database:** Anchore's `latest.json` and the archive it names, side by side.
- **The feeds:**
  - the CISA KEV JSON;
  - the EPSS CSV;
  - the Vulnrichment tarball;
  - one endoflife.date `<product>.json` per OS.
- **Windows or FreeBSD hosts:** add `msrc` and `vuxml` mirrors too.

Trivy and Grype read the system trust store, so install the site CA there as well
(`update-ca-certificates`).

Tested on an isolated Docker network with no route out. The controller installed Trivy and Grype
from the mirror, refreshed both databases and every feed from the mirror and the registry, and
scanned a Debian 12 host: 539 findings, 3 in CISA's KEV catalogue, every critical and high one
with its due date.

## Running on Semaphore

Posture can hand playbook runs to the organisation's Semaphore UI (v2.20). Posture still selects
the hosts, checks the scope, pins each host to the address the scope admitted and records every
run in its ledger. Semaphore only runs the playbook, so the runs show in Semaphore's own history.

```yaml
# posture.yaml
executor:
  default: semaphore
  semaphore:
    url: https://semaphore.example.org    # http only to a loopback address
    token_file: ~/.crowdsentinel/posture/secrets/semaphore.token   # a Semaphore user's API token, chmod 600
    project_id: 3
    ssh_key: posture-scan                 # the key in that project's key store: the scan identity's
    repository_path: /posture/ansible     # where Semaphore sees posture's ansible/ directory
```

```bash
crowdsentinel posture executor sync          # repository, environment, placeholder inventory, templates
crowdsentinel posture executor status        # ready? (read-only; MCP: posture_executor_status)
```

- Put the scan identity's private key in the project's key store yourself, under the name in
  `ssh_key`. Posture never creates or reads it. Semaphore must see posture's `ansible/` directory
  at `repository_path`, for example as a read-only mount, and must have the `ansible.posix`
  collection.
- `sync` creates or brings back, by name: a key of type none, a local-path repository, an
  environment that selects `ansible.posix.jsonl`, a placeholder inventory, and one template per
  playbook Semaphore runs. Each template allows a task to override only its inventory and limit.
  The MCP tool `posture_executor_sync` queues the same operation.
- Before every run, posture checks that these objects are still as `sync` left them. That covers
  the template's overrides, surveys, vaults and environments, the environment's extra vars, the
  repository, and the keys. If anything differs, the run is refused; review the change in
  Semaphore, then sync again. A project administrator can still change things between that check
  and the task, and environment secrets cannot be read back through Semaphore's API, so a secret
  added to posture's environment goes unseen. Trust the project's administrators as you trust the
  controller's.
- Each run gets its own inventory, deleted afterwards. It holds exactly the admitted hosts, each
  pinned to its address, with only non-secret connection settings (user, port, interpreter,
  become, shell). Posture's own settings sit at group level, where nothing in that inventory can
  override them: the scope pins, the playbook inputs, and strict host-key checking. Host keys come
  only from posture's `known_hosts`: the run's lines reach SSH through `KnownHostsCommand`, with
  `UserKnownHostsFile` and `GlobalKnownHostsFile` set to `/dev/null`. A target with no key there
  is refused before the run starts. SSH runs with `-F /dev/null`, so the Semaphore host's
  `ssh_config` does not apply. A task that fails to report, or runs past its time, is stopped
  before its inventory goes. `status` reports any run inventory left behind (a failed delete);
  remove it in Semaphore.
- Results come back as one JSON event per output line, so what a host prints cannot pose as a
  result.
- Semaphore runs the playbooks that need no file to or from the controller: the POSIX and FreeBSD
  access checks, and the systemd, integrity, health, triage and FreeBSD OS collectors. Everything else
  (Windows, package lists, OpenSCAP, the kernel config, Lynis, BloodHound, remediation) runs in
  posture's own process. The ledger's `run_started` entry names the executor of every run.

## Network zones behind a jump host

Some hosts sit in a network zone the controller cannot reach directly, only through a jump host
(a bastion) in that zone. List each zone in `posture.yaml`:

```yaml
segments:
  - name: dmz
    networks: [10.20.0.0/16]          # hosts whose connection address is in here
    fqdn_suffixes: [dmz.example.org]   # or whose host name ends in this
    jump:
      host: 192.0.2.10                 # how the controller reaches the jump host
      port: 22
      user: posture-jump
      identity: jump_dmz               # a key file in <posture home>/ssh/, mode 600
    max_parallel: 5                    # at most this many hosts at once in a run with dmz hosts
  - name: datacentre                   # no jump: reached directly, only the cap applies
    networks: [10.30.0.0/16]
    max_parallel: 20
```

For a host in a zone with a jump host, posture's SSH connection goes through the jump host. Only a
plain TCP forward (`ssh -W`) is used; nothing runs on the jump host. The jump connection follows
the same rules as a direct one:
- the jump host's key must be in posture's `known_hosts` (or `/etc/ssh/ssh_known_hosts`), and an
  unknown or changed key stops the connection;
- no agent or X11 forwarding, and no shared connections;
- no `ssh_config` and no agent: only the named key.

The inventory cannot change this route, and every run's ledger entry records it
(`jump_routes`).

What does not go through a jump host:
- **WinRM and PSRP hosts** in such a zone are refused, with the reason
  `segment_no_route`. Windows hosts reached over OpenSSH work.
- **Network scans** (nmap, Nuclei) skip these hosts, and `network discover` refuses a sweep that
  overlaps the zone. The controller cannot see the zone, so a sweep would wrongly mark its hosts
  as gone.
- **Semaphore**: runs with these hosts happen on the controller, not on Semaphore.

Zones must not overlap. A jump host may sit inside its own zone, but not behind another zone's
jump host: chained jump hosts are not supported.

A host named by DNS belongs to the zone whose `fqdn_suffixes` it falls under; the longest suffix
wins. Only a name under no suffix is placed by the controller's DNS answers, and answers in two
zones are refused as two routes. IPv4, IPv6 and named targets all work through a jump host.

Check the setup without connecting anywhere:
- `crowdsentinel posture segments status` (MCP: `posture_segments_status`) lists each zone, its
  jump host, and anything that would stop a run: a jump host key not in known_hosts, a key file
  that is missing or readable by others.
- `posture doctor` shows the same.
- `posture inventory resolve` shows each admitted host's route.

On a jump host, give posture's key forwarding rights only, for example
`restrict,port-forwarding ssh-ed25519 AAAA...` in its `authorized_keys`.

## Sizing the controller

Posture works on 10 hosts at once by default (`executor.ansible_runner.forks`). That default
comes from measurements on a 6-core controller scanning 40 hosts. Ten was about 20% faster than
Ansible's usual 5; 20 added about 10% more at twice the load, because above 10 the controller
itself was the limit. Raise it on a controller with more cores.

| Layer | Per host, 10 at once |
|---|---|
| `check-access` | 0.6 s |
| `--layer triage` | 3.5 s |
| `--layer integrity` | 6 s (package ownership of setuid files is looked up in one command per host) |

Posture's own process stayed near 100 MB. Package scans (`os_packages`) depend mostly on the
size of the vulnerability databases and the number of packages.

### SSH connections

Every SSH login costs a handshake, and on a busy controller or target that gets slow: on a
loaded lab VM a login took 1.4 s instead of 0.2 s, and a full scan of one host went from 12 to 34
minutes. Two settings in `posture.yaml` control how many logins a run makes:

```yaml
executor:
  ansible_runner:
    pipelining: true             # default
    ssh_connection_reuse: false  # default
```

- `pipelining` (on by default): Ansible sends each module over the SSH session's input instead of
  creating a temporary directory on the target, uploading the module and running it. One login
  per module run instead of about six; modules that copy files still upload them. It needs sudo
  without `requiretty`, which posture already requires (it asks for no terminal and runs
  `sudo -n` only). Turn it off only for a host that cannot work with it. On the ansible_runner
  executor it is forced over anything an inventory says; a Semaphore executor gets it as a group
  variable, like posture's other connection settings there.
- `ssh_connection_reuse` (off by default): a run's connections to a host share one SSH connection.
  - Its socket sits in a directory posture creates for that run alone (mode 0700), in
    `/run/user/<uid>`, or in `/tmp` when that is missing or not private. The place is fixed and
    never taken from the environment. Posture never uses a socket it did not create for the run.
  - When the run ends (it succeeded, failed, timed out or was cancelled), posture closes the
    connections and removes the directory. If posture itself is killed, each connection closes
    itself 60 s after its last use (a playbook left running keeps it until that playbook ends),
    and the empty directory stays until logout (`/run/user`) or reboot (`/tmp`).
  - Runs through jump hosts never reuse connections: two routes can lead to the same address.
  - The trade-off: while a run lasts, another process running as the same user could use the
    connection, or put its own in its place, and so read or forge what posture sees on that host.
    It needs no key to do that. This is why the setting stays off unless you turn it on.
  - In an execution environment the socket stays inside the run's container. A Semaphore
    executor ignores the setting. The ledger's `run_started` entry says
    `ssh_connection_reuse: true` for runs that used it.

Measured on the lab (19 `stat` calls, posture's package-file check):

| Settings | Time | SSH logins |
|---|---|---|
| neither (before) | 33 s | 114 |
| `pipelining` | 10 s | 21 |
| `pipelining` and `ssh_connection_reuse` | 6 s | 1 |

## Quickstart (the guided way)

New to posture, or onboarding a fresh controller? `quickstart` asks a short series of questions,
writes the two source-of-truth files from your answers (`scope.yaml` and `setup.answers.yaml`), and
then - only if you confirm - imports the scope and converges the controller. No host is contacted and
no secret is read while it writes the files. Re-running `setup` afterwards changes nothing already in
place.

```bash
crowdsentinel posture quickstart                 # asks questions, writes the files, offers to apply
crowdsentinel posture quickstart --write-only    # just write scope.yaml + setup.answers.yaml, review them
crowdsentinel posture quickstart --out ./cfg     # where to write (default: ./posture-config)
```

It covers install mode, the scope (authoriser, validity window, included CIDRs/DNS suffixes/AD OUs,
exclusions, whether network scanning is allowed), the inventory source (a dynamic inventory fills a
whole CIDR), host-key trust (a host CA that signs every host key, or a known_hosts file), remediation
on/off, the feed-refresh schedule, and whether to wire the AI/MCP flow. The one thing it cannot do
from the controller is place the scan account's **public** key on your hosts - that stays your
provisioning's job. Prefer to drive it by hand instead? The step-by-step is below.

## A first run

```bash
# 1. The scope: copy the example `setup` wrote, fill it in, import it
cp ~/.crowdsentinel/posture/config/scope.yaml.example my-scope.yaml
crowdsentinel posture scope import my-scope.yaml

# 2. The inventory: Ansible inventory files named in posture.yaml (inventory.sources); see what
#    the scope admits
crowdsentinel posture inventory resolve all
```

The inventory names, for each host, the account and the private key posture logs in with. Setup
made the scan key; its public half (`~/.crowdsentinel/posture/ssh/id_ed25519_scan-linux.pub`) goes
into that account's `authorized_keys` on each host, and the host's key into posture's
`~/.crowdsentinel/posture/ssh/known_hosts`. Without `ansible_ssh_private_key_file` posture offers no
key and the login is refused:

```yaml
# ~/.crowdsentinel/posture/config/posture.yaml (added to what setup wrote)
inventory:
  sources:
    - /home/me/inventory.yml

# /home/me/inventory.yml
all:
  children:
    linux:
      hosts:
        web01:
          ansible_host: 192.0.2.10
          ansible_user: scanner
          ansible_ssh_private_key_file: ~/.crowdsentinel/posture/ssh/id_ed25519_scan-linux
```

```bash
# 3. Readiness, the pinned scanners and the vulnerability data
crowdsentinel posture doctor
crowdsentinel posture tools install
crowdsentinel posture data refresh

# 4. Reach the hosts (read-only), then scan them
crowdsentinel posture check-access group:linux
crowdsentinel posture scan group:linux --layer os_packages --layer config

# 5. Findings, with KEV, EPSS and SSVC prioritisation and due dates (BOD 26-04, PCI DSS or your own)
crowdsentinel posture findings list -o table

# 6. Remediation: the fix for every finding, then plan (check mode), approve, apply, verify; roll back if needed
crowdsentinel posture remediate guidance --host web01 -o summary
crowdsentinel posture remediate plan group:linux --kev
crowdsentinel posture remediate show <plan-id>
crowdsentinel posture remediate approve <plan-id> --sha256 <sha256> --key ~/.ssh/approver_ed25519_sk
crowdsentinel posture remediate apply <plan-id>
crowdsentinel posture remediate verify <plan-id>
```

Every command takes `-o json|table|summary`.

**Scan layers** (`--layer`, repeatable):
- `os_packages`: missing security updates. Trivy and Grype on Linux, Microsoft's security updates on
  Windows, VuXML on FreeBSD. On Linux the same scan also takes a full software inventory with
  posture's pinned Syft (install it once: `crowdsentinel posture tools install syft`). Syft is copied to
  a temporary directory on the host, run there without network, and removed. It lists what the
  package database does not: npm, pip, gem, Composer and Maven dependencies (including jars inside
  jars), the modules built into Go and Rust binaries, and WordPress plugins. A package Syft records
  with no package URL, only its type, name, version and CPE (a WordPress plugin is one), is kept
  when it has a CPE and matched by Grype through it. Trivy and Grype match that inventory on the
  controller, and the vulnerabilities land in the `app_dependencies` layer, one finding per lockfile,
  jar or binary they were found in. Components inside files an OS package installed are left to the
  OS scan, as Trivy and Grype do in their own file system scans. The inventory is kept with the host's
  other SBOMs in the posture home (never anywhere else), so `posture sbom rematch` checks it again
  when the vulnerability data changes. Only an inventory taken as root is complete: from an
  unprivileged identity it misses what that identity cannot read, so it never marks a finding fixed,
  and application findings found that way stay open until a scan as root confirms they are gone. An
  inventory that is malformed, truncated, or far smaller than the last one marks nothing fixed
  either. Settings (`posture.yaml`): `software_inventory.enabled` (default true) and
  `software_inventory.timeout_seconds` (per host, default 1800, enforced on the host).

  Limits: Syft is installed for the controller's own CPU type only, so hosts of another CPU type
  are reported as not inventoried. Components inside a file an OS package installed are left to the
  OS scan even when the package comes from a third-party repository whose packages the
  distribution's vulnerability data does not cover.
- `integrity`: leads for IR, each judged against the package manager's own record (no lists of
  programs or paths):
  - package files whose content changed;
  - SUID/SGID files no package owns;
  - SUID/SGID on a package file whose package does not set it;
  - package files made writable by every account, and files no package installed that every
    account may write;
  - programs and libraries in system folders that no package installed (under `/usr/local`, inventory);
  - what root runs or loads automatically, traced back to the packages. It works in two steps,
    so the host never decides what is looked at:
    1. The host returns the autostart files of the OS:
       - systemd: units in the folders systemd itself lists, in its own order (so an override
         counts), plus generators and shutdown and sleep hooks;
       - cron and `at`, `rc.local`, and init, profile, completion and hook scripts (network,
         kernel, initramfs);
       - PAM, the loader's preload and library folders, and NSS;
       - udev, apt and dpkg hooks;
       - inetd and xinetd, sysctl, modprobe, modules-load, binfmt, tmpfiles, logrotate, rsyslog,
         audit plugins, polkit rules, and D-Bus and desktop services;
       - the listening sockets' processes.
    2. Posture works out everything those files make root run, load or read, each in its
       mechanism's own syntax and search order, and looks up exactly those paths. For each one
       the host reports its package owner, mode, owner account, the kind of file and the path it
       really is.
       - Shell scripts are read the way the shell reads them (quotes, comments, here-documents,
         substitutions, `case` patterns, redirections), in bash's dialect and in dash's: a script
         whose shell is unknown is read in both. A shell's here-document, here-string or piped
         input is read as its code.
       - Interpreters are read with their own options (`bash -ec CODE`, `ruby -C dir`, `perl -I`).
       - tmpfiles.d lines are read with systemd-tmpfiles' own quoting, escapes and specifiers.
  - What is reported:
    - `persistence.unowned_autorun`: an entry no package installed, or a program, script or
      library it makes root run or load that no package installed. The same applies when a local
      dpkg diversion put the file in its package's place, or its content differs from its package.
    - `persistence.hijackable_autorun`: any of those, or a library folder, that another account
      may change.
    - `persistence.unowned_listener`: a listening port served by such a program, or by one no
      longer on disk, or started by such a unit.
    - `persistence.untraced_autorun` (info): code root runs that posture cannot name, such as a
      module found by searching, code read from a pipe, or a script relative to an unknown
      folder. It is reported only for entries that are not their package's own unchanged file.
    - `access.passwordless_login`: a PAM service whose auth stack lets someone in with no
      password. Posture runs every stack in `/etc/pam.d` the way libpam does (its control flags,
      includes, substacks, jumps, and the lines libpam keeps as failing ones). Each module
      returns what its source returns to someone with no password. A module posture does not
      know may return anything, and a stack counts only when it lets the caller in whatever such
      modules return. The finding names the line that decides it. It is high when that line's
      file is not its package's own, unchanged; a vendor's stack as shipped is shown as info.
    - `access.host_trust`: a trust file that lets someone log in with no password:
      `/etc/hosts.equiv`, or an account's `~/.rhosts`. Each counts only where glibc's ruserok
      would honour it: a regular file, not hard-linked, owned by root or the account, and
      writable by no one else. It is high when it trusts any host and a service lets someone in
      through it; medium for named hosts; low when no service reads it now. sshd's
      `/etc/ssh/shosts.equiv` and `~/.shosts` are reported with the condition that sshd's
      HostbasedAuthentication is on.
  - What is judged differently:
    - A settings file a package's own unchanged script reads into root's shell (`.`, `source`)
      is judged by its text. If no package installed it, it is high when it runs commands and
      info when it only sets variables. If it is a package's file changed here, it is medium when
      it runs commands.
    - Configuration that package tools generate or people keep, and units systemd generates at
      run time, are judged by what they make root run.
    - A user's own crontab is judged only by whether other accounts may change it.
    - Snaps are checked against the images snapd mounted.
  - Every limit on either step is reported, and the host is then partial, so nothing is retired
    on its account. That covers:
    - a reading cut short, or an unanswered path;
    - a file name holding a line break or a tab;
    - no list of listening sockets;
    - a scan identity other than root.
  - A listener whose program path now names a different file (a replaced or bind-mounted
    program) is reported too.
  - Known limit: a program that runs a command it is given as an argument runs code posture does
    not read. Examples are awk's `system()`, sed's `e`, `tar -I`, make, git aliases, `find -exec {}`
    and `run-parts` on a folder of its own. Posture names that program and judges it (whether a
    package installed it, whether another account may change it), but not the command inside its
    arguments.
    - These are read through: a shell's `-c`, `env -S`, `su -c`, `flock -c`, `sudo`, `nice`,
      `timeout` and the other launchers posture knows, and `watch` given a program and its
      arguments.
    - A command given to `watch` as one quoted string (`watch 'a; b'`) is not read.
    - The cron folders (`/etc/cron.hourly`, `/etc/cron.daily` and so on) are collected and read in
      their own right.

  On Debian and Ubuntu, whose package database records no file modes, posture reads them from the
  installed version's package file:
  - It fetches that file over HTTPS from the distribution's archives, or from the ones you
    configure, never from an address a host gives.
  - It reads the file only once its SHA-256 (from the host's apt lists) or the checksums dpkg
    recorded at install match. The package file must also name the same package, version and
    architecture.
  - It keeps only the modes, per package build, in the posture home. A host is judged by a kept
    reading only when its own facts match it.
  - It also counts what the package's install script and dpkg's override record set.

  Settings: `data_sources.package_downloads` (default true), and `data_sources.package_archives`
  (HTTPS roots tried first, such as an internal mirror). Plus host hardening checks.
- `config`: OpenSCAP on Linux; HardeningKitty's Microsoft baselines or CIS lists on Windows.
  - **Profile:** posture evaluates the first profile in `benchmarks.profiles` that the content
    offers. The default is CIS Level 2 Server (`cis_level2_server` on Debian and Ubuntu, `cis` on
    the Red Hat family, SUSE and Amazon Linux), then Level 1, then `standard`.
  - **Content:** the datastream for exactly the host's distribution and version. Posture uses the
    first of these that exists:
    1. its pinned SCAP Security Guide release, placed by onboarding in `/var/lib/crowdsentinel-ssg`;
    2. the host's own `scap-security-guide` package;
    3. its pinned release, sent for this scan only.
  - **Sent content:** the copy goes into a private temporary folder, which is removed when the
    evaluation ends. Install the release once with `crowdsentinel posture tools install
    ssg-content`. It is checked against its published SHA-512 and read one datastream at a time.
  - **Requirements:** the host needs the OpenSCAP scanner (`openscap-scanner`). Verdicts count in
    full only when the evaluation runs as root.
- `network`: nmap, only if the scope allows network scanning.
  - Each open port is an info finding. A clear-text service the version scan names (telnet,
    rlogin, rsh, rexec, FTP, TFTP, VNC, POP3, IMAP) is `network.cleartext.*`, at that service's
    severity.
  - nmap reports a port as `tcpwrapped` when it accepts a connection and closes it at once, and as
    `unknown` when nothing names it. Such a port takes the name nmap's own port registry
    (`nmap-services`) gives it.
    If that name is a clear-text service, the finding is `network.cleartext_possible.*`, at low
    severity. TCP wrappers in front of rsh do this, but so do a service refusing this sender and a
    firewall that completes every handshake.
  - **Ports:** every TCP port (`-p-`) at 300 packets per second, with up to 30 minutes per host.
    Set `network.all_ports: false` to scan only the `top_ports` most common ones.
  - **Nuclei:** runs on the services nmap found, on by default in its `safe` profile. That
    profile skips templates that prove a bug by sending its payload. Set `network.nuclei: false`
    to turn it off.
- `kernel`: kernel-hardening-checker on the host's kernel configuration and settings.
- `systemd`: `systemd-analyze security` for running services with little sandboxing.
- `binaries`: checksec on service executables and setuid/setgid files.
- `lynis`: posture's pinned Lynis, run from a temporary directory.
  - **As root:** it runs the full audit, every test, and each finding keeps what the test found
    (the setting, the value seen, the value Lynis prefers).
  - **As any other account:** it runs only the unprivileged tests (`--pentest`). That run is
    partial, so it retires nothing.
- `services`: posture's pinned Nuclei, run on each host against that host's own listening TCP
  sockets (from `ss`, only those on the host's own addresses: not an address it may bind but
  another host holds), from a temporary directory that is removed afterwards. It runs only the
  release's no-login network checks (tag `unauth`: Redis, PostgreSQL, MongoDB and the like answering
  with no password), never CVE, enumeration or detection templates, nor anything the network layer
  excludes. No traffic leaves the host, so the scope's network permission is not needed. Opt-in:
  it runs only when asked for (`--layer services`). The pinned Nuclei is x86_64: another host is
  reported not run. Findings: layer `hardening`, rule `nuclei-local.<template>`. Coverage is
  partial, as for the network layer.
- `ad`: Active Directory (see below).
- `bloodhound`: a SharpHound collection uploaded to your BloodHound CE (see below).

## Exporting findings

`crowdsentinel posture export -f FORMAT` hands findings to other tools and people. MCP:
`posture_export`.

| Format | What you get | For |
|---|---|---|
| `ecs` | one ECS JSON document per line, as Elasticsearch receives them | anything that reads ECS |
| `csv` | one row per finding: host, issue, package, fixed-in version, KEV, EPSS, SSVC, due date, scanners | spreadsheets |
| `ocsf` | one OCSF 1.9.0 event per line: Vulnerability Finding for CVEs and advisories, Compliance Finding for failed checks | security data lakes |
| `html` | a self-contained report: counts by severity, state and layer, then the findings table | people |
| `defectdojo` | DefectDojo's Generic Findings Import JSON: import as scan type "Generic Findings Import". The fingerprint is `unique_id_from_tool`, so a re-import updates findings instead of duplicating them. KEV and SSVC go in as tags. | DefectDojo |

- **Selection:** the same filters as `findings list` choose the findings, for example
  `--severity critical --kev --host web01 --due-within 30`. By default the active findings are
  exported.
- **Risk:** every finding carries its risk: CISA KEV, EPSS, the SSVC decision and its due date
  under `risk.sla_policy`.
- **Size:** one export holds at most 100,000 findings, and says so when more matched.
- **Where it goes:** without `--file` the export goes to standard output, for pipes, with its
  summary on standard error. With `--file` it is written there with mode 600. The MCP tool
  always writes under `<posture home>/exports/` and returns the path, size and SHA-256, never
  the content.
- **Ledger:** each export is recorded with its format, count, filters and SHA-256.

Package names, titles and paths come from scanned hosts, so they are treated as untrusted:
- in the CSV, a cell a spreadsheet would run as a formula (one starting `=`, `+`, `-` or `@`)
  gets a leading apostrophe;
- the HTML report escapes everything, runs no script, and loads nothing.

```sh
crowdsentinel posture export -f csv --kev > kev-findings.csv
crowdsentinel posture export -f html --severity critical --severity high --file weekly.html
crowdsentinel posture export -f ocsf --all-states | your-lake-loader
```

## Webhooks

Posture can tell the organisation's own systems (chat, ticketing, SOAR) what happens:

```yaml
webhooks:
  - name: soc
    url: https://hooks.example.org/posture      # http only to a loopback address
    events: [findings, approvals, rollouts, runs, scope, holds, test]
    secret_file: ~/.crowdsentinel/posture/secrets/soc-hook   # mode 600, at least 16 bytes
    min_severity: high                           # which changed findings a findings event lists
```

Event groups:

| Group | Sent when |
|---|---|
| `findings` | a scan's findings are stored: the counts, plus the new, reopened and fixed findings at or above `min_severity` (fingerprint, host, issue, severity, package; no free text from hosts) |
| `approvals` | a plan is created, approved or rejected; an approval is requested, signed or cancelled |
| `rollouts` | a rollout or ring starts or finishes, or is stopped |
| `runs` | a run finishes, a network scan finishes, a queued job fails, a scan is refused |
| `scope` | a scope is imported |
| `holds` | an IR hold is acknowledged |
| `test` | `posture webhooks test NAME` |

How delivery works:
- The events are the activity ledger's own entries, sent in order, one POST each, so nothing
  posture records can be missed.
- A new webhook starts at the end of the ledger; it never receives history.
- A failed delivery is retried with a growing wait (30 s doubling, up to an hour). Later events
  wait behind it.
- The `X-Posture-Delivery` header (the entry's SHA-256) stays the same across retries, so a
  receiver can drop duplicates.
- With `secret_file`, each POST carries
  `X-Posture-Signature: sha256=HMAC-SHA256(secret, X-Posture-Timestamp + "." + body)`.
- Redirects are not followed.

Posture delivers after every command and every queued job. `posture webhooks deliver` sends what
is waiting, and `posture webhooks status` shows what each webhook received, what waits, and its
last error.

Delivery has limits and controls:
- After a command or job, delivery takes at most about 8 seconds, and skips a webhook another
  delivery is already sending.
- `posture webhooks deliver --now` retries without waiting.
- An event a receiver always refuses (for example, too large) can be passed over with
  `posture webhooks skip NAME`; the ledger records the skip.
- A findings event lists each kind of change's 100 most severe findings, and says
  `findings_complete: false` when there were more.
- Only known detail fields are sent: error text and other host output stay in the ledger.
- Delivery never uses the environment's `http_proxy` or `https_proxy`. Set `proxy:` on the
  webhook for an egress proxy (no credentials in the URL).

If the ledger is ever rewritten under a webhook, that webhook stops. `posture webhooks reset NAME`
moves it to the end of the ledger, and the ledger records what was skipped.

MCP: `posture_webhooks_status`, `posture_webhooks_deliver` and `posture_webhook_test`.

## Triage first

When hosts may already be compromised, look first at what an attacker changes
first. The `triage` layer reads it in seconds per host, read-only, as the scan identity:

```sh
crowdsentinel posture scan all --layer triage --layer integrity   # first
crowdsentinel posture scan all --layer os_packages --layer config  # then the full layers
```

| What | Finding | Layer |
|---|---|---|
| An account other than root with user id 0 | `triage.uid0_account` (critical) | integrity (IR lead) |
| A key that may log in to a user id 0 account (one finding per key) | `triage.root_ssh_key` | integrity |
| Any sudo rule that lets an account other than root run something as root, judged by what it allows (no list of programs), from sudo's own reading of its policy (`cvtsudoers`; where the host has none, posture's simpler reader, and nothing is retired): high when no password is asked, when it is for every account, or for a service account (system user id, or a shell that cannot log in); otherwise inventory | `triage.sudo_root_rule` (high, or info) | integrity, or triage |
| An account that is an admin only through its primary group (the group's member list does not show it), or a service account in an admin group. Admin groups are the ones the sudo rules themselves name. | `triage.admin_primary_group`, `triage.service_account_admin` | integrity |
| sudo made to read a file outside its own folder, or its password check turned off | `triage.sudo_include`, `triage.sudo_no_authenticate` | integrity |
| A cron line that downloads and runs code, or runs from /tmp, /var/tmp, /dev/shm | `triage.cron_fetch_and_run`, `triage.cron_temp_path` | integrity |
| A file capability with root powers (setuid, sys_admin, dac_override, ...) | `triage.risky_capability` | integrity |
| Every other authorized key, admin (members of the groups the sudo rules name, and of docker/lxd/disk), listening socket | `triage.ssh_key`, `triage.admin_account`, `triage.listening` | triage |
| A running redis that answers with no password (from its unit's command line, config and includes, and the address and user of the process): high when it is reachable from the network with protected mode off, or runs as root; a PostgreSQL `pg_hba.conf` line with `trust` (high from the network, medium on the host). Judged from the files, never by connecting; the fix is a person's (clients need the new password) | `triage.service_no_auth` | integrity |
| A running service that runs as root although the unit its package installs names another user (`User=`): what changed it (a drop-in, or an /etc copy of the unit) is quarantined and the service restarted as its package runs it; when nothing on disk sets root any more (the change went but the service was never restarted), the fix restarts it and checks it then runs as another user | `triage.service_runs_as_root` (high) | integrity |
| sshd allowing root logins, password logins, empty passwords, host-based logins (`HostbasedAuthentication yes`) or users' `.rhosts`/`.shosts` (`IgnoreRhosts no`) | `triage.sshd_*` | hardening |

Because everything that is there now is a finding, anything new shows as `new` on the next scan,
and a webhook reports it.

Each check is its own scanner (`posture-triage-accounts`, `-keys`, `-sudo`, `-cron`, `-caps`,
`-sockets`, `-sshd`). One the scan identity cannot read leaves the others complete: a removed cron
job is marked fixed even when root's home and the sudoers files are not readable. The usual
unprivileged scan identity cannot read those, and the host is reported partial, naming what was
not read. A file that could not be read gives no findings: posture never assumes sshd's defaults
for a configuration it did not see.

Each host's collected files are judged in a process of their own, limited to 512 MB and to 5
seconds of processor time plus 2 seconds for each MiB of its largest output (a real host takes
about a tenth of a second; realistic files cost at most about 0.7 seconds per MiB), and stopped if it
waits 30 seconds, or three times its processor time, without finishing. A host whose files need
more, crafted ones, is reported failed: nothing it collected retires a finding, and the scan goes
on to the next host. A controller that cannot start a process (out of processes or open files)
judges no more hosts in that run, and reports them failed.

Each file arrives as a header carrying a marker posture chose for that run, then its content in
base64, so no file's content can pass for a header. (Nothing read from a host proves anything: a
host whose `find` or `base64` has been replaced can still lie. Triage finds what an attacker left
in the usual places, quickly.) Links are followed, as sshd, sudo and cron
follow them. Keys are read under `/root`, `/home` and the home of every account with user id 0.
When sshd reads keys from elsewhere (`AuthorizedKeysFile`, `AuthorizedKeysCommand`), or its
configuration includes files posture did not read, that family is partial. Any read error makes
a family partial, not only "permission denied". Listening sockets are read from the kernel's
`/proc/net` tables, so no extra tool is needed. File capabilities need `getcap`, and its absence
is reported.

Sudo rules are read as sudo reads them: continuations, trailing comments, tags (`NOPASSWD:` before
a list) and command aliases set to `ALL`. `Defaults !authenticate` and includes outside
`/etc/sudoers.d` are leads too. Cron lines (crontabs, `/etc/cron.d`, anacrontab and
the `cron.hourly`/`daily`/`weekly`/`monthly` scripts) count when the program, or the script an
interpreter or `source` runs, is under a temporary directory: through launchers (`sudo -u`,
`env`, `nohup`, `xargs`, ...), subshells, `sh -c '...'` scripts and `cd /tmp && ./x`, with `//`,
`/./` and `..` resolved. They also count when they pipe a download into a shell or interpreter. A
job that only cleans `/tmp` does not count. An SSH user CA (`TrustedUserCAKeys`) shows as an
observation. sshd settings are read
in every spelling (`Key value`, `Key=value`, quoted), with Includes in place; a `Match` block
that allows root, password or empty-password logins is reported as such. What posture cannot read
exactly as sshd does makes the sshd family partial instead of guessing: an Include outside the
drop-in folders, a `Match` criterion it does not model, a main file that is a link to `/dev/null`
or a folder, a drop-in name that is not ASCII. On SUSE, `/usr/etc/ssh/sshd_config` is read only
when the collector found no `/etc/ssh/sshd_config`.

## Several teams on one controller

On a shared controller, each team (tenant) works in its own posture home, under
the controller's: `<posture home>/tenants/<name>`.

```sh
crowdsentinel posture --tenant blue1 setup --answers blue1.answers.yaml
crowdsentinel posture --tenant blue1 scope import blue1-scope.yaml
crowdsentinel posture --tenant blue1 scan all
crowdsentinel posture tenants list            # every team's home, and what is wrong with any
```

`CROWDSENTINEL_POSTURE_TENANT=blue1` does the same as `--tenant blue1`.

What each team has of its own:
- its scope and inventory, so it reaches only its hosts;
- its SSH keys and known_hosts;
- its approvals: approver keys and signed requests;
- its ledger, findings, exports and webhooks;
- its systemd units and MCP client entry, named `...-blue1`. Its MCP server
  (`crowdsentinel-posture-mcp-server --tenant blue1`, which setup registers) sees that team
  only.
- its Elasticsearch stream (`<prefix>-findings-blue1`). The writer role setup creates for it,
  `<prefix>-writer-blue1`, can write that stream only. Recreate older writer keys to narrow
  them.

A team's `posture.yaml` must say `tenant: blue1`; setup writes it, and posture refuses a file
that names another team. `tenants list` flags two homes that claim the same team.

Each home downloads its own tools and vulnerability data. To fetch tools once, point each team's
`tool_store.local_mirror` at a shared mirror. The `tenants list` command is CLI only: an MCP
server never sees the other teams.

Limits:
- Teams are separated by posture, not by the operating system. All homes belong to one Unix
  user, so anyone with a shell as that user can read every team's files. Give teams their own
  Unix users (each with its own default home) when they must not be able to see each other.
- System mode serves one home and refuses `--tenant`. Install each team in user mode.
- Each team's writer role can write only that team's stream. The reader role covers every
  team's findings, for a SOC that watches them all.
- Uninstalling or purging works on the selected team's home only. Purging the controller's own
  home is refused while it still holds team homes.

## Working with incident response

Posture and CrowdSentinel's incident-response (IR) tools stay separate programs. They work together
in five ways.

**1. IR asks posture about hosts (handoffs).** During an investigation, IR writes a handoff: the
organisation's hosts it wants examined, with why, and hints (CVE ids, ATT&CK techniques,
package names). Raw IoCs are never part of it.

```sh
crowdsentinel handoff export --host ws-042="beaconing" --cve CVE-2024-3094 --package xz-utils   # IR side
crowdsentinel posture handoff import ~/.crowdsentinel/handoffs/INV-...json                     # posture
crowdsentinel posture scan handoff:INV-2026-0042            # those hosts only; scope and IR holds still apply
crowdsentinel posture handoff report INV-2026-0042 --file report.json
crowdsentinel handoff import-report report.json                                                # IR side
```

- **The report:** for each host IR named, whether posture knows it and the scope admits it, its
  active findings, each hinted CVE found on it, the installed version of each hinted package,
  and its integrity leads.
- **Back in the investigation:** it arrives as analyst notes labelled "posture context, not
  evidence".
- **MCP:** on the posture server, `posture_handoff_import`, `posture_handoffs` and
  `posture_handoff_report`. On the IR server, `export_posture_handoff`,
  `posture_handoff_candidates` (the investigation's hostname IoCs, to choose from) and
  `import_posture_report`.

**2. Posture tells IR what it did (the activity index).** With the Elasticsearch store on,
posture writes one document per finished run or network scan to
`<prefix>-activity-<tenant>`. Each document records:
- when it started and ended;
- the hosts it worked on, or the addresses a network scan probed;
- the controller's name and addresses;
- the playbook, identity and outcome.

It is sent with every findings sync.

**3. IR hunts know posture's own activity.** With `CROWDSENTINEL_POSTURE_BRIDGE=1` on the IR
server:
- every hunt marks the hits that fall inside a posture run on their host (`_posture_activity`,
  plus a summary), so hunts do not chase posture's own scanners;
- `posture_activity_check` answers "was posture on this host at this time?";
- `posture_context` gives what posture's findings say about a host, labelled as context, not
  evidence.

The same two questions from the command line (JSON out, the IR CLI's Elasticsearch settings):
`crowdsentinel handoff activity --host <name> --start <ISO 8601> [--end <ISO 8601>]` and
`crowdsentinel handoff context --host <name>`. They need no `CROWDSENTINEL_POSTURE_BRIDGE` flag (running
the command is the choice). A time that cannot be read, an end before the start or an empty host is
an error, checked before Elasticsearch is asked, not an empty answer.

IR reads posture's indices with the reader role and never imports posture's code.

**4. Posture tells IR what looks wrong (leads).** `posture leads export` writes integrity
anomalies for IR to import. See the leads section.

**5. IR holds hosts under investigation (holds).** Before collecting a compromised host's
evidence, IR holds it; posture then changes nothing there (remediation is refused, a scan needs an
operator's acknowledgement naming the investigation) until IR releases the hold.

```sh
crowdsentinel handoff hold --investigation INV-2026-0042 --host ws-042 --host 192.0.2.30 --reason "suspected credential theft"
crowdsentinel posture holds list                                     # posture sees it
crowdsentinel handoff release --investigation INV-2026-0042 --host ws-042 --evidence-collected
```

- **MCP:** `place_ir_hold`, `release_ir_hold`, `list_ir_holds` on the IR server; its instructions
  tell the assistant to hold a compromised host before collecting evidence.
- **The file:** IR writes `~/.crowdsentinel/ir/holds.json` (folder 700, file 600); the IR server
  and `crowdsentinel setup` create it empty. Posture reads it through `ir_bridge.holds_file`, which
  `posture setup` sets to that path when it writes a new `posture.yaml` in user mode. An existing
  `posture.yaml` is never changed: add `ir_bridge: {holds_file: ~/.crowdsentinel/ir/holds.json}`
  (`posture doctor` says so). In system mode posture runs as another user: name IR's file and add
  its owner to `ir_bridge.holds_owners`.

## Approver keys and the approval gate

Name the people who may approve in `posture.yaml`:

```yaml
remediation:
  enabled: true
  max_fail_percentage: 0
  approver_keys:
    - identity: alice@corp.example
      key: "sk-ssh-ed25519@openssh.com AAAA... alice"
```

With keys set, an AI client (or a script) makes a request and a person signs it:

```bash
crowdsentinel posture approvals list -o table
crowdsentinel posture approvals sign <request-id> --key ~/.ssh/approver_ed25519_sk
crowdsentinel posture approvals confirm <request-id>      # by whoever asked: an MCP client uses its tool
crowdsentinel posture approvals cancel <request-id>       # withdraw your own request
```

`approvals sign` shows the following before it signs, with anything a terminal could act on
escaped:
- the exact record being signed;
- for a plan: its hash, expiry and the packages each host will get;
- for a scope: its text;
- for setup: the answers, every file they import, and the files `posture.yaml` will point at.

It then asks you to type part of the request id. To sign elsewhere, use the `sign_anywhere`
command that came with the request (`ssh-keygen -Y sign -n crowdsentinel-posture-approval`).

What setup's signature covers:
- the answers;
- the content of the files they import (scope, known_hosts or host CA), which are used as signed;
- the SHA-256 of the files `posture.yaml` will point at (JWT key, TLS, CA bundles, inventories),
  checked again just before setup runs. Posture reads those files whenever it runs, so whoever can
  write them later still can. A directory or a file over 1 MiB is listed as "unreadable" rather
  than hashed: the signer sees that, and it is not pinned;
- where setup writes.

Setup over the gate is user mode only.

## Due dates: SLA policy packs

`risk.sla_policy` chooses how due dates are set. Fixed findings, and findings under an exception,
have none. Choose one of:
- `bod-26-04` (the default): CISA BOD 26-04 timelines, from KEV, public exposure and SSVC points.
- `pci-dss-4`: PCI DSS v4.0.1, Requirement 6.3.3.
  - Critical vulnerabilities are due one calendar month after the start. What counts as critical
    follows your risk ranking (Requirement 6.3.1): `sla_pci.critical_severities` (default
    `[critical]`), and a CISA KEV listing (`critical_kev`, on by default).
  - Everything else is due after `sla_pci.other_days`: the time frame the standard leaves to you.
    Until you set it, those findings have no due date; posture does not invent one.
- `custom`: your own days by SSVC decision and by severity. The sooner applies, and a KEV
  catalogue due date when that is sooner still.
- `none`: no due dates.

```yaml
risk:
  sla_policy: pci-dss-4
  sla_pci: {critical_severities: [critical], critical_kev: true, other_days: 90}
# or
risk:
  sla_policy: custom
  sla_custom:
    by_decision: {act: 2, attend: 14, "track*": 45, track: 120}
    by_severity: {critical: 7, high: 30}
```

Posture does not know when a patch was released. The clock starts at the finding's first
sighting, or at its KEV listing when that came first. Scan at least as often as your shortest
window, so the two stay close.

Under `pci-dss-4` and `custom`, vulnerabilities that are not CVEs (GitHub, OSV or distro advisories)
get a due date from their severity too; BOD 26-04 is CVE-only.

`findings list --due-within DAYS`, exports and the MCP findings query all use the chosen policy.

## Exceptions: risk acceptance, VEX and false positives

An exception says that certain findings are accepted, or do not apply, until a date. Each one
records:
- why (`--justification`);
- who owns the risk (`--owner`);
- what compensates for it (`--compensating`);
- when it ends (`--until`, mandatory, at most 365 days ahead).

```sh
# exact findings
crowdsentinel posture exception request --finding FINGERPRINT --justification "..." --owner "platform team" --until 2027-03-31
# an issue on some hosts, in one package
crowdsentinel posture exception request --issue CVE-2024-3094 --selector group:web --package xz-utils \
    --justification "..." --owner "platform team" --compensating "egress filtered" --until 2027-03-31
crowdsentinel posture exception show ID              # the record, its SHA-256 and the findings it matches now
crowdsentinel posture exception approve ID --sha256 HASH   # a person at the terminal (or --key with approver keys)
crowdsentinel posture exception list
crowdsentinel posture exception revoke ID --reason "..."   # the findings reopen at once
```

Kinds: `accepted` (risk acceptance, the default), `not_affected`, `false_positive`.

A request changes nothing. The approver is shown what it covers: its issues, its hosts ("every
host" when no selector was given), its packages ("every package" when none was named), and how
many findings it matches now. Once a person approves it, the findings it names take its kind as
their state, until it ends:
- they leave active views, remediation plans, SLA counts and webhooks' active counts;
- a new finding the rule covers (a new host in the selector, say) is excepted when it arrives;
- an excepted finding that a complete rescan no longer sees becomes `fixed`, as any other;
- when the exception expires or is revoked, its findings are `reopened`, and the ledger records
  it. Expiry is checked before and after every command, before every MCP tool call, after every
  job, and by the store at every import.

Exports mark them too:
- ECS documents carry `posture.exception_id`, `posture.exception_until` and, for `not_affected`,
  `posture.vex_status`;
- OCSF marks them suppressed;
- DefectDojo imports them as inactive, tagged with the exception.

### VEX

```sh
crowdsentinel posture vex import vendor.openvex.json --owner "security architecture" --until 2027-02-28 [--selector ...]
```

Posture reads OpenVEX, CycloneDX VEX and CSAF VEX (JSON):
- each `not_affected` statement whose product is a package URL (purl) becomes a rule: that CVE,
  in that package of that ecosystem (`deb:openssl`), at that version when the purl names one, on
  every host or on the selector's hosts;
- a statement without a CVE id, or whose product is not a purl with an ecosystem and a name, is
  skipped and counted. It never widens to "every package";
- statements of any other status change nothing, and are counted in the output;
- the result is a `not_affected` exception request, approved like any other;
- the document is kept verbatim with the request, as its evidence.

### Over MCP

An AI client can use:
- `posture_exception_request`, `posture_vex_import`, `posture_exceptions`,
  `posture_exception_show`;
- `posture_exception_revoke`: revoking hides nothing, so it needs no approval.

Approval goes through the approval gate:
- the client calls `posture_exception_approve_request`;
- a person signs with their approver key (`remediation.approver_keys`);
- the client calls `posture_exception_approve`.

Without approver keys, an exception cannot be approved over MCP.

## Asking about the fleet

Read-only views over what posture knows (CLI, and MCP for an AI client):

| Question | CLI | MCP |
|---|---|---|
| Which scanner covers which layer and platform, and which version is installed? | `posture scanners` | `posture_scanners` |
| What matters most on this host? Its findings by layer, top actions (KEV first, then SSVC, severity, EPSS), integrity leads, last scans | `posture host-summary HOST` | `posture_host_summary` |
| Which hosts does this CVE, check or package affect (the blast radius)? | `posture exposure --issue ID` or `--package NAME` | `posture_exposure` |
| What does posture's data say about this CVE (KEV, EPSS, SSVC points), and where is it? | `posture vuln CVE` | `posture_vuln_lookup` |

## Kibana dashboards

`posture kibana-objects` (MCP `posture_kibana_objects`) writes Kibana saved objects for
posture's indices. Import them under Stack Management > Saved Objects. They contain:
- data views over the findings and activity streams;
- saved searches for active critical and high findings, findings in CISA KEV, findings past
  their due date, and posture's own runs;
- a "CrowdSentinel posture" dashboard with the four searches.

They use saved searches only, so they import into any Kibana 8.x. Tested by importing into Kibana
8.17.2 and opening the dashboard on the lab's findings.

## Preparing targets (onboarding)

Setup prepares the controller only. Making Linux hosts scannable and patchable changes them, so
it is a plan like any remediation: planned, approved by a person, then applied.

```yaml
onboarding:
  scan_user: posture-scan                # created if missing
  scan_public_key_file: ~/.crowdsentinel/posture/ssh/scan.pub
  patch_user: posture-patch
  patch_public_key_file: ~/.crowdsentinel/posture/ssh/patch.pub
  patch_key_from: ["192.0.2.10/32"]      # the controller's addresses (optional; recommended)
  ssh_user_ca_file: ~/corp-user-ca.pub   # optional: the organisation's SSH user CA
```

The inventory names, per host or group, the organisation's own admin account posture uses to
prepare the host: `posture_onboard_user` and `posture_onboard_private_key_file`. It must be able
to run `sudo -n`.

```sh
crowdsentinel posture remediate plan group:linux --layer onboard   # a read-only check, as the admin account
crowdsentinel posture remediate show PLAN                          # every host's exact script
crowdsentinel posture remediate approve PLAN --sha256 HASH         # (or a change ticket, or the approval gate)
crowdsentinel posture remediate apply PLAN
crowdsentinel posture check-access group:linux                     # as the new scan account
```

What the script does, as root, on each host that needs it:
- **Accounts:** creates the scan and patch accounts if missing, with no password (`*`), so only
  key logins work. Each gets exactly one authorized key, with `restrict`; the patch key may also
  be limited to `patch_key_from`.
- **Benchmark content:** where the host lacks it, the script installs the OpenSCAP scanner
  (`openscap-scanner`) from the host's own repositories. A failed install is reported but does not
  stop onboarding. It also places posture's pinned SCAP Security Guide datastream for exactly the
  host's distribution and version at `/var/lib/crowdsentinel-ssg`:
  - The plan names the file and its SHA-256, and the script checks it on the host before
    installing it.
  - The file and its folders must be root's own; posture never writes through a link.
  - Install the release once on the controller: `crowdsentinel posture tools install ssg-content`.
- **Scan account's sudo rule:** `/etc/sudoers.d/crowdsentinel-scan` lets it run exactly the
  OpenSCAP evaluation posture runs, `oscap xccdf eval --progress --profile <profile>
  <datastream>`, and nothing else. It covers the configured profiles, and both the host's own and
  the placed SCAP Security Guide content. With the placed content, an unprivileged scan account's
  benchmark verdicts count in full.
- **Patch account's sudo rule:** `/etc/sudoers.d/crowdsentinel-patch` lets it run anything as
  root without a password. Ansible's privilege escalation needs that, so the patch key is the
  guard. Keep it on the controller only, and limit it with `patch_key_from`.
- **SSH user CA:** with `ssh_user_ca_file`, and where the host's sshd reads `sshd_config.d`, it
  sets `TrustedUserCAKeys`. sshd must accept the result (`sshd -t`), or the change is removed.

The script stops before changing anything if the host's existing sudoers does not validate
(`visudo -c`). Each sudoers file is checked with `visudo -cf` before it is installed. The plan
says what each host will change, and warns when a host has no SCAP content, no Python 3.8 or
later, or no `sshd_config.d`. A host that already matches needs nothing.

Over MCP: `remediate_plan` with `layer: onboard`, then the usual approval and `remediate_apply`.

## Snapshots before patching

Hosts whose patching must be reversible can get an LVM snapshot first:

```yaml
remediation:
  snapshots:
    lvm: true
    mount: /                         # the logical volume behind this mount is snapshotted
    size: 10%ORIGIN                  # or an absolute size: 2G, 500M
    for_criticality: [high, critical]
```

For each host whose `posture_criticality` is listed:
- the apply takes the snapshot after every check has passed and before any package changes. If
  it cannot be taken (the mount is not on LVM, the volume group has no space), the host is left
  untouched;
- a listed host is refused when `lvm` is off: it needs a snapshot method;
- the apply result names the snapshot (`snapshot: vg/posture-...`, `snapshot_of`).

The host's kernel needs device-mapper snapshots (`dm_snapshot`, part of every LVM setup);
without it the snapshot fails and the host is left untouched, with that reason.

Restoring is a person's step: `lvconvert --merge vg/posture-...`, then a reboot (for a volume
that is not in use, unmount it, merge, and mount it again). Once you are
satisfied with the change, remove the snapshot with `lvremove vg/posture-...`, because a full
snapshot becomes invalid. Configuration plans are not snapshotted.

## Every finding has a fix

`posture remediate guidance` (MCP `posture_fix_guidance`) gives, for each active finding (most severe
first, or exactly `--finding <fingerprint>`):

- the change to make, in plain words;
- the commands a person runs on the host as root or an administrator. Values come only from the
  finding's own fields (a path, an account, a key's fingerprint, a port) and are quoted for the
  shell, so a crafted file name cannot run anything when the command is pasted;
- when posture makes the change itself, the plan that does it: the exact
  `posture remediate plan host:<host> --layer <layer> --finding <fingerprint>` command and the
  matching MCP `remediate_plan` call. Otherwise, why it is left to a person.

`posture findings show <fingerprint>` (MCP `posture_finding_show`) includes the same fix. A tool's
own advice (Lynis's suggested solution, a Nuclei template's remediation and reference link) is kept
with its finding as untrusted text: shown to the reader, never turned into a command.

```bash
crowdsentinel posture remediate guidance --host web01 -o summary     # the commands, one finding at a time
crowdsentinel posture remediate guidance --layer integrity -o table  # one line each, with the plan to use
crowdsentinel posture remediate guidance --finding 0844c1cf3c110634 -o json
```

Which plan makes which fix:

- package vulnerabilities: `--layer os_packages` on Linux, `--layer os_patches` on Windows;
- failed benchmark rules: `--layer config` (the host's own OpenSCAP writes the fix);
- what posture's own Linux checks find (the integrity, hardening and triage layers) and clear-text
  services: `--layer integrity`, the host fixes below;
- what the Windows autostart check finds: `--layer integrity` on Windows hosts; a failed Windows
  baseline check: `--layer config` on Windows hosts (below);
- what the pfSense check finds: `--layer config` on pfSense hosts (below);
- an application's libraries and Active Directory: the commands to run (an application changes
  through its own release process; posture never writes to AD).

## Host fixes

`posture remediate plan --layer integrity` (MCP `remediate_plan` with `layer: integrity`) fixes what
posture's own Linux checks found: the integrity, hardening and triage layers, and clear-text
services the network layer found. It disables, quarantines or restores from the package. It never
deletes anything, and every change has an undo. The plan goes through the same approval,
maintenance window, rings and verification as any other. Only findings posture's own scanners
reported are planned: an imported batch never chooses what posture changes on a host.

- **What it fixes:**
  - SUID/SGID bits a package does not set, or on a file no package owns, are removed.
  - Write for everyone is removed from files any account may write; a folder everyone may write
    gets the sticky bit.
  - Write for group and others is removed from autostart files, and from what root runs or reads
    through them, when another account may change them.
  - Autostart entries, trust files (`/etc/hosts.equiv`, `~/.rhosts`, `~/.shosts`) and the
    programs, scripts and libraries root runs or loads that no package installed are moved into
    `/var/lib/crowdsentinel-quarantine/<plan>`. That folder is root-only, the files there are mode
    000, and a manifest records each file's mode and owner. A unit is stopped and disabled first;
    a unit file over a packaged unit of the same name is moved without stopping that name (the
    packaged unit runs on); a systemd drop-in makes systemd reload.
  - A PAM file that lets someone in with no password loses only the line that does (other PAM
    files may include it), and only when posture's login judge then finds no way in with no
    password, every login a password module grants still works (each module judged on its own:
    a local account is not sssd's), and every service that let someone in with a secret still
    does; otherwise (a control that jumps over `pam_deny` on every return, for one) a person
    changes it. A PAM module's lines are disabled under the same rule (an account, session or
    password line only when it is optional, and only while every service's account, session and
    password stacks still let someone through, read as libpam runs them), and a stack the judge
    cannot follow is never changed. A disabled PAM line is followed by a counted no-op
    (`[default=ignore] pam_permit.so`), so every jump over it still lands where it did.
  - A PAM module or program no package installed: the PAM lines that load or run it are disabled
    first, then it is quarantined. Posture's own login judge reads the PAM stacks before and after:
    an edit that would let anyone in without a password where they could not before (a jump that
    would now skip a deny line) is refused.
  - A file that differs from its package (a replaced library, a changed PAM file) is put back from
    the package (`apt-get install --reinstall`, `dnf reinstall`). The changed copy is kept in
    quarantine. A configuration file is moved aside first, so the package writes its own again.
    If the package cannot be reinstalled, the file is left as it was.
  - Lines are disabled (commented out with posture's mark and the plan id, never removed) in:
    - a cron file, for a line that downloads and runs code or runs from a temporary folder;
    - an account's `authorized_keys`, for a key that logs in as root;
    - a sudo file, for a rule that gives root with no password, to every account or to a service
      account (found through aliases and continued lines; `visudo` checks the file and then the
      whole policy, and the old file comes back if it refuses);
    - an apt source, for `trusted=yes` and the other insecure options; a dnf repository gets
      `gpgcheck=1` or `sslverify=1`;
    - `sshd_config`, which gets the safe value first (sshd keeps the first value it reads), or, in
      a Match block, the safe value in place of the line; `sshd -t` checks it and sshd reloads.
    A sudo edit that would take posture's own patch account's `NOPASSWD: ALL` rule is refused.
    Each edit is computed on the controller from the bytes the check read and proved with the
    scanner's own code: if the scanner would still report the finding, the edit is refused.
  - An account with user id 0 other than root is removed from `/etc/passwd` and `/etc/shadow` (its
    lines are kept for the undo; its home and groups stay). It may be one an admin made on purpose,
    so this is done only when you pick its finding by fingerprint; keep a wanted one with an
    exception. An account with no password is locked. An account that is an admin only through
    its primary group gets `users` as its primary group; a service account is taken out of the
    admin group. File capabilities are removed.
  - The unit serving a clear-text port is stopped and disabled (not when inetd serves it, with
    other services). The processes of an interpreter serving a port for a script no package
    installed are stopped; any other packaged service is left to its unit's own finding.
  - Programs no package installed that are not part of an autostart path may be an admin's own
    tools. They are fixed only when you pick them by finding fingerprint.
- **Never touched:**
  - a file a package owns is never quarantined: the plan's check reads each target's package, so
    a planted name cannot make it move a system file;
  - a shared library a running program has loaded (`/proc/*/maps`, posture's own session aside),
    or that a configuration under `/etc` still names (by its path or file name, or by its bare name
    on a line that loads something, such as a PostgreSQL `shared_preload_libraries` setting), is
    never quarantined: moved, that service would not start again. The plan names the program or
    file, and you change that first. A library `/etc/ld.so.preload` names (its line goes with it)
    and a PAM module (it moves only once no PAM line loads it) are judged by those rules instead;
  - when the finding is a service moved to root, the quarantined drop-in or `/etc` copy of its unit
    restarts that service (only when it is running; for a template drop-in, the instance that runs; a
    drop-in several flagged services share restarts each). The file must be directly in
    `/etc/systemd/system` or `/run/systemd/system` (or a drop-in folder there), and systemd on the
    host must say it applies to that service (its `FragmentPath` or `DropInPaths`); otherwise it is
    left to a person. It counts as running again only when it is
    still active a few seconds later as the same process, with no automatic restart meanwhile;
    otherwise the file is put back. If it then still runs as root, the step says so (something else
    makes it). Any other drop-in is moved with no restart: it no longer applies at the next start. Any
    other `/etc` copy of a packaged unit is moved and its unit restarted as before, unchecked;
  - root, posture's own scan and patch accounts and the account it logs in as are never locked or
    moved;
  - an SSH key posture logs in with is never disabled. Posture knows them from the `.pub` file
    beside each key file the inventory names (`ansible_ssh_private_key_file`,
    `posture_patch_private_key_file`, ...); on a host where it cannot tell, root's keys are left to
    a person.
- **What it leaves to you, with the reason:** a local dpkg diversion, a listener with no service
  behind it, a service inetd runs, and a sudo rule posture cannot find in `/etc/sudoers` or
  `/etc/sudoers.d`. `posture remediate guidance` gives the commands for each.
- **Safety on the host:**
  - Each step first checks that its target is still exactly what the plan saw (inode and
    SHA-256, an account's id, its primary group). If it changed, the step is skipped. A file is
    changed through a descriptor opened on it and checked (`/proc/self/fd/N`), so a path swapped
    for a link changes nothing; new bytes are staged in the quarantine folder and moved over the
    path. A file is moved, and a folder's mode changed, from inside its folder, entered and
    checked by device:inode, so an account that owns a folder above cannot send the move
    elsewhere.
  - A PAM module is moved only when no PAM line loads it any more, by any name or link; a
    package is reinstalled at its installed version, or, when the archive no longer offers that
    version, at the version it offers (the plan says so, and the undo then leaves the newer
    package). Capabilities are dropped with `setcap` on the file named from inside its checked
    folder.
  - Edits run first (a PAM line comes out before its module moves), then mode changes (before an
    account change rewrites `/etc/passwd`), then moves and package copies, then accounts, then
    units and processes.
  - The quarantine folder must be root's own and never a link.
- **Review:** `posture remediate show <plan-id> --script <host>` shows the fix and the undo script.
  Each edit is also shown as a diff (`changes`). Both scripts' SHA-256s are in the approved plan.
  MCP withholds the scripts and diffs (they hold host text) and gives their sizes.
- **Verify:** `posture remediate verify` rescans the layers that report what the plan changed
  (integrity, and triage or network when the plan addressed their findings).
- **Undo:** `posture remediate rollback <plan-id>` makes the undo a plan of its own, approved
  again. It runs in reverse order: a program comes back before the unit that starts it, units are
  re-enabled and restarted as they were, edited files get their exact old bytes back, accounts
  get their old lock, expiry and groups, and capabilities are set again. It acts only on steps the
  fix recorded as done, and only on the very file the fix left; it gives rights back (set-id,
  write, capabilities) only where every folder above is root's own and no other account may write
  it, and says so otherwise. A stopped process is not started again: whatever starts it does so
  once it is back.

```bash
crowdsentinel posture remediate plan host:web01 --layer integrity
crowdsentinel posture remediate show <plan-id> --script web01
crowdsentinel posture remediate approve <plan-id> --sha256 <sha256> --key ~/.ssh/approver_ed25519_sk
crowdsentinel posture remediate apply <plan-id>
crowdsentinel posture remediate verify <plan-id>      # rescans the layers the plan changed
crowdsentinel posture remediate rollback <plan-id>    # if needed: an undo plan, approved again
```

### Windows host fixes

On Windows hosts (a selection of Windows hosts only: a plan holds hosts of one platform),
`posture remediate plan --layer integrity` fixes what the Windows autostart check found, as the
host's Windows patch identity, never deleting, with an undo for every change:

- **A program without a valid signature** (started by an autostart entry, or dropped in a system
  folder), **or a system program replaced by a copy of another:** a file Windows protects
  (`SfcIsFileProtected`, such as a replaced logon-screen program) is only put back by System File
  Checker from the component store, and its entries stay. An unsigned file moves only when an
  administrator's check also finds it not validly signed (NotSigned, HashMismatch, NotTrusted, or
  UnknownError with a signer: a certificate Windows does not trust); valid, or not confirmed,
  changes nothing. A program that is all a Userinit or Shell value lists stays, as does the value
  (either change could stop anyone logging on). Otherwise the
  entries that start it are disabled first: a service's start type is set to disabled and the
  service stopped; a Run-style value is removed, or only that program is taken out of a value that
  lists several (Winlogon's `Userinit`, LSA packages), never leaving it empty; a scheduled task is
  disabled; a startup-folder file is moved aside. An entry is changed only when the program is the
  first path Windows tries for it. Then the file is moved into
  `C:\ProgramData\CrowdSentinel\Quarantine\<plan>`, owned by Administrators and open only to
  SYSTEM and Administrators (refused when another account owns it or it is a link), with its
  descriptor recorded.
- **Whose entries change.** An entry is changed only when Windows reaches the flagged program
  for it (the paths it tries first are missing on the host). A program that is one account's own
  logon shell stays when only that account's registry starts it; a program any other entry starts
  is fixed, and the plan says that account's Shell value needs fixing by hand. Only a descriptor's
  DACL is ever written (never its owner, which Windows refuses to set to another account), and a
  file put back gets it again in its own folder, so its inherited entries come from there.
- **Something an account that is not an administrator may change** (a program, its folder, a
  folder of the machine PATH or a startup folder, a service's registry key or its own
  descriptor): write is taken from those accounts and read and run stay. The new descriptor is
  computed on the controller and proved with the check's own ACL code; the DACL becomes protected
  so a parent cannot give the write back. A drive's root is never changed. A missing folder of the
  machine PATH another account may create is taken out of the PATH.
- **A program redirected** through Image File Execution Options or silent-exit monitoring: the
  value that redirects it is removed.

Two read-only runs as the patch identity come first: the autostart check's own collector reads
every entry (as an administrator, so every task and WMI subscription too), the controller works out
which entries start what each finding names, and a second run reads each target as it is now (a
file's SHA-256, descriptor and protection; a value's data; a service's start type and descriptor; a
task's state). Each step on the host first checks its target is still what the plan saw; the
scripts are ASCII only (host values travel in base64); a file moves out of, and back into, its
folder only while posture holds a file of its own open there (NTFS lets no folder above an open
file be renamed or replaced), and a file moved that is not the one the plan saw stays in
quarantine for an administrator; the quarantine folders are created already closed, and only
SYSTEM's and Administrators' files in them are trusted; the undo acts only on steps the fix recorded,
while the target is still as the fix left it, never through a junction. Entries
posture does not change (WMI subscriptions, startup scripts, LSA packages ...) are named in the
plan's notes with what to do. The scripts are PowerShell; `remediate rollback` makes the undo a plan
approved again.

### Windows baseline

`posture remediate plan --layer config` on Windows hosts sets each failed registry check of the
configured baseline (HardeningKitty's Microsoft or CIS lists) to the list's recommended value, the
way HardeningKitty's own apply mode writes it (a number as a DWORD, the joined values as a
multi-string, its exceptions as strings). The check comes from posture's pinned list, never from
the finding's text. Settings HardeningKitty leaves to Intune are never written; the administrator
checks (audit policy, user rights) are left to a person with the commands. The value as it was is
kept, and the undo writes it back or removes a value that was not there.

### pfSense fixes

`posture remediate plan --layer config` on pfSense hosts (declared FreeBSD; a selection of them
only) fixes what the pfSense check found, through pfSense's own configuration code, as the patch
identity:

- a WAN rule that passes any source to anything is disabled (kept, as the GUI disables it), but
  never when posture's own SSH session comes in on that rule's interface or through a tunnel
  (OpenVPN, WireGuard, IPsec and the like, whose own traffic may come in by that rule), or when
  that cannot be told;
- the web interface moves to HTTPS when a certificate is configured (not on its default port with
  the anti-lockout rule off, where 443 may not be let in), and the filter reloads with it;
- SNMP with the community `public` is turned off;
- SSH takes keys only when an administrator (uid 0, `page-all`, or a member of a group granting it)
  holds a key.

A read-only check reads each target with the host's own PHP first (a rule's SHA-256 and tracker,
the certificate, the keys) and runs the pfSense check's own reader again: a rule is planned only
while the check still finds it there. The fix, PHP written by posture, checks each rule is still
byte for byte what the plan saw and has the same tracker in the live configuration, records the
step under `/cf/conf` before it changes anything (no record, no change), saves with
`write_config()` (pfSense keeps the previous revision in its own history), reads each change back
from the saved `config.xml` and reloads what changed. The undo acts only on recorded steps, and
only while each setting is still as the fix left it, and clears the records it acted on.

Left to a person, with the steps: an account that accepts the factory password (posture never
chooses a password), a WAN rule that opens the firewall's own web interface or SSH (how it is
managed from outside: limit its source first), and the anti-lockout rule of a one-interface
firewall (turning it off can lock you out).

## Windows updates

`posture remediate plan --layer os_patches` (MCP `remediate_plan` with `layer: os_patches`) plans
Windows updates from the Windows vulnerability findings (`posture scan --layer os_packages` on a
Windows host, from Microsoft's MSRC data). The plan goes through the same approval, maintenance
window, rings and verification as a Linux plan.

- **One update per host.** Windows updates are cumulative: a host needs only the newest KB its
  findings name (the one with the highest fixed update revision on its build line), and that
  update fixes every older finding too.
- **Microsoft's own file, never downloaded by posture.** Download the KB from the Microsoft Update
  Catalog (the plan names it and gives the search link) into `<home>/updates/windows/`. Microsoft
  names each file with its SHA-1 (`windows10.0-kb5070884-x64_<sha1>.msu`). Posture uses a file only
  when its content matches that SHA-1 and the KB is the one planned. The plan pins its SHA-256.
  This also works on hosts with no route to Windows Update or WSUS.
- **A Windows patch identity.** On each host, `posture_patch_user` is an administrator account
  (a domain account, so Windows does not filter its token over the network) and
  `posture_patch_password_file` holds its password, over PSRP with the certificate checked. It runs
  only the `remediate_windows_*` playbooks, and nothing else runs them.
- **Check (read-only).** The check confirms an elevated token, the architecture, free space (at
  least 4 GB or three times the file), no restart already pending, the KB not yet installed, and
  the Windows Modules Installer service not disabled.
- **Apply.** Posture checks the file again against the plan, copies it to a private folder on the
  host, and checks it there again: the SHA-256, and a valid Authenticode signature whose signer's
  organisation is exactly Microsoft Corporation and whose chain ends at one of Microsoft's code-signing
  roots (Microsoft Root Certificate Authority 2010 or 2011), not merely at any root the host trusts.
  It hashes the file once more while holding it open against changes, expands it into its `.cab`
  packages (DISM does not service a `.msu` online on Server 2022), checks each package's Microsoft
  signature, adds them with DISM (`Add-WindowsPackage -NoRestart`, the servicing stack's first), and
  removes the folder. The host must report the configured patch
  account, and the build line its findings name, or nothing is installed.
  The host restarts only when the approved plan allowed it and
  `remediation.windows_reboot: true` still allows it; posture then waits for the host and reads
  its update revision. A host counts as patched only at the planned revision or later. Without a
  restart it is reported as installed, restart required.
- **No rollback.** Cumulative updates carry the servicing stack, which cannot be removed: restore
  from a backup or snapshot instead.

```yaml
remediation:
  enabled: true
  windows_reboot: true        # an approved plan may restart the hosts it patches
```

```
crowdsentinel posture remediate plan host:dc01 --layer os_patches -o summary
```

## Change-ticket approvals (ITSM)

When the organisation approves changes in its ITSM tool, remediation plans can be approved there
instead of at posture's terminal:

```yaml
remediation:
  approval_backend: itsm_webhook
  itsm:
    url: https://itsm.example.org/api/posture   # https (http only to loopback)
    token_file: ~/.crowdsentinel/posture/secrets/itsm.token     # bearer token, mode 600
    secret_file: ~/.crowdsentinel/posture/secrets/itsm.secret   # required: replies must be HMAC-signed with it
```

```sh
crowdsentinel posture remediate ticket PLAN --sha256 HASH   # opens the change ticket for exactly this plan
crowdsentinel posture remediate ticket-sync [PLAN]          # reads the decision (apply reads it too)
crowdsentinel posture remediate apply PLAN
```

Posture speaks a small generic contract, which an adapter for any ITSM product can implement:

    POST {url}/changes           {"source", "plan_id", "plan_sha256", "summary", "hosts", "expires_at", "requested_by"}
                                 -> 201 {"ticket": "CHG0012345"}
    GET  {url}/changes/{ticket}  -> {"ticket", "state": "pending"|"approved"|"rejected",
                                     "plan_sha256", "decided_by", "decided_at", "comment"}

Every request carries `Authorization: Bearer <token>`. Every reply must carry
`X-Change-Signature: sha256=HMAC(secret, body)`. Posture only asks the ITSM; it never accepts an
inbound call.

A plan is approved only when:
- the ticket is the one posture opened for it;
- the ticket names the plan's exact SHA-256;
- the decision is "approved", has a decider, and was made after the ticket opened and not in the
  future.

The approval then lasts `approval_ttl_hours`. A rejection rejects the plan.

With this backend the ticket is the only authority:
- `remediate approve`, and approval over MCP with an approver key, are refused (approver keys
  still guard the other gated actions);
- a stored approval that no ticket backs reads as tampered;
- the apply, and each later ring of a rollout, ask the ITSM again. If the ticket no longer says
  approved, or the ITSM cannot be reached, nothing is changed. A ticket withdrawn after approval
  (state `rejected`) rejects the plan, with the ITSM's comment as the reason.
- the ticket is asked again between batches too, so an ITSM outage in the middle of an apply
  stops it there (the safe direction); the hosts already changed are listed, and the rest
  need a new plan;
- a rollback plan is approved in its own ticket, like any plan.

MCP: `remediate_ticket` and `remediate_ticket_sync`.

## The MCP server

`crowdsentinel-posture-mcp-server` is a separate server from CrowdSentinel's IR server. It uses
stdio by default, or streamable HTTP with bearer tokens (`crowdsentinel posture token create`, an
administrator action). Over HTTP, the scopes and the caller come from the token. Setup can register
it with Claude Code for you (`mcp_clients` in the answers).

## Upstream MCP servers

Posture can offer selected tools of other MCP servers behind its own policy gateway:
- each upstream runs from a preset, never a command line from configuration;
- only the tools listed under `allow` are offered (none by default), as `<upstream>_<tool>`;
- arguments are checked before they reach the upstream (identifiers; paths only inside its
  `artefacts/` folder);
- output is capped and returned as untrusted data;
- every call is recorded in the ledger.

```yaml
upstreams:
  - name: osv
    preset: osv                      # OSV-Scanner's MCP server
    allow: [get_vulnerability_details, scan_vulnerable_dependencies]
  - name: trivy
    preset: trivy                    # Aqua's Trivy MCP server
    allow: [scan_filesystem]
```

Presets:

| Preset | Tools posture can offer | What they do |
|---|---|---|
| `osv` | `get_vulnerability_details`, `scan_vulnerable_dependencies` | asks osv.dev about one identifier; vulnerable dependencies in lockfiles under `artefacts/` |
| `trivy` | `scan_filesystem` | Trivy findings (vulnerabilities, misconfigurations, secrets, licences) for a folder or file under `artefacts/` |
| `fleet` | `get_total_system_count`, `get_aggregate_platforms`, `get_fleets`, `get_labels`, `get_policies`, `get_endpoints`, `get_host`, `get_host_policies`, `get_software`, `get_policy_compliance`, `get_policy_hosts`, `get_vulnerability_impact`, `get_vulnerability_hosts` | hosts, software inventory, policy pass/fail and CVE exposure from the organisation's Fleet |
| `cac` | `list_products`, `list_profiles`, `get_profile_details`, `search_rules`, `get_rule_details`, `get_rule_product_availability`, `list_controls`, `get_control_details`, `search_control_requirements` | lookups in the pinned ComplianceAsCode content: what a failed OpenSCAP rule checks and how it is fixed, which profiles and products carry it, which rules a control framework maps to |

A preset offers only its own tools: `allow` naming another preset's tool is a configuration error.

The `trivy` preset runs offline:
- it runs posture's own pinned Trivy (the `trivy` tool) through the Trivy MCP server (`trivy-mcp`,
  pinned to the digests GitHub records for the release). Both binaries come from posture's tool
  store, and both are hash-checked;
- it reads a private copy of posture's verified vulnerability database at
  `<home>/upstreams/<name>/cache`, and never updates anything (no database, check or version
  downloads; it works with no network). Trivy would fetch Terraform remote modules even when
  offline, so the upstream runs with no programs on its PATH (no `git` or `ssh`) and every proxy
  variable pointing at a closed local port: a staged file cannot make the controller fetch anything.
  Findings inside remote modules are therefore not reported, only the staged files' own. Each call
  has its own Trivy cache, so scans can run at the same time. The copy is refreshed when posture's database changes
  (`posture data refresh`), or when its size or time changed since it was copied (drift
  detection: a same-user writer could restore both). It needs as much disk space as posture's own
  database, about 1.7 GB;
- the scan and its findings are read in one session, because the server keeps findings in memory.
  Only the batch, the counts and the findings are returned. The server's notes for language models
  are dropped. A reply too large for one call says `complete: false`: narrow the scanners or
  severities;
- `scan_image` and `scan_repository` are never offered: they pull from registries and from arbitrary
  git URLs. Nor is the Aqua Platform mode.

```
crowdsentinel posture upstream scan-fs app --scanners vuln,misconfig,secret --severity CRITICAL,HIGH -o table
```

MCP: `trivy_scan_filesystem(target, scanners, severities, fixed_only)`. Secrets are reported by
rule and file, never with the secret's value. The Trivy MCP server ignores its own "fixed only"
setting, so posture drops vulnerabilities without a fixed version itself.

The `cac` preset (ComplianceAsCode content-mcp) runs in a Python environment of its own:
- the project has no releases or packages. Posture pins its source at one commit
  (`content-mcp` in the lock) and the content it reads, the ComplianceAsCode 0.1.82 source release
  (`ssg-source`, checked against the release's SHA-512). The server imports the content's own
  `ssg` Python modules, so that content is always the pinned release, never a live clone;
- its packages are hash-pinned (`setup/requirements-content-mcp.lock.txt`), resolved as of the
  pinned commit's date. The server sets no upper bounds, and the current `mcp` 2.x breaks it. The
  `upstreams` setup step builds the environment in `<home>/upstreams/<name>/runtime/` with
  `pip --require-hashes --only-binary=:all:`. It uses PyPI, or the index named by the upstream's
  `python_index` (an https URL; the hashes still decide). The setup step records every file in a
  manifest. A rerun changes nothing while the environment is as built;
- before every start posture checks every file, directory and link against that manifest (content
  and mode). It checks the manifest against its SHA-256, which is kept outside the tree
  (`runtime.manifest.sha256`) and in the install's ledger entry, and checks it against the lock and
  the base Python's version and binary. A changed or extra file, a new link or directory, or a
  rewritten manifest refuses the call until `posture setup` rebuilds it. A long-running MCP server
  re-hashes only after a file's metadata changes. It runs as `python -I -B`: no user site, no
  `PYTHON*` variables, no bytecode written. This detects drift and accidents. The base Python
  itself is trusted as posture's own is, and code running as the posture user is out of scope;
- it runs offline, with no AI features and no API key. It has no programs on its PATH and every
  proxy variable points at a closed local port;
- never offered: rule, template and control-file generation, policy-document parsing (it reads
  arbitrary files and URLs), validation of paths, requirement updates (repository writes), and
  the build-artefact tools (no build is shipped). About 260 MB on disk.

```yaml
upstreams:
  - name: cac
    preset: cac
    allow: [search_rules, get_rule_details, get_rule_product_availability, list_controls, get_control_details]
```

```
crowdsentinel posture upstream content get_rule_details --rule-id sshd_set_idle_timeout -o summary
crowdsentinel posture upstream content search_control_requirements --query password --control-id cis_debian12
```

MCP: `cac_<lookup>`, with the same arguments (`rule_id`, `product`, `profile_id`, `control_id`,
`query`, `severity`, `limit`), each checked: identifiers are lower-case letters, digits and
underscores, and text is at most 200 printable characters.

The `fleet` preset runs Fleet's MCP server (`fleet-mcp`) against the organisation's Fleet:
- Fleet publishes no `fleet-mcp` binary, and its Go module is too large for the Go module proxy,
  so the operator builds it from a Fleet release and pins it by SHA-256:

  ```
  curl -sSLo fleet.tar.gz https://codeload.github.com/fleetdm/fleet/tar.gz/refs/tags/fleet-v4.95.0
  tar -xzf fleet.tar.gz && cd fleet-fleet-v4.95.0/cmd/fleet-mcp
  CGO_ENABLED=0 GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false -o fleet-mcp .   # Go 1.27.3 (go.mod)
  sha256sum fleet-mcp
  ```

  The `upstreams` setup step copies it from `binary` into `<home>/upstreams/<name>/bin/`, hashing
  the same bytes it writes, and refuses any other digest. Every start copies it again while
  hashing. A changed copy refuses the call until `posture setup` copies it in again;
- the token is an API-only Fleet user's with the observer role. That is the least that covers
  these tools, and `fleet-mcp` refuses a UI user's token. Create the user with
  `fleetctl user create --api-only --global-role observer`, or through the API as an admin, then
  sign in once and change its password: Fleet requires that before the token works. The token
  is kept in a file owned by posture's user, mode 0600, in a folder no one else can write. It is
read at each call through one descriptor, never through a link. It is never written
  to the ledger or to a message;
- it reaches only the configured Fleet: `NO_PROXY` names the Fleet host and every other HTTP
  request goes to a closed local port. That includes a redirect from Fleet to another host.
  Fleet's HTTP client honours the proxy variables; traced, a request for another host became one
  connection to the closed port, with no DNS lookup. This is a client setting, not a firewall. It
  has no programs on PATH, and its schema refresh (which fetches from GitHub) is off. Plain
  `http://` is accepted only for a loopback Fleet (a lab). The URL is a scheme, host and port
  only;
- never offered: `run_live_query` and `prepare_live_query` (osquery on devices: incident
  response's domain), `get_queries`, `get_vetted_queries`, the osquery schema tools, and
  `get_host_users`. Arguments are checked first: platforms `macos`, `windows`, `linux`,
  `chromeos`; statuses; `passing`/`failing`; CVE ids; numbers; text of at most 200 printable
  characters. When Fleet answers with an error, posture passes the message on (cleaned, capped).

```yaml
upstreams:
  - name: fleet
    preset: fleet
    allow: [get_software, get_vulnerability_hosts, get_policy_hosts, get_host_policies, get_endpoints]
    fleet_url: https://fleet.example.com
    fleet_api_key_file: /home/posture/.config/fleet-observer.token
    fleet_ca_file: /etc/pki/fleet-ca.pem          # optional
    binary: /opt/build/fleet-mcp
    binary_sha256: da3faefabcd8ffd3779dc5a7190f2212266fee179487e041a9c4c62b4be6bba3
```

```
crowdsentinel posture upstream fleet get_policy_hosts --policy-id 1 --response failing -o summary
crowdsentinel posture upstream fleet get_vulnerability_hosts --cve-id CVE-2024-3094
```

MCP: `fleet_<tool>`, with the same arguments.

`trivy-mcp` publishes no checksums file. The lock pins the SHA-256 digests GitHub records for the
release assets, and the lock generator checks each download against them. That is trust in
GitHub's record at lock time, with no signature from the project.

Setup configures them from the answers file (`posture.upstreams`, the same list). Its
`upstreams` step creates each upstream's private folder (`<home>/upstreams/<name>/artefacts`) and
refuses an upstream whose tools were left out of `tools.bundled` (for `trivy`: `trivy-mcp` and
`trivy`). Nothing is started until a caller
uses an allowed tool. `posture upstream list` (over MCP, `posture_doctor`'s upstreams check) shows
each upstream, its readiness and what it offers.

## pfSense

`--layer config` on a host declared FreeBSD (`posture_platform: freebsd`) that is pfSense (its
`/etc/platform` says so) reads `/cf/conf/config.xml` with the host's own PHP. The configuration
holds password hashes, keys and shared secrets, and none of them leaves the host: the reader
prints facts only, and checks pfSense's documented factory password on the host with its own
crypt. Findings (scanner `pfsense`, layer `config`):
- an enabled account that still accepts the factory password, unless it has expired and is not uid
  0 (pfSense locks those out, but never root). It is critical
  for an administrator, which follows how pfSense grants it: uid 0, or `page-all` held by the
  account, by a group it belongs to, or by the `all` group;
- an inbound WAN rule that passes any source to any destination, on every protocol or every
  TCP/UDP port;
- an inbound WAN rule that lets any source reach the firewall itself over TCP on its web
  interface's or SSH's port, or on every port;
- a pfSense with one interface whose anti-lockout rule is on: pfSense then opens the web interface
  and SSH on WAN to any source;
- the web interface over plain HTTP;
- SNMP on with the community `public`;
- SSH taking passwords;
- WAN port forwards from any source (info, for review).

Rules are read as pfSense's own filter code reads them:
- ports apply to tcp, udp and tcp/udp only, so an ICMP, ESP or UDP rule never reaches the web
  interface or SSH, and a rule with no protocol passes every port;
- a floating rule keeps its direction when `<floating>` is `yes` (one that only goes out lets
  nothing in), and is inbound otherwise;
- interface names are compared exactly, and a floating rule on `any` (or on none) applies to WAN;
- a rule whose type is not block, reject or match passes, as pfSense treats older rules;
- `<not/>` inverts its address;
- the anti-lockout rule's ports include 80 for the redirect to HTTPS, unless that is turned off.

A rule's destination port is read as pfSense writes it:
- a service name is its port, from the host's own services database;
- a port alias is expanded, aliases inside it too (to four levels);
- `0` (empty to pfSense) gets no port statement, so the rule passes every port;
- anything else, such as a name no alias has, makes pfSense skip the rule, so it is not judged;
- a URL alias, whose ports are on the host, is not judged.

Some things are not tried, and are said, and the host is then partial:
- an account whose password hash costs more than pfSense writes (bcrypt above cost 12,
  sha512-crypt above 20000 rounds);
- the factory-password checks past 60 seconds in all;
- a list longer than 2000 entries is cut.

Nothing is copied to or written on the host. The reader runs as the scan identity, with no
privilege change. On a stock pfSense the configuration is root's, so scan as an account that may
read it (pfSense's `admin` is uid 0). Otherwise the row says it may not read it. A FreeBSD host
that is not pfSense is not run for this layer.

## Windows and Active Directory

- The scan identity is a non-administrator account in Remote Management Users; PSRP certificates
  are validated.
- `--layer os_packages` on a Windows host matches its build against Microsoft's security updates
  (the `msrc` feed). It also checks Exchange Server, SQL Server and Office LTSC (Click-to-Run),
  each by the version the product itself reports, not its Uninstall entry, which security updates
  do not change:
  - Exchange: `ExSetup.exe`'s file version, against the fix for its cumulative update;
  - SQL Server: each instance's patch level, against the fix on its line (GDR or CU);
  - Office LTSC: Click-to-Run's version, against the fix for its edition and platform.

  A product whose line Microsoft's data does not list (an older cumulative update, a version older
  than the data's months) is said in the row, and the host is then partial. Microsoft 365 Apps are
  not matched, because their fixes are channel releases.
- Settings that only an administrator can read (audit policy, user rights, security options, ASR)
  need an opt-in audit identity per host: `posture_audit_user` and `posture_audit_password_file` in
  the inventory. A domain account is used, because UAC filters local administrators over the
  network. It is used read-only.
- `--layer integrity` on a Windows host reads everything Windows starts by itself, as the scan
  identity and read-only:
  - services and drivers (with the security descriptor of each service and of its registry key);
  - Run and RunOnce keys;
  - Winlogon, and the logon-screen programs;
  - Image File Execution Options and silent-exit monitoring;
  - AppInit and AppCert DLLs, LSA packages, print monitors, Session Manager programs, netsh
    helpers, time providers, Active Setup, the command processor's AutoRun, startup scripts;
  - the startup folders, scheduled tasks, WMI event subscriptions, .NET profilers and the machine
    PATH.

  Posture reads each command line the way Windows does. An unquoted path with blanks is tried at
  each blank. A bare name is looked for in the system folders, then the machine PATH. An
  interpreter's script and rundll32's or regsvr32's DLL count as files the entry starts. A second
  read then looks at exactly those files. Findings:
  - a program, library or script with no valid Authenticode signature;
  - something an account that is not an administrator may change. That can be the file; a
    program's folder (Windows loads a program's libraries from there first); a path Windows tries
    before the real one; the service's key or its descriptor; the task; a startup folder; a PATH
    folder;
  - a signed system program whose own version resource names another program in its folder (a
    copy of that program under this name, such as a logon-screen program replaced by a shell);
  - a program that Image File Execution Options start in another's place;
  - any executable in the system folders without a valid signature.

  Code given on a command line (an encoded PowerShell command, a URL) is an info note. What only
  another account may read is said in the row and does not make the host partial: its own registry
  while it is not logged on, its startup folder. Tasks the scan identity may not open are read from
  the task cache, or counted.
- `--layer ad` reads the domain over LDAP as the scan identity, from a host whose inventory names
  the domain it may speak for (`posture_ad_domain`). It finds Kerberoastable and
  AS-REP-roastable accounts, unconstrained delegation, the krbtgt password age, the machine
  account quota and missing LAPS.
- The same read covers AD CS: the certificate templates a CA publishes, their flags, EKUs, owner
  and access rules. Templates that low-privileged groups (Domain Users, Domain Computers,
  Authenticated Users, Everyone, Anonymous Logon, BUILTIN\Users) can enrol in or change are
  reported as ESC1, ESC2, ESC3, ESC4,
  ESC9 and ESC15. The CA's own configuration (ESC6, ESC7, ESC8, ESC11) is not read. A value
  posture cannot use, or a list cut short, marks the domain partial, and then nothing is retired.
  Schema Admins and Enterprise Admins exist in the forest root domain only, so they are checked
  when the forest root is scanned, not in any other domain of the forest.
- PingCastle reports (bring your own; its licence keeps it out of posture's bundle): run
  `PingCastle.exe --healthcheck` on a domain-joined host, then
  `crowdsentinel posture findings import ad_hc_<domain>.xml --format pingcastle`. Each risk rule
  becomes a finding under the domain, scored from its points. Only a domain that an inventory host
  names (`posture_ad_domain`) is accepted, and a later report retires only PingCastle's own
  findings. A risk rule posture cannot use is dropped, and then that report retires nothing.
- Locksmith reports (bring your own; MIT with the Commons Clause): run `Invoke-Locksmith -Mode 2`
  (or `-Mode 3`) on a domain-joined host, then
  `crowdsentinel posture findings import "<file> ADCSIssues.CSV" --format locksmith --domain <forest> --observed-at <when>`.
  This adds the CA side that posture's own read does not cover (ESC5, ESC6, ESC7, ESC8, ESC11,
  ESC16), ESC13, ESC17 and CA auditing. A Locksmith CSV records neither when it ran, nor which
  scans ran, nor (when it found nothing) the forest. So you give the time with its zone (the file
  name has the date and a 12-hour time) and the forest, and earlier Locksmith findings are retired
  only with `--complete` (a full `-Scans All` run). The same file imported again at the same time
  (to the second) and with the same `--complete` changes nothing; a time earlier than one already imported is refused, so give the time the run
  really happened (an old copy imported with a later time would count as a new run). The Fix
  column is never read.
- An MCP client imports PingCastle and Locksmith reports from the posture home's `imports` folder,
  which only a person (or a shell) can write to. For a Locksmith report it supplies the forest, the
  time and `complete` like the CLI does, so ask the person who ran it; an empty report names no
  forest of its own.
- AD remediation is guidance only (`crowdsentinel posture remediate guidance --layer active_directory`, MCP
  `posture_fix_guidance` or `posture_ad_guidance`). Posture never writes to the directory. The guidance covers posture's own
  AD findings and those imported from PingCastle, Locksmith and BloodHound:
  - where the tool reports an issue posture's own checks know (Locksmith's ESC1-4, ESC9 and ESC15,
    BloodHound's unconstrained delegation and Kerberoastable Tier Zero accounts, PingCastle's
    krbtgt, machine account quota, LAPS, Kerberoasting, delegation, schema admins and custom-subject
    template rules), it gives the same change;
  - Locksmith's other techniques (ESC5-8, ESC11, ESC13, ESC16, auditing) and BloodHound's DCSync,
    AD CS escalation and "everyone controls" paths have their own change and, where safe, a command
    to review;
  - anything else shows the tool's own text (marked untrusted and cleaned, never a command) and where
    to read the tool's advice.
  Object names in commands are PowerShell single-quoted strings, kept in a variable or a parameter.
  Only findings filed by posture's own importer for that tool get its guidance. A generic batch
  (`findings import` without `--format`) may not claim posture's own scanner names (`posture-*`,
  `pingcastle`, `locksmith`, `bloodhound`).

## BloodHound CE

Posture works with your own BloodHound CE; it neither ships nor runs one. It signs each API request
with BloodHound's token scheme (no session, no password), using two least-privilege tokens:

- a token whose BloodHound user has the **Read-Only** role, for posture's queries;
- optionally, one whose user has the **Upload-Only** role, for collections posture ingests.

A token whose user holds any other role is refused, so posture can never change the graph or
BloodHound's settings. Create the users and their API tokens in BloodHound (Administration, Manage
Users), and write each token to a file only the posture user can read, as `<token id>:<token key>`:

```yaml
bloodhound:
  enabled: true
  url: https://bloodhound.corp.example     # https, or http to a loopback address only
  ca_cert: /etc/crowdsentinel/bloodhound-ca.pem   # optional
  read_token_file: /etc/crowdsentinel/bloodhound-read.token
  upload_token_file: /etc/crowdsentinel/bloodhound-upload.token   # optional
```

`crowdsentinel posture bloodhound check` (MCP: `posture_bloodhound_check`) confirms the server
answers and shows each token's user and roles.

`crowdsentinel posture scan <selector> --layer bloodhound` collects a domain for BloodHound. On
one Windows host per domain whose inventory names that domain (`posture_ad_domain`), and on the
next such host if a collection fails (up to 3 hosts per domain, one after another), posture's
pinned, hash-verified SharpHound CE runs as the scan identity with `DCOnly`: LDAP to the domain
controllers only, nothing on any other host. Both BloodHound tokens are checked before any host
is contacted. It runs from a temporary folder that is removed
afterwards. The zip is uploaded with the Upload-Only token only if it describes exactly that
domain. Endpoint protection may block SharpHound; if it does, set `bloodhound.collection_dir` to a
folder the scan identity can write to, and allow SharpHound there if your policy permits.

`crowdsentinel posture bloodhound assess --domain <domain>` (MCP: `posture_bloodhound_assess`) asks
your BloodHound a fixed set of read-only questions about one domain the inventory names, and files
the answers as findings under the domain (scanner `bloodhound`):

- non-Tier-Zero principals with an AD CS escalation to the domain (BloodHound's ESC edges);
- non-Tier-Zero principals with DCSync rights;
- computers outside Tier Zero trusted for unconstrained delegation;
- Kerberoastable Tier Zero users;
- rights that every user or computer of the domain holds over other objects.

Earlier BloodHound findings are retired only when every question was answered in full.

For your own questions, `crowdsentinel posture bloodhound query "<cypher>"` (MCP:
`posture_bloodhound_query`) asks one read-only Cypher query with the Read-Only token, and
`bloodhound lookup <name>` (MCP: `posture_bloodhound_lookup`) finds objects by name. Posture refuses
a query before it reaches BloodHound unless it:
- starts with `MATCH` or `OPTIONAL MATCH`;
- outside its string literals and backtick-quoted names, holds only ASCII words, plain decimal
  numbers (a number written against a letter, such as `0x1F`, `1_000` or `1SET`, is refused) and
  Cypher's punctuation, with no `\u` escape anywhere and no `$` parameter: posture then reads the
  query as Neo4j does;
- is a single statement with no comments;
- has no write or procedure keyword, `UNION`, or namespaced function outside its string literals
  (`apoc.…`, `db.…` are refused), apart from Cypher's own temporal and spatial ones (`date.…`,
  `datetime.…`, `localdatetime.…`, `time.…`, `localtime.…`, `duration.…`, `point.…`);
- ends with `LIMIT n`, where n is at most 1000 rows. A row can still hold a collection; BloodHound's
  reply is capped at 32 MiB.

Results are graph data, kept to printable text and capped. Each call is recorded in the ledger by
the query's SHA-256.

What posture checks in a collection before it reaches BloodHound:
- every object is the collecting host's domain's;
- the domain SID and trust targets match what BloodHound already holds;
- nothing DCOnly would not collect is present.

The check runs in a separate process limited to 3 GiB of memory and 300 seconds, so a small zip that
unpacks into millions of objects is refused instead of exhausting the controller. A collection may
name at most 100 trusts (a repeated one is checked and sent once) and 200,000 distinct objects by
GUID, its files compressed as SharpHound writes them (stored or deflate), which bounds the queries
the check sends to BloodHound; the zip it receives is rebuilt in UTF-8 and is never larger unpacked
than the 256 MiB posture reads. Whatever goes wrong with one host's collection is that host's row:
the other domains' results are kept.

BloodHound receives a zip rebuilt from the checked objects. What it cannot rule out without refusing
real multi-domain data is a forged cross-domain group membership, which BloodHound's analysis can
use to tag another domain's principal as Tier Zero. So collect from hosts you trust as you would
BloodHound's own collectors.

If a domain is rebuilt under the same name, it gets a new SID. Posture then refuses to collect it
until BloodHound's old data for that name is cleared. Assess refuses only while BloodHound holds
two collected domains of that name; before the rebuilt domain is collected, assess reads the old
domain's data, so clear it when you rebuild.

Limits:
- A child domain's collection leaves out the objects it writes for the forest root: the
  configuration partition's, and the root's well-known groups (Enterprise Domain Controllers, and
  the Authenticated Users, Everyone and BUILTIN groups its ACLs name). The root's own collection
  brings those objects, but not the child's domain controllers' membership of the root's
  Enterprise Domain Controllers group: no DCOnly collection uploads it, so BloodHound misses the
  paths through that membership.
- Posture accepts SIDs, GUIDs and domain names only as SharpHound writes them (ASCII, upper case):
  what it checks is what BloodHound stores. SharpHound upper-cases with the collector account's
  culture, so a collector running with a Turkish or Azeri culture writes FİNANCE for finance and
  its collection is refused; run it with another culture.
- `DCOnly` reads the directory only. Sessions, local groups set outside GPOs, and the CA registry
  settings behind some ESC6, ESC9 and ESC10 edges are not collected, so those are not assessed.
- SharpHound authenticates to LDAP as the scan identity's logon on the host. Over PowerShell
  remoting without delegation, that works on a domain controller. On a member server it needs
  Kerberos delegation for the scan identity, so collect through a domain controller.

## What is pinned, and what is not

- **Scanner binaries and content** (the tool store) are pinned by SHA-256. The values come from
  each upstream release's own checksum file when the lockfile is generated, and are checked again
  on every install. Sources that publish no checksum (kernel-hardening-checker, Lynis,
  HardeningKitty) are pinned to the hash of their release archive. Sigstore bundles are recorded
  but not yet verified.
- **Ansible collections and the execution-environment image** follow the same lockfile.
- **Vulnerability and prioritisation data** (KEV, EPSS, CISA Vulnrichment, endoflife.date, MSRC,
  VuXML, scanner databases) changes daily and is not pinned. It is fetched over TLS, checked for
  size, age and plausibility, and refused when it is dated in the future or older than what is
  installed.
