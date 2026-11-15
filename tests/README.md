# CrowdSentinel Test Suite

Bottom-up test pyramid covering the application, its service boundaries, and
the full user journey. Designed so that one command validates existing
behaviour AND every future change: run the suite, and a regression anywhere
in the pyramid fails loudly.

## The pyramid

| Tier | Directory | What it proves | Backing services |
|------|-----------|----------------|------------------|
| **Unit** | `tests/` (everything not listed below) | Function-level inputs/outputs, fail-fast validation | None (hermetic) |
| **Integration** | `tests/integration/` | App ↔ Elasticsearch trust boundary: authentication (right/wrong/no creds), permitted protocols only (no silent HTTPS→HTTP downgrade), deterministic request/response on seeded data | Real ES 8.17.2 (testcontainers, security enabled) |
| **API** | `tests/api/` | MCP-over-HTTP contract: status codes, request/response schemas (validated against official `mcp.types` models), error handling for valid AND invalid inputs, Origin security, every exchange logged | Real ES + the real server subprocess over streamable-http |
| **E2E** | `tests/e2e/` | Full analyst journey from the user's perspective: connect → discover tools → hunt seeded attack → pivot → survive mistakes → log off; journey reconstructable from server logs | Real ES + real server + real `fastmcp.Client` over the wire |
| **System** | `tests/system/` (pre-existing) | Full pipeline against a BYO range cluster + live internet enrichment | Your own ES (`ELASTICSEARCH_HOSTS`) — opt in with `--run-system` |

For an MCP server the "browser user" is an MCP client — so the E2E tier's
Playwright-equivalent is the real `fastmcp.Client`, and the API tier speaks
raw HTTP to assert on what high-level clients hide (status codes, headers,
error envelopes).

## Running it

```bash
make test-unit          # fast hermetic loop (default developer command)
make coverage           # unit tier + coverage policy gate
make check-tests        # policy: every new function vs origin/main has a test
make test-integration   # real ES via testcontainers (Docker required)
make test-api           # + real MCP server subprocess
make test-e2e           # + real MCP client journey
make test-suite         # the whole pyramid, bottom-up, with a summary table
```

Live tiers are opt-in (`--run-integration` / `--run-api` / `--run-e2e` /
`--run-system`), so plain `pytest tests/` stays exactly as fast as before —
and stays hermetic even when `ELASTICSEARCH_HOSTS` is exported in your shell.

### Bring your own Elasticsearch

By default the live tiers boot a disposable secured ES 8.17.2 container.
To reuse an existing cluster (e.g. the range over an SSM tunnel):

```bash
export CS_TEST_ES_URL=https://localhost:19200
export CS_TEST_ES_USERNAME=elastic
export CS_TEST_ES_PASSWORD=...
make test-integration
```

Test data is namespaced under `cs-suite-*` indices and deleted afterwards.

## Deterministic test data

`tests/suite/seed.py` ships a fixed attack scenario (3× failed logon 4625
from one IP, 1× encoded PowerShell 4104, 1× process creation 4688) with
constant timestamps and document IDs. Assertions are on exact counts and
IDs — never on wall-clock time or pre-existing cluster state.

## Policy-as-code

1. **Coverage gate** — `[tool.coverage.report] fail_under` in
   `pyproject.toml`, enforced by `make coverage` and the `Test Suite` CI
   workflow. Current floor is a **ratchet** (measured 59.0% on 2026-07-18,
   gate at 58): raise it as coverage climbs toward the 80% target; never
   lower it.
2. **Test accompaniment** — `scripts/ci/check_test_accompaniment.py` fails
   any PR that adds a public function in `src/` with no test referencing it
   (AST + git diff; escape hatch: `# no-test-required: <reason>` on the def
   line, visible in review).
3. **New MCP tools** — the API tier validates *every* tool in `tools/list`
   against the official MCP schema automatically, so a new tool with a
   malformed schema fails CI without any new test boilerplate. Behavioural
   coverage for the new tool is on you (see workflow below).

## CI

`.github/workflows/test-suite.yml` runs the pyramid staged
(`unit-coverage` → `integration-api` → `e2e`) on every PR and push to main
(pre-deployment), and via `workflow_dispatch` as a self-sufficient full run
at any time (post-deployment or ad hoc). The pre-existing `ci.yml` keeps
lint/typecheck/SAST/secrets/CodeQL/DAST duties.

## Adding tests for new code (the contract)

1. **New function** → unit test first (TDD), or the accompaniment gate
   fails your PR.
2. **New MCP tool** → add a valid-call + invalid-call test in
   `tests/api/test_tools_contract.py` (schema validity is automatic).
3. **New service connection** (new client, new port, new protocol) → add a
   trust-boundary test in `tests/integration/` proving authentication and
   permitted-protocol behaviour, using the deterministic seed data.
4. **New user-facing workflow** → extend the journey in
   `tests/e2e/test_analyst_journey.py` (or add a sibling journey).

## Posture tests

`tests/posture/` needs the posture extra: `uv sync --extra posture` (CI installs it). Without it
the posture tests are not collected; on Python 3.10 they are skipped (posture needs ansible-core,
which needs 3.11). They never see the machine's podman or docker unless marked
`container_runtime`, so they behave the same on a laptop and on CI runners.

