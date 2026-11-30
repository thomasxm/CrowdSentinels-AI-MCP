# Vendored-dependency patches

`detection-rules/` is a clone of [elastic/detection-rules](https://github.com/elastic/detection-rules)
that is **gitignored** in this repo (see `.gitignore`) and **force-included into the
built package** at build time (see `[tool.hatch.build.targets.wheel.force-include]`
in `pyproject.toml`: `detection-rules/hunting` → `src/detection-rules/hunting`).

Because the parent repo does not track `detection-rules/`, any local fix we make to a
vendored rule has no durable home here - it would be lost if `detection-rules/` is
re-cloned or reset from upstream. The patches in this directory are that durable home:
each one re-applies a set of CrowdSentinel-local fixes on top of a fresh clone.

## Patches

| File | What it fixes |
|------|---------------|
| `detection-rules-esql-hunting-fixes.patch` | 4 broken ES\|QL hunting queries (parse errors that fail on any ES version): aws servicequotas `=`→`==`; windows scheduled_task `now(-)`→`now()`; azure rare_user_agents dangling trailing `or`; okta rapid_reset missing `count(*)` aggregation. |

## Applying

Run from the repo root after a fresh `detection-rules/` clone:

```bash
cd detection-rules
git apply --check ../scripts/patches/detection-rules-esql-hunting-fixes.patch  # verify it applies cleanly
git apply         ../scripts/patches/detection-rules-esql-hunting-fixes.patch  # apply
```

If upstream later fixes a rule itself, `git apply --check` will fail for that hunk -
drop the now-redundant hunk from the patch.
