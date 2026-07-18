# CrowdSentinel release automation
.PHONY: release test-unit coverage check-tests test-integration test-api test-e2e test-suite

# ---------------------------------------------------------------------------
# Test suite (bottom-up pyramid — see tests/README.md)
# ---------------------------------------------------------------------------

# Fast hermetic unit tier (the default developer loop)
test-unit:
	uv run python -m pytest tests/ -q --tb=short \
		--ignore=tests/test_live_elasticsearch_integration.py \
		--ignore=tests/wireshark/test_tshark_executor.py

# Unit tier + coverage policy gate (fail_under lives in pyproject.toml)
coverage:
	uv run python -m pytest tests/ -q --tb=short \
		--ignore=tests/test_live_elasticsearch_integration.py \
		--ignore=tests/wireshark/test_tshark_executor.py \
		--cov --cov-report=term

# Policy: every new function vs origin/main must be referenced by a test
check-tests:
	uv run python scripts/ci/check_test_accompaniment.py --base origin/main

# Live tiers: real ES via testcontainers (or CS_TEST_ES_URL), real MCP server
test-integration:
	uv run python -m pytest tests/integration -q --tb=short --run-integration

test-api:
	uv run python -m pytest tests/api -q --tb=short --run-api

test-e2e:
	uv run python -m pytest tests/e2e -q --tb=short --run-e2e

# The whole pyramid, bottom-up, with a summary table
test-suite:
	./scripts/run_test_suite.sh

release:
	@if [ -z "$(version)" ]; then \
		echo "Please specify version: e.g, make release version=v0.0.6"; \
		exit 1; \
	fi
	@echo "Updating version to $(version:v%=%)"
	@python -c 'import tomli; import tomli_w; \
		data = tomli.load(open("pyproject.toml", "rb")); \
		data["project"]["version"] = "$(version:v%=%)"; \
		tomli_w.dump(data, open("pyproject.toml", "wb"))'
	@python -c 'open("src/version.py", "w").write("__version__ = \"$(version:v%=%)\"\n")'
	@python -c 'import json; \
		data = json.load(open("server.json", "r")); \
		data["version"] = "$(version:v%=%)"; \
		data["packages"][0]["version"] = "$(version:v%=%)"; \
		json.dump(data, open("server.json", "w"), indent=2)'
	@uv sync
	@git add .
	@git commit -m "release: update version to $(version:v%=%)"
	@git push origin main
	@git tag $(version)
	@git push origin $(version)
	@echo "Version updated and tag pushed. GitHub Actions will handle the release."
