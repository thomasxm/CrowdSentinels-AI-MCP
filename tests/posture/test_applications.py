"""The full software inventory (Syft on the host, matched on the controller): reading it, keeping
only what the OS package scan does not already cover, and filing matches with their locations."""

import json

import pytest

from src.posture.scanners import applications, os_packages


def _component(purl: str, *paths: str, kind: str = "library") -> dict:
    name = purl.split("/")[-1].split("@")[0]
    version = purl.split("@")[-1] if "@" in purl else ""
    props = [{"name": f"syft:location:{i}:path", "value": p} for i, p in enumerate(paths)]
    return {"type": kind, "name": name, "version": version, "purl": purl, "properties": props}


def _inventory(*components: dict) -> bytes:
    system = {"type": "operating-system", "name": "ubuntu", "version": "24.04"}
    return json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {}, "components": [system, *components]}
    ).encode()


SBOM = _inventory(
    _component("pkg:deb/ubuntu/libdemo@1.0-1?arch=amd64", "/var/lib/dpkg/status"),
    _component("pkg:npm/demo-widgets@2.3.4", "/srv/app/package-lock.json", "/opt/other/package-lock.json"),
    _component("pkg:maven/org.example/demo-core@1.2.3", "/opt/svc/lib/demo-core-1.2.3.jar"),
    _component("pkg:golang/example.com/demo/mod@v0.4.0", "/usr/local/bin/demo-agent"),
    _component("pkg:pypi/demo-parser@0.9.0"),
)


class TestRead:
    def test_keeps_the_os_and_everything_the_os_scan_does_not_cover(self):
        found = applications.read(SBOM)
        kept = json.loads(found.sbom)["components"]
        assert [c.get("purl", c["type"]) for c in kept] == [
            "operating-system",
            "pkg:npm/demo-widgets@2.3.4",
            "pkg:maven/org.example/demo-core@1.2.3",
            "pkg:golang/example.com/demo/mod@v0.4.0",
            "pkg:pypi/demo-parser@0.9.0",
        ]
        assert found.components == 4 and found.kinds == {"golang": 1, "maven": 1, "npm": 1, "pypi": 1}

    def test_every_location_of_a_component_is_kept(self):
        found = applications.read(SBOM)
        assert found.paths("pkg:npm/demo-widgets@2.3.4") == (
            "/opt/other/package-lock.json",
            "/srv/app/package-lock.json",
        )
        assert found.paths("pkg:pypi/demo-parser@0.9.0") == (None,)  # no location: one finding, no path
        assert found.paths("pkg:npm/never-seen@1.0.0") == (None,)

    def test_purl_qualifiers_and_case_do_not_split_a_component(self):
        found = applications.read(SBOM)
        assert found.paths("pkg:MAVEN/org.example/Demo-Core@1.2.3?type=jar") == ("/opt/svc/lib/demo-core-1.2.3.jar",)

    @pytest.mark.parametrize(
        "content", [b"not json", b"[]", b'{"components": "x"}', b'{"components": [1, 2]}'],
    )  # fmt: skip
    def test_what_is_not_an_inventory_is_refused(self, content):
        with pytest.raises(os_packages.ScanError):
            applications.read(content)

    def test_an_oversized_inventory_is_refused_before_parsing(self):
        with pytest.raises(os_packages.ScanError, match="larger than"):
            applications.read(b" " * (applications.MAX_INVENTORY_BYTES + 1))

    def test_paths_per_component_are_bounded(self):
        many = _component("pkg:npm/demo-many@1.0.0", *[f"/srv/a{i}/package-lock.json" for i in range(500)])
        found = applications.read(_inventory(many))
        assert len(found.paths("pkg:npm/demo-many@1.0.0")) == applications.MAX_PATHS_PER_COMPONENT


class TestStatus:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [("rc=0 uid=0 arch=x86_64", (True, None)),
         ("rc=0 uid=1001 arch=x86_64", (False, "not root")),
         ("rc=1 uid=0 arch=x86_64", (False, "exit 1")),
         ("skipped arch=riscv64", (False, "riscv64")),
         ("", (False, "no status")),
         ("rc=0 uid=0 arch=x86_64 junk=$(id)", (False, "unreadable")),
         ("rc=0 uid=0\narch=x86_64\n", (True, None))],
    )  # fmt: skip
    def test_only_a_clean_root_run_is_complete(self, text, expected):
        complete, note = applications.status(text)
        assert complete is expected[0]
        assert (note is None) if expected[1] is None else (expected[1] in note)


class TestLocate:
    def test_trivy_matches_are_filed_per_location_in_the_application_layer(self):
        found = applications.read(SBOM)
        report = {"Metadata": {"OS": {"Family": "ubuntu"}}, "Results": [{"Vulnerabilities": [{
            "VulnerabilityID": "CVE-2099-0001", "PkgName": "demo-widgets", "InstalledVersion": "2.3.4",
            "FixedVersion": "2.3.5", "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:npm/demo-widgets@2.3.4"}}]}]}  # fmt: skip
        observed = os_packages.trivy_observations(report, "h1", layer=applications.LAYER, paths=found.paths)
        assert [(o["layer"], o["package"]["path"]) for o in observed] == [
            ("app_dependencies", "/opt/other/package-lock.json"),
            ("app_dependencies", "/srv/app/package-lock.json"),
        ]

    def test_grype_matches_are_filed_the_same_way(self):
        found = applications.read(SBOM)
        report = {"distro": {"name": "ubuntu"}, "matches": [{
            "vulnerability": {"id": "CVE-2099-0002", "severity": "Critical", "fix": {"state": "fixed", "versions": ["1.2.4"]}},
            "artifact": {"name": "demo-core", "version": "1.2.3", "purl": "pkg:maven/org.example/demo-core@1.2.3"}}]}  # fmt: skip
        observed = os_packages.grype_observations(report, "h1", layer=applications.LAYER, paths=found.paths)
        assert [(o["layer"], o["package"]["path"], o["fix"]["version"]) for o in observed] == [
            ("app_dependencies", "/opt/svc/lib/demo-core-1.2.3.jar", "1.2.4")
        ]

    def test_os_package_observations_are_unchanged_without_paths(self):
        report = {"Metadata": {"OS": {}}, "Results": [{"Vulnerabilities": [{
            "VulnerabilityID": "CVE-2099-0003", "PkgName": "libdemo", "InstalledVersion": "1.0-1", "Severity": "LOW"}]}]}  # fmt: skip
        (observed,) = os_packages.trivy_observations(report, "h1")
        assert observed["layer"] == "os_packages" and "path" not in observed["package"]


def test_batch_coverage_carries_each_entrys_layer():
    content = json.loads(
        os_packages.batch(
            "r1",
            "trivy",
            "1.0",
            __import__("datetime").datetime(2026, 1, 1),
            [("h1", "h1", True), ("h1", "h1", False, applications.LAYER)],
            [],
        )  # fmt: skip
    )
    assert [(c["layer"], c["complete"]) for c in content["coverage"]] == [
        ("os_packages", True),
        ("app_dependencies", False),
    ]


class TestOneIdentity:
    def test_syft_relative_locations_are_anchored_at_the_root_and_dot_dot_is_refused(self):
        comp = _component("pkg:npm/demo-rel@1.0.0", "srv/app/package-lock.json", "../etc/shadow", "/opt/x/../y")
        found = applications.read(_inventory(comp))
        assert found.paths("pkg:npm/demo-rel@1.0.0") == ("/srv/app/package-lock.json",)

    @pytest.mark.parametrize(
        ("purl", "expected"),
        [("pkg:maven/org.example/demo-core@1.2.3", ("org.example/demo-core", "1.2.3")),
         ("pkg:golang/stdlib@go1.24.4", ("stdlib", "1.24.4")),
         ("pkg:golang/example.com/demo/mod@v0.4.0", ("example.com/demo/mod", "0.4.0")),
         ("pkg:npm/%40scope/demo@2.0.0", ("%40scope/demo", "2.0.0")),
         ("not a purl", None)],
    )  # fmt: skip
    def test_one_canonical_name_and_version_per_component(self, purl, expected):
        assert applications.canonical(purl) == expected

    def test_trivy_and_grype_name_the_same_component_the_same_way(self):
        found = applications.read(SBOM)
        trivy = {"Metadata": {"OS": {}}, "Results": [{"Vulnerabilities": [{
            "VulnerabilityID": "CVE-2099-0004", "PkgName": "org.example:demo-core", "InstalledVersion": "1.2.3",
            "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:maven/org.example/demo-core@1.2.3"}}]}]}  # fmt: skip
        grype = {"distro": {"name": "ubuntu"}, "matches": [{"vulnerability": {"id": "CVE-2099-0004", "severity": "High"},
            "artifact": {"name": "demo-core", "version": "1.2.3", "purl": "pkg:maven/org.example/demo-core@1.2.3"}}]}  # fmt: skip
        (t,) = os_packages.trivy_observations(trivy, "h1", applications.LAYER, found.paths)
        (g,) = os_packages.grype_observations(grype, "h1", applications.LAYER, found.paths)
        assert t["package"] == g["package"] == {"name": "org.example/demo-core", "version": "1.2.3", "type": "maven",
                                                "path": "/opt/svc/lib/demo-core-1.2.3.jar"}  # fmt: skip


class TestInsideOsPackageFiles:
    def _with_id(self, component: dict, pid: str) -> dict:
        return {**component, "bom-ref": f"{component['purl']}?package-id={pid}"}

    def _inventory(self) -> bytes:
        return _inventory(
            self._with_id(_component("pkg:deb/ubuntu/demo-daemon@1.0-1?arch=amd64", "/var/lib/dpkg/status"), "aa01"),
            self._with_id(_component("pkg:pypi/demo-tool@1.0"), "aa02"),
            self._with_id(_component("pkg:golang/example.com/demo/lib@v1.2.0", "/usr/bin/demo-daemon"), "bb01"),
            self._with_id(_component("pkg:golang/example.com/demo/lib@v1.2.0", "/opt/own/demo-app"), "bb02"),
            self._with_id(_component("pkg:golang/example.com/demo/other@v0.1.0", "/usr/bin/demo-tool"), "bb03"),
        )

    def test_a_component_in_an_os_package_file_is_left_to_the_os_scan_but_not_elsewhere(self):
        pairs = applications.owned("aa01 bb01\naa02 bb03\n")
        found = applications.read(self._inventory(), pairs)
        assert found.paths("pkg:golang/example.com/demo/lib@v1.2.0") == ("/opt/own/demo-app",)
        assert found.paths("pkg:golang/example.com/demo/other@v0.1.0") == ("/usr/bin/demo-tool",), (
            "owner not an OS package"
        )
        assert found.os_owned == 1 and found.components == 3

    def test_without_the_ownership_list_nothing_is_left_out(self):
        found = applications.read(self._inventory())
        assert found.os_owned == 0
        assert found.paths("pkg:golang/example.com/demo/lib@v1.2.0") == ("/opt/own/demo-app", "/usr/bin/demo-daemon")

    def test_only_well_formed_pairs_are_read(self):
        assert applications.owned("aa01 bb01\n\nAA01 bb01\naa01 bb01 cc\n$(id) x\n zz yy \n") == {("aa01", "bb01")}

    def test_an_owner_without_a_purl_is_known_by_syfts_own_type_and_bare_id(self):
        owner = {"type": "library", "name": "demo-daemon", "bom-ref": "cc01",
                 "properties": [{"name": "syft:package:type", "value": "deb"}]}  # fmt: skip
        inside = self._with_id(_component("pkg:golang/example.com/demo/lib@v1.2.0", "/usr/bin/demo-daemon"), "dd01")
        found = applications.read(_inventory(owner, inside), applications.owned("cc01 dd01"))
        assert found.os_owned == 1 and found.components == 0


class TestOneVulnerabilityId:
    def _grype(self, related: list[str]) -> dict:
        return {"distro": {"name": "ubuntu"}, "matches": [{
            "vulnerability": {"id": "GHSA-demo-0001-0001", "severity": "High",
                              "dataSource": "https://github.com/advisories/GHSA-demo-0001-0001"},
            "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": {"name": "demo-widgets", "version": "2.3.4", "purl": "pkg:npm/demo-widgets@2.3.4"}}]}  # fmt: skip

    def test_an_advisory_naming_one_cve_is_filed_under_it_as_trivy_files_it(self):
        (o,) = os_packages.grype_observations(self._grype(["CVE-2099-0005"]), "h1", applications.LAYER)
        assert o["vulnerability"]["id"] == "CVE-2099-0005"
        assert o["vulnerability"]["reference"] == "https://github.com/advisories/GHSA-demo-0001-0001"

    @pytest.mark.parametrize("related", [[], ["CVE-2099-0005", "CVE-2099-0006"], ["not-a-cve"]])
    def test_otherwise_the_advisory_id_stays(self, related):
        (o,) = os_packages.grype_observations(self._grype(related), "h1", applications.LAYER)
        assert o["vulnerability"]["id"] == "GHSA-demo-0001-0001"
