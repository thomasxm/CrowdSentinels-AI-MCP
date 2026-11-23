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
        "content", [b"not json", b"[]", b'{"components": "x"}', b"[" * 100_000 + b"]" * 100_000],
    )  # fmt: skip
    def test_what_is_not_an_inventory_is_refused(self, content):
        with pytest.raises(os_packages.ScanError):
            applications.read(content)

    def test_an_oversized_inventory_is_refused_before_parsing(self):
        with pytest.raises(os_packages.ScanError, match="larger than"):
            applications.read(b" " * (applications.MAX_INVENTORY_BYTES + 1))

    def test_paths_per_component_are_bounded(self):
        limit = applications.MAX_PATHS_PER_COMPONENT
        many = _component("pkg:npm/demo-many@1.0.0", *[f"/srv/a{i}/package-lock.json" for i in range(limit + 5)])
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
                 "properties": [{"name": "syft:package:type", "value": "deb"},
                                {"name": "syft:location:0:path", "value": "var/lib/dpkg/status"}]}  # fmt: skip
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


class TestWhatAHostSends:
    @pytest.mark.parametrize(
        "bad",
        [{"purl": "pkg:npm/demo-bad@1.0.0", "properties": 1}, {"purl": "pkg:npm/demo-bad@1.0.0", "properties": True},
         {"purl": "pkg:npm/demo-bad@1.0.0", "properties": [{"name": "x", "value": 3}]}, {"purl": 7}, "a string", 5],
    )  # fmt: skip
    def test_a_malformed_component_is_left_out_and_blocks_retirement(self, bad):
        found = applications.read(_inventory(_component("pkg:npm/demo-good@1.0.0", "/srv/a/package-lock.json"), bad))
        assert found.components == 1 and found.problems == ("inventory: 1 malformed components left out",)

    def test_only_plain_fields_reach_the_scanners(self):
        comp = {
            **_component("pkg:npm/demo-x@1.0.0", "/srv/x/package-lock.json"),
            "licenses": [{"x": "y"}],
            "hashes": [],
        }
        (kept,) = [c for c in json.loads(applications.read(_inventory(comp)).sbom)["components"] if c.get("purl")]
        assert set(kept) == {"type", "name", "version", "purl", "properties"}

    @pytest.mark.parametrize("path", ["a" * 1024, "srv/x\nfake", "srv/\x1b[31m/x", "/srv/../etc/x"])
    def test_paths_too_long_or_with_control_characters_are_dropped(self, path):
        found = applications.read(_inventory(_component("pkg:npm/demo-p@1.0.0", path)))
        assert found.paths("pkg:npm/demo-p@1.0.0") == (None,)

    def test_a_purl_with_an_empty_name_has_no_canonical_name(self):
        assert applications.canonical("pkg:npm/ @1.0.0") is None

    def test_truncated_locations_block_retirement(self):
        limit = applications.MAX_PATHS_PER_COMPONENT
        many = _component("pkg:npm/demo-many@1.0.0", *[f"/srv/b{i:05}/package-lock.json" for i in range(limit + 1)])
        found = applications.read(_inventory(many))
        assert found.problems == ("inventory: 1 components have more locations than posture keeps",)


class TestOnlyTheSystemsOwnDatabaseOwnsFiles:
    def test_a_decoy_package_database_elsewhere_hides_nothing(self):
        decoy = {"type": "library", "name": "demo-decoy", "purl": "pkg:deb/ubuntu/demo-decoy@1.0", "bom-ref": "ee01",
                 "properties": [{"name": "syft:location:0:path", "value": "home/eve/lib/dpkg/status"}]}  # fmt: skip
        jar = {**_component("pkg:maven/org.example/demo-core@1.2.3", "/opt/app/lib/demo-core-1.2.3.jar"),
               "bom-ref": "pkg:maven/org.example/demo-core@1.2.3?package-id=ff01"}  # fmt: skip
        found = applications.read(_inventory(decoy, jar), applications.owned("ee01 ff01"))
        assert found.os_owned == 0 and found.paths("pkg:maven/org.example/demo-core@1.2.3") == (
            "/opt/app/lib/demo-core-1.2.3.jar",
        )

    @pytest.mark.parametrize("db", ["var/lib/dpkg/status", "var/lib/rpm/rpmdb.sqlite", "lib/apk/db/installed",
                                    "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/dpkg/status.d/demo"])  # fmt: skip
    def test_the_system_package_databases_do(self, db):
        owner = {"type": "library", "name": "demo-o", "purl": "pkg:deb/x/demo-o@1", "bom-ref": "ee02",
                 "properties": [{"name": "syft:location:0:path", "value": db}]}  # fmt: skip
        inside = {**_component("pkg:golang/example.com/demo/m@v1.0.0", "/usr/bin/demo-o"),
                  "bom-ref": "pkg:golang/example.com/demo/m@v1.0.0?package-id=ff02"}  # fmt: skip
        assert applications.read(_inventory(owner, inside), applications.owned("ee02 ff02")).os_owned == 1


@pytest.mark.parametrize(("rc", "words"), [(124, "out of time"), (126, "does not allow programs"), (2, "exit 2")])
def test_exit_codes_say_what_happened(rc, words):
    complete, note = applications.status(f"rc={rc} uid=0 arch=x86_64")
    assert not complete and words in note


def test_an_os_package_with_its_copyright_file_as_another_location_still_owns_its_files():
    owner = {"type": "library", "name": "demo-d", "purl": "pkg:deb/ubuntu/demo-d@1", "bom-ref": "ee03",
             "properties": [{"name": "syft:location:0:path", "value": "usr/share/doc/demo-d/copyright"},
                            {"name": "syft:location:1:path", "value": "var/lib/dpkg/status"}]}  # fmt: skip
    inside = {**_component("pkg:golang/example.com/demo/d@v1.0.0", "/usr/bin/demo-d"),
              "bom-ref": "pkg:golang/example.com/demo/d@v1.0.0?package-id=ff03"}  # fmt: skip
    assert applications.read(_inventory(owner, inside), applications.owned("ee03 ff03")).os_owned == 1


def test_a_common_library_in_many_places_still_lets_the_host_retire():
    common = _component(
        "pkg:npm/demo-ms@2.1.2", *[f"/srv/app{i}/node_modules/demo-ms/package.json" for i in range(300)]
    )
    found = applications.read(_inventory(common))
    assert len(found.paths("pkg:npm/demo-ms@2.1.2")) == 300 and found.problems == ()


class TestAnotherRunsSyft:
    def _syft(self, path: str, module: str = applications.SYFT_MODULE) -> dict:
        comp = _component("pkg:golang/example.com/demo/dep@v1.0.0", path)
        return {**comp, "properties": [*comp["properties"], {"name": "syft:metadata:mainModule", "value": module}]}

    def test_another_posture_runs_syft_is_not_the_hosts_software(self):
        found = applications.read(_inventory(self._syft("home/scan/posture-inventory.ab12_cd/syft")))
        assert found.components == 0

    @pytest.mark.parametrize(
        ("path", "module"),
        [("opt/posture-inventory.app/lib/demo.jar", applications.SYFT_MODULE),
         ("home/eve/posture-inventory.ab12/syft", "example.com/other/tool"),
         ("opt/syft", applications.SYFT_MODULE)],
    )  # fmt: skip
    def test_nothing_else_named_like_it_is_hidden(self, path, module):
        assert applications.read(_inventory(self._syft(path, module))).components == 1


@pytest.mark.parametrize("value", [{"nested": "x"}, ["x"], "x" * 300, True])
def test_header_values_are_passed_on_only_when_plain_and_short(value):
    content = json.dumps({"bomFormat": "CycloneDX", "specVersion": value, "components": []}).encode()
    assert "specVersion" not in json.loads(applications.read(content).sbom)


class TestOneCveIdWhateverTheCopies:
    def _match(self, vid: str, related: list[str]) -> dict:
        return {"vulnerability": {"id": vid, "severity": "High"}, "relatedVulnerabilities": [{"id": r} for r in related],
                "artifact": {"name": "demo-lib", "version": "4.1.0", "purl": "pkg:npm/demo-lib@4.1.0"}}  # fmt: skip

    def test_a_second_copy_of_a_package_keeps_the_cve_id(self):
        found = applications.read(_inventory(_component("pkg:npm/demo-lib@4.1.0", "/a/package-lock.json",
                                                        "/b/package-lock.json")))  # fmt: skip
        report = {"matches": [self._match("GHSA-demo-0401-0401", ["CVE-2099-0401"])] * 2}
        observed = os_packages.grype_observations(report, "h1", applications.LAYER, found.paths)
        assert sorted((o["vulnerability"]["id"], o["package"]["path"]) for o in observed) == [
            ("CVE-2099-0401", "/a/package-lock.json"), ("CVE-2099-0401", "/b/package-lock.json")]  # fmt: skip

    def test_a_match_without_an_id_of_its_own_is_still_skipped(self):
        report = {"matches": [{**self._match("", ["CVE-2099-0402"]), "vulnerability": {"severity": "High"}}]}
        assert os_packages.grype_observations(report, "h1", applications.LAYER) == []


class TestPackagesWithoutAPackageUrl:
    """Syft records a WordPress plugin with its type, name, version and CPE only: kept, keyed by
    those, and Grype's matches (by the CPE, under a package URL of its own) find its location."""

    PLUGIN = {"type": "library", "bom-ref": "6c3e40b23883121d", "name": "Contact Form 7", "version": "5.3.1",  # pragma: allowlist secret
              "cpe": "cpe:2.3:a:rocklobster:contact_form_7:5.3.1:*:*:*:*:wordpress:*:*",
              "properties": [{"name": "syft:package:type", "value": "wordpress-plugin"},
                             {"name": "syft:location:0:path",
                              "value": "/srv/www/wp-content/plugins/contact-form-7/wp-contact-form-7.php"}]}  # fmt: skip

    def test_a_plugin_is_kept_with_its_location(self):
        found = applications.read(_inventory(self.PLUGIN))
        assert found.kinds == {"wordpress-plugin": 1}
        assert [c.get("cpe") for c in json.loads(found.sbom)["components"][1:]] == [self.PLUGIN["cpe"]]
        where = ("/srv/www/wp-content/plugins/contact-form-7/wp-contact-form-7.php",)
        assert found.paths("pkg:wordpress-plugin/Contact%20Form%207@5.3.1") == where, "Grype's own package URL"
        assert found.paths({"type": "wordpress-plugin", "name": "Contact Form 7", "version": "5.3.1"}) == where

    def test_without_a_cpe_or_a_type_nothing_can_match_it_and_it_is_left_out(self):
        no_cpe = {k: v for k, v in self.PLUGIN.items() if k != "cpe"}
        no_type = {**self.PLUGIN, "properties": self.PLUGIN["properties"][1:]}
        file = {"type": "file", "bom-ref": "f1", "name": "/srv/www/x.php"}
        assert applications.read(_inventory(no_cpe, no_type, file)).components == 0

    def test_grype_matches_it_at_its_location(self):
        found = applications.read(_inventory(self.PLUGIN))
        artifact = {"name": "Contact Form 7", "version": "5.3.1", "type": "wordpress-plugin",
                    "purl": "pkg:wordpress-plugin/Contact%20Form%207@5.3.1"}  # fmt: skip
        report = {"matches": [{"vulnerability": {"id": "CVE-2020-35489", "severity": "Critical"},
                               "artifact": artifact}]}  # fmt: skip
        (found_one,) = os_packages.grype_observations(report, "h", applications.LAYER, found.paths)
        assert found_one["package"]["path"].endswith("wp-contact-form-7.php")
        (no_purl,) = os_packages.grype_observations(
            {"matches": [{**report["matches"][0], "artifact": {k: v for k, v in artifact.items() if k != "purl"}}]},
            "h", applications.LAYER, found.paths)  # fmt: skip
        assert no_purl["package"]["path"].endswith("wp-contact-form-7.php")


class TestPackagesWithoutAPackageUrlNamed:
    """The review of PR #40: a CPE-only package's findings carry the name Syft recorded, a non-ASCII
    name still finds its path, and Syft's UNKNOWN version is left out."""

    PLUGIN = TestPackagesWithoutAPackageUrl.PLUGIN

    def _report(self, purl: str, name: str = "Contact Form 7") -> dict:
        artifact = {"name": name, "version": "5.3.1", "type": "wordpress-plugin", "purl": purl}
        return {"matches": [{"vulnerability": {"id": "CVE-2020-35489", "severity": "Critical"}, "artifact": artifact}]}

    def test_findings_are_named_as_syft_recorded(self):
        found = applications.read(_inventory(self.PLUGIN))
        report = self._report("pkg:wordpress-plugin/Contact%20Form%207@5.3.1")
        (one,) = os_packages.grype_observations(report, "h", applications.LAYER, found.paths, found.identity)
        assert (one["package"]["name"], one["package"]["version"]) == ("Contact Form 7", "5.3.1")
        assert one["package"]["path"].endswith("wp-contact-form-7.php")

    def test_a_non_ascii_name_finds_its_path(self):
        plugin = {**self.PLUGIN, "name": "Контакт Форма 7"}
        found = applications.read(_inventory(plugin))
        assert found.paths(
            "pkg:wordpress-plugin/%D0%9A%D0%BE%D0%BD%D1%82%D0%B0%D0%BA%D1%82%20%D0%A4%D0%BE%D1%80%D0%BC%D0%B0%207@5.3.1"
        ) != (None,)

    def test_syfts_unknown_version_is_left_out(self):
        assert applications.read(_inventory({**self.PLUGIN, "version": "UNKNOWN"})).components == 0

    def test_a_component_with_a_package_url_is_named_as_before(self):
        found = applications.read(_inventory(_component("pkg:npm/%40babel/core@7.0.0", "/srv/app/package-lock.json")))
        assert found.identity("pkg:npm/%40babel/core@7.0.0") is None


def test_a_plugin_without_a_location_is_still_named_as_syft_recorded():
    plugin = {**TestPackagesWithoutAPackageUrl.PLUGIN}
    plugin["properties"] = [p for p in plugin["properties"] if not p["name"].startswith("syft:location")]
    found = applications.read(_inventory(plugin))
    assert found.identity("pkg:wordpress-plugin/Contact%20Form%207@5.3.1") == ("Contact Form 7", "5.3.1")
