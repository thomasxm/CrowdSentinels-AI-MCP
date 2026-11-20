"""What posture accepts from a host for BloodHound (src/posture/bloodhound_check.py), against a
compromised host trying to rewrite another domain's graph. Every crafted zip of the review of
f5c0476 is here, refused."""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from tests.posture.test_bloodhound_collect import SID, _collection, _file, _zip

from src.posture import bloodhound, bloodhound_check
from src.posture.bloodhound_check import (
    CollectionRefused,
    _checked,
    _document,
    check_against_graph,
    check_isolated,
    parse_collection,
    rebuild,
)

OTHER_SID = "S-1-5-21-7-7-7"


def _raw(name: str, text: str) -> dict[str, bytes]:
    return {name: text.encode()}


class TestParse:
    def test_the_domain_s_own_objects_pass(self):
        collection = parse_collection(_collection("corp.example"), "CORP.example")
        assert (collection.domain, collection.sid, collection.objects) == ("CORP.EXAMPLE", SID, 5)
        assert collection.guids == ["31B2F340-016D-11D2-945F-00C04FB984F9"]

    @pytest.mark.parametrize(("collection", "reason"), [
        # another domain's user, by SID or by its stated domain
        (_collection("corp.example", users=[{"ObjectIdentifier": f"{OTHER_SID}-1105", "Properties": {}}]),
         "users file holds objects of another domain"),
        (_collection("corp.example", users=[{"ObjectIdentifier": f"{SID}-1105", "Properties": {"domain": "B.EXAMPLE"}}]),
         "users file holds objects of another domain"),
        # review probe 2: a GUID object needs a GUID identifier
        (_collection("corp.example", extra={"20261116120000_ous.json": _file("ous", [
            {"ObjectIdentifier": "S-1-5-21-7-7-7-500", "Properties": {"domain": "CORP.EXAMPLE"}}])}),
         "ous file holds objects of another domain"),
        (_collection("corp.example", extra={"20261116120000_ous.json": _file("ous", [
            {"ObjectIdentifier": "AAAA-BBBB", "Properties": {}}])}), "ous file holds objects of another domain"),
        (_collection("corp.example", extra={"evil.dll": b"MZ"}), "not one of SharpHound's"),
        (_collection("corp.example", extra={"20261116120001_users.json": _file("users", [])}), "not one of SharpHound's"),
        (_collection("corp.example", extra={"20261116120000_sites.json": _file("users", [])}), "not SharpHound's shape"),
        (_collection("other.example"), "describes another domain"),
        (_zip({"20261116120000_users.json": _file("users", [])}), "no domains file"),
        (b"PK\x03\x04 broken", "cannot be read"),
    ])  # fmt: skip
    def test_what_is_refused(self, collection, reason):
        with pytest.raises(CollectionRefused, match=reason):
            parse_collection(collection, "corp.example")

    @pytest.mark.parametrize("text", [
        # review probe 4: a second "data" array (Python keeps the last, a streaming reader the first)
        '{"data": [], "meta": {"type": "users"}, "data": [{"ObjectIdentifier": "S-1-5-21-7-7-7-500"}]}',
        # review probe 5: a lower-case key BloodHound's reader may take for ObjectIdentifier
        json.dumps({"data": [{"ObjectIdentifier": f"{SID}-1105", "objectidentifier": f"{OTHER_SID}-500"}],
                    "meta": {"type": "users"}}),
    ])  # fmt: skip
    def test_a_key_repeated_in_any_letter_case_is_refused(self, text):
        collection = _collection("corp.example")
        members = {
            n: zipfile.ZipFile(io.BytesIO(collection)).read(n)
            for n in zipfile.ZipFile(io.BytesIO(collection)).namelist()
        }
        members["20261116120000_users.json"] = text.encode()
        with pytest.raises(CollectionRefused, match="repeats a key"):
            parse_collection(_zip(members), "corp.example")

    def test_the_cap_counts_every_file_together(self, monkeypatch):
        from src.posture import bloodhound_check

        collection = _collection("corp.example")
        with zipfile.ZipFile(io.BytesIO(collection)) as bundle:
            largest, total = max(i.file_size for i in bundle.infolist()), sum(i.file_size for i in bundle.infolist())
        monkeypatch.setattr(bloodhound_check, "MAX_UNCOMPRESSED_BYTES", total - 1)
        assert largest < total - 1
        with pytest.raises(CollectionRefused, match="unpacks to more than"):
            parse_collection(collection, "corp.example")


class _Graph:
    """BloodHound's answers to the graph checks: domains it holds, GUIDs it holds for other domains."""

    def __init__(self, domains=(), foreign_guids=(), fail=False):
        self.domains, self.foreign, self.fail, self.queries = domains, set(foreign_guids), fail, []

    def request(self, method, path, body=None, **_):
        query = body["query"]
        self.queries.append(query)
        if self.fail:
            raise bloodhound.BloodHoundError("HTTP 500: boom", 500)
        if query.startswith("MATCH (d:Domain)"):
            nodes = {
                str(n): {"objectId": sid, "properties": {"name": name}} for n, (name, sid) in enumerate(self.domains)
            }
        else:
            nodes = {str(n): {"objectId": g} for n, g in enumerate(g for g in self.foreign if f"'{g}'" in query)}
        if not nodes:
            raise bloodhound.BloodHoundError("HTTP 404: resource not found", 404)
        return {"data": {"nodes": nodes, "edges": []}}


class TestAgainstTheGraph:
    def test_a_first_collection_and_a_matching_one_pass(self):
        collection = parse_collection(_collection("corp.example"), "corp.example")
        check_against_graph(_Graph(), collection)
        check_against_graph(_Graph(domains=[("CORP.EXAMPLE", SID)]), collection)

    @pytest.mark.parametrize(("graph", "reason"), [
        # review probe 1: the domain's own name, another domain's SID
        (_Graph(domains=[("CORP.EXAMPLE", OTHER_SID)]), "not the one BloodHound holds"),
        (_Graph(domains=[("ROOT.EXAMPLE", SID)]), "not the one BloodHound holds"),
        (_Graph(foreign_guids=["31B2F340-016D-11D2-945F-00C04FB984F9"]), "holds for another domain"),
        (_Graph(fail=True), "could not be asked"),
    ])  # fmt: skip
    def test_what_is_refused(self, graph, reason):
        with pytest.raises(CollectionRefused, match=reason):
            check_against_graph(graph, parse_collection(_collection("corp.example"), "corp.example"))

    def test_only_checked_values_reach_a_query(self):
        graph = _Graph()
        check_against_graph(graph, parse_collection(_collection("corp.example"), "corp.example"))
        assert all("'CORP.EXAMPLE'" in q for q in graph.queries) and any(f"'{SID}'" in q for q in graph.queries)


def test_rebuild_sends_the_checked_documents_and_nothing_else():
    collection = parse_collection(_collection("corp.example"), "corp.example")
    rebuilt = zipfile.ZipFile(io.BytesIO(rebuild(collection)))
    assert sorted(rebuilt.namelist()) == ["posture_domains.json", "posture_gpos.json", "posture_groups.json",
                                          "posture_users.json"]  # fmt: skip
    assert json.loads(rebuilt.read("posture_users.json")) == collection.documents["users"]


# ── review of 0de173f: BloodHound's reader is lenient (Go: any letter case), trusts rename nodes ──
def _with_users(users, domains_extra=None):
    collection = _collection("corp.example", users=users)
    if not domains_extra:
        return collection
    members = {
        n: zipfile.ZipFile(io.BytesIO(collection)).read(n) for n in zipfile.ZipFile(io.BytesIO(collection)).namelist()
    }
    domain = json.loads(members["20261116120000_domains.json"])
    domain["data"][0].update(domains_extra)
    members["20261116120000_domains.json"] = json.dumps(domain).encode()
    return _zip(members)


class TestLenientReader:
    @pytest.mark.parametrize("user", [
        # review HIGH 1: only "properties" (Go reads it as Properties), naming domain B
        {"ObjectIdentifier": f"{SID}-1105", "properties": {"domain": "B.LOCAL", "unconstraineddelegation": True}},
        {"ObjectIdentifier": f"{SID}-1105"},  # no Properties at all
        {"ObjectIdentifier": f"{SID}-1105", "Properties": {}, "domainSid": OTHER_SID},  # DomainSID respelt
        {"objectIdentifier": f"{SID}-1105", "Properties": {}},
    ])  # fmt: skip
    def test_a_checked_field_in_another_spelling_or_missing_is_refused(self, user):
        with pytest.raises(CollectionRefused, match="users file holds objects of another domain"):
            parse_collection(_with_users([user]), "corp.example")

    @pytest.mark.parametrize(("trusts", "reason"), [
        ([{"TargetDomainSid": "not-a-sid", "TargetDomainName": "B.LOCAL"}], "names no plain domain"),
        ([{"TargetDomainSid": OTHER_SID, "TargetDomainName": "B LOCAL"}], "names no plain domain"),
        ([{"TargetDomainSid": SID, "TargetDomainName": "B.LOCAL"}], "the collected domain itself"),
        ([{"TargetDomainSid": OTHER_SID, "TargetDomainName": "CORP.EXAMPLE"}], "the collected domain itself"),
        ([{"targetdomainsid": OTHER_SID, "TargetDomainName": "B.LOCAL"}], "not SharpHound's shape"),
        ("not a list", "not SharpHound's shape"),
    ])  # fmt: skip
    def test_a_trust_that_is_not_plain_is_refused(self, trusts, reason):
        with pytest.raises(CollectionRefused, match=reason):
            parse_collection(_with_users(None, {"Trusts": trusts}), "corp.example")

    def test_a_trust_that_would_rename_a_held_domain_is_refused(self):
        trust = {"Trusts": [{"TargetDomainSid": OTHER_SID, "TargetDomainName": "EVIL.LOCAL"}]}
        collection = parse_collection(_with_users(None, trust), "corp.example")
        assert collection.trusts == [(OTHER_SID, "EVIL.LOCAL")]
        with pytest.raises(CollectionRefused, match="under another name or SID"):
            check_against_graph(_Graph(domains=[("B.LOCAL", OTHER_SID)]), collection)
        check_against_graph(_Graph(domains=[("EVIL.LOCAL", OTHER_SID)]), collection)  # its own name: fine

    def test_nan_is_refused(self):
        collection = _collection("corp.example")
        members = {
            n: zipfile.ZipFile(io.BytesIO(collection)).read(n)
            for n in zipfile.ZipFile(io.BytesIO(collection)).namelist()
        }
        members["20261116120000_users.json"] = (
            b'{"data": [{"ObjectIdentifier": "%s-1105", "Properties": {"x": NaN}}], "meta": {"type": "users"}}'
            % SID.encode()
        )
        with pytest.raises(CollectionRefused, match="NaN"):
            parse_collection(_zip(members), "corp.example")


class TestBindingSeesStubs:
    def test_a_domain_known_only_through_a_trust_binds_its_sid_too(self):
        graph = _Graph(domains=[("CORP.EXAMPLE", OTHER_SID)])
        check_against_graph(_Graph(), parse_collection(_collection("corp.example"), "corp.example"))
        with pytest.raises(CollectionRefused, match="not the one BloodHound holds"):
            check_against_graph(graph, parse_collection(_collection("corp.example"), "corp.example"))
        assert "collected" not in graph.queries[0], "stubs count: no collected filter"

    def test_a_guid_held_as_a_reference_only_counts_as_another_domain_s(self):
        graph = _Graph()
        check_against_graph(graph, parse_collection(_collection("corp.example"), "corp.example"))
        assert any("coalesce(n.domain, '')" in q for q in graph.queries)


# ── review of 34a599a: more of BloodHound's ingest, and legitimate output not refused ──────────────
def _with_object(kind: str, item: dict) -> bytes:
    return _collection("corp.example", extra={f"20261116120000_{kind}.json": _file(kind, [item])})


class TestMoreIngestPaths:
    def test_a_forest_wide_object_naming_another_domain_is_left_out_not_uploaded(self):
        """A child domain's collection names the forest root for configuration-partition objects:
        left out (the root's own collection brings them), never refusing the collection."""
        store = {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555", "DomainSID": OTHER_SID,
                 "Properties": {"domain": "ROOT.EXAMPLE"}}  # fmt: skip
        collection = parse_collection(_with_object("ntauthstores", store), "corp.example")
        assert collection.left_out == 1 and collection.documents["ntauthstores"]["data"] == []
        rebuilt = zipfile.ZipFile(io.BytesIO(rebuild(collection)))
        assert json.loads(rebuilt.read("posture_ntauthstores.json"))["data"] == []

    def test_a_domain_object_s_own_types_still_refuse(self):
        with pytest.raises(CollectionRefused, match="ous file holds objects of another domain"):
            parse_collection(_with_object("ous", {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555",
                                                  "Properties": {"domain": "ROOT.EXAMPLE"}}), "corp.example")  # fmt: skip

    @pytest.mark.parametrize("field", [
        {"LocalNames": [{"ObjectIdentifier": OTHER_SID, "Name": "EVIL"}]},  # review HIGH 2: renames B's node
        {"LocalGroups": [{"ObjectIdentifier": f"{OTHER_SID}-544", "Results": []}]},
        {"Sessions": {"Collected": True, "Results": [{"UserSID": f"{OTHER_SID}-500"}]}},
        {"NtlmSessions": {"Collected": True, "Results": [{"UserSID": f"{OTHER_SID}-500"}]}},
        {"localnames": [{"ObjectIdentifier": OTHER_SID}]},  # and in another spelling
    ])  # fmt: skip
    def test_what_dconly_never_collects_is_refused(self, field):
        computer = {"ObjectIdentifier": f"{SID}-1200", "Properties": {"domain": "CORP.EXAMPLE"}, **field}
        with pytest.raises(CollectionRefused, match="computers file holds objects of another domain"):
            parse_collection(_with_object("computers", computer), "corp.example")

    def test_dconly_s_empty_sections_pass(self):
        computer = {"ObjectIdentifier": f"{SID}-1200", "Properties": {"domain": "CORP.EXAMPLE"}, "LocalGroups": [],
                    "Sessions": {"Collected": False, "FailureReason": None, "Results": []}}  # fmt: skip
        assert parse_collection(_with_object("computers", computer), "corp.example").objects == 6

    @pytest.mark.parametrize("changes", [
        {"AffectedComputers": [{"ObjectIdentifier": f"{OTHER_SID}-1000", "ObjectType": "Computer"}]},  # review HIGH 1
        {"affectedcomputers": [{"ObjectIdentifier": f"{OTHER_SID}-1000"}]},
        "not a dict",
    ])  # fmt: skip
    def test_gpo_changes_reach_the_domain_s_computers_only(self, changes):
        ou = {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555", "Properties": {"domain": "CORP.EXAMPLE"},
              "GPOChanges": changes}  # fmt: skip
        with pytest.raises(CollectionRefused, match="ous file holds objects of another domain"):
            parse_collection(_with_object("ous", ou), "corp.example")

    def test_a_downlevel_trust_by_netbios_name_passes(self):
        trust = {"Trusts": [{"TargetDomainSid": OTHER_SID, "TargetDomainName": "LEGACY"}]}
        assert parse_collection(_with_users(None, trust), "corp.example").trusts == [(OTHER_SID, "LEGACY")]

    def test_a_trust_binding_a_held_name_to_a_fresh_sid_is_refused(self):
        """Review MEDIUM 5: found by name too, so a second Domain node with B's name cannot be made."""
        trust = {"Trusts": [{"TargetDomainSid": "S-1-5-21-8-8-8", "TargetDomainName": "B.LOCAL"}]}
        with pytest.raises(CollectionRefused, match="under another name or SID"):
            check_against_graph(
                _Graph(domains=[("B.LOCAL", OTHER_SID)]), parse_collection(_with_users(None, trust), "corp.example")
            )

    def test_an_overflowing_number_is_refused(self):
        collection = _collection("corp.example")
        members = {
            n: zipfile.ZipFile(io.BytesIO(collection)).read(n)
            for n in zipfile.ZipFile(io.BytesIO(collection)).namelist()
        }
        members["20261116120000_users.json"] = (
            b'{"data": [{"ObjectIdentifier": "%s-1105", "Properties": {"x": 1e999}}], "meta": {"type": "users"}}'
            % SID.encode()
        )
        with pytest.raises(CollectionRefused, match="number"):
            parse_collection(_zip(members), "corp.example")


# ── review of c9f5c25/c976b24 ─────────────────────────────────────────────────────────────────────
class TestFinalReview:
    def test_a_lower_case_results_is_another_spelling(self):
        computer = {"ObjectIdentifier": f"{SID}-1200", "Properties": {"domain": "CORP.EXAMPLE"},
                    "Sessions": {"Collected": True, "results": [{"UserSID": f"{OTHER_SID}-500"}]}}  # fmt: skip
        with pytest.raises(CollectionRefused, match="computers file holds objects of another domain"):
            parse_collection(_with_object("computers", computer), "corp.example")

    @pytest.mark.parametrize("depth", [2000, 200_000])
    def test_a_very_deep_object_is_judged_or_refused_never_a_crash(self, depth):
        nested = '{"x": ' * depth + "1" + "}" * depth
        user = (
            '{"ObjectIdentifier": "'
            + SID
            + '-1105", "Properties": {"domain": "CORP.EXAMPLE"}, "Aces": ['
            + nested
            + "]}"
        )
        collection = _collection("corp.example")
        members = {
            n: zipfile.ZipFile(io.BytesIO(collection)).read(n)
            for n in zipfile.ZipFile(io.BytesIO(collection)).namelist()
        }
        members["20261116120000_users.json"] = ('{"data": [' + user + '], "meta": {"type": "users"}}').encode()
        try:
            parse_collection(_zip(members), "corp.example")
        except CollectionRefused:
            pass  # refusing it is fine too; anything else (RecursionError) is not

    def test_a_configuration_partition_container_of_a_child_domain_is_left_out(self):
        """The real lab collection holds 185 configuration-partition containers; a child domain's
        collection names the forest root for them."""
        container = {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555",
                     "Properties": {"domain": "ROOT.EXAMPLE",
                                    "distinguishedname": "CN=AIA,CN=PUBLIC KEY SERVICES,CN=SERVICES,CN=CONFIGURATION,DC=ROOT,DC=EXAMPLE"}}  # fmt: skip
        collection = parse_collection(_with_object("containers", container), "corp.example")
        assert collection.left_out == 1 and collection.documents["containers"]["data"] == []

    def test_the_configuration_partition_s_root_container_is_left_out_too(self):
        root = {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555",
                "Properties": {"domain": "ROOT.EXAMPLE", "distinguishedname": "CN=CONFIGURATION,DC=ROOT,DC=EXAMPLE"}}  # fmt: skip
        assert parse_collection(_with_object("containers", root), "corp.example").left_out == 1

    def test_a_domain_partition_container_of_another_domain_still_refuses(self):
        container = {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555",
                     "Properties": {"domain": "ROOT.EXAMPLE", "distinguishedname": "CN=USERS,DC=ROOT,DC=EXAMPLE"}}  # fmt: skip
        with pytest.raises(CollectionRefused, match="containers file holds objects of another domain"):
            parse_collection(_with_object("containers", container), "corp.example")

    def test_an_integer_beyond_a_float64_is_refused(self):
        collection = _collection("corp.example")
        members = {
            n: zipfile.ZipFile(io.BytesIO(collection)).read(n)
            for n in zipfile.ZipFile(io.BytesIO(collection)).namelist()
        }
        members["20261116120000_users.json"] = (
            b'{"data": [{"ObjectIdentifier": "%s-1105", "Properties": {"x": %s}}], "meta": {"type": "users"}}'
            % (SID.encode(), b"9" * 400)
        )
        with pytest.raises(CollectionRefused, match="number"):
            parse_collection(_zip(members), "corp.example")


def _members_of(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        return {i.filename: bundle.read(i) for i in bundle.infolist()}


class TestIsolatedCheck:
    """The check runs in a child process under a memory limit: the byte cap bounds what is read,
    not the Python objects made from it (review of d5c93ca: a 64 KB zip took 1.76 GB)."""

    def test_a_small_zip_unpacking_to_millions_of_objects_is_refused_within_the_limit(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "CHECK_MEMORY", 768 << 20)
        users = b'{"data":[' + b"{}," * (22 << 20) + b'{}],"meta":{"type":"users","count":0}}'
        domains = _file("domains", [{"ObjectIdentifier": SID, "Properties": {"name": "CORP.EXAMPLE"}}])
        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("20261116120000_domains.json", domains)
            archive.writestr("20261116120000_users.json", users)
        assert len(bundle.getvalue()) < 1 << 20 and len(users) > 64 << 20
        with pytest.raises(CollectionRefused, match="needs more memory than the check may use .768 MiB"):
            check_isolated(bundle.getvalue(), "corp.example")

    def test_a_collection_comes_back_as_the_check_in_process_gives_it(self):
        data = _collection("corp.example")
        collection, checked = check_isolated(data, "corp.example")
        direct = parse_collection(data, "corp.example")
        assert (collection.domain, collection.sid, collection.guids, collection.trusts, collection.objects,
                collection.left_out) == (direct.domain, direct.sid, direct.guids, direct.trusts, direct.objects,
                                         direct.left_out)  # fmt: skip
        assert collection.documents == {} and _members_of(checked) == _members_of(rebuild(direct))

    def test_a_refusal_keeps_its_reason(self):
        with pytest.raises(CollectionRefused, match="describes another domain"):
            check_isolated(_collection("corp.example"), "other.example")

    def test_a_check_that_takes_too_long_is_refused(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "CHECK_TIMEOUT", 0.001)
        with pytest.raises(CollectionRefused, match="took too long"):
            check_isolated(_collection("corp.example"), "corp.example")

    def test_a_check_that_cannot_start_is_refused(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check.sys, "executable", "/nonexistent/python")
        with pytest.raises(CollectionRefused, match="did not start"):
            check_isolated(_collection("corp.example"), "corp.example")

    def test_a_check_that_fails_otherwise_is_refused(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "_CHILD", "import sys; sys.exit(9)")
        with pytest.raises(CollectionRefused, match="could not be checked"):
            check_isolated(_collection("corp.example"), "corp.example")

    @pytest.mark.parametrize(
        "change",
        [
            {"domain": "OTHER.EXAMPLE"},
            {"sid": "S-1-5-21-1-2-3' OR 1=1 //"},
            {"guids": ["not-a-guid"]},
            {"trusts": [["S-1-5-21-4-5-6", "A' OR 1=1"]]},
            {"trusts": [["S-1-5-21-4-5-6", "A" * 250 + ".EXAMPLE"]]},
            {"trusts": [("S-1-5-21-4-5-6",)]},
            {"objects": True},
            {"left_out": -1},
            {"sid": None},
        ],
    )
    def test_an_answer_out_of_pattern_never_reaches_a_query(self, change):
        good = {"domain": "CORP.EXAMPLE", "sid": SID, "guids": [], "trusts": [], "objects": 1, "left_out": 0}
        assert _checked(good, "corp.example").sid == SID
        with pytest.raises(CollectionRefused, match="cannot use"):
            _checked({**good, **change}, "corp.example")

    def test_an_answer_missing_a_field_is_refused(self):
        with pytest.raises(CollectionRefused, match="cannot use"):
            _checked({"domain": "CORP.EXAMPLE"}, "corp.example")


def test_the_read_budget_stops_a_member_read_past_it():
    with zipfile.ZipFile(io.BytesIO(_collection("corp.example"))) as bundle:
        info = bundle.getinfo("20261116120000_domains.json")
        assert _document(bundle, info, "domains", [info.file_size])["meta"]["type"] == "domains"
        with pytest.raises(CollectionRefused, match="unpacks to more than"):
            _document(bundle, info, "domains", [info.file_size - 1])


# ── review of a50efeb: what the child hands back is bounded too (queries, memory, the temp folder) ──
GPO = {"ObjectIdentifier": "6AC1786C-016F-11D2-945F-00C04FB984F9", "Properties": {"domain": "CORP.EXAMPLE"}}


class TestBoundedSummary:
    @pytest.mark.parametrize("times", [2, 50_000])
    def test_a_trust_listed_twice_is_checked_and_sent_once(self, times):
        """Repeats (AD replication-conflict copies can list one twice) are dropped from the query list
        and from the file BloodHound ingests, without refusing the domain (reviews of ba55bad, 4c15a0b)."""
        repeated = [{"TargetDomainSid": OTHER_SID, "TargetDomainName": "B.EXAMPLE"}] * times
        collection, rebuilt = check_isolated(_with_users(None, {"Trusts": repeated}), "corp.example")
        assert collection.trusts == [(OTHER_SID, "B.EXAMPLE")]
        domains = json.loads(zipfile.ZipFile(io.BytesIO(rebuilt)).read("posture_domains.json"))
        assert len(domains["data"][0]["Trusts"]) == 1

    def test_more_distinct_trusts_than_the_cap_are_refused(self):
        many = [{"TargetDomainSid": f"S-1-5-21-7-7-{n}", "TargetDomainName": f"D{n}.EXAMPLE"}
                for n in range(bloodhound_check.MAX_TRUSTS + 1)]  # fmt: skip
        with pytest.raises(CollectionRefused, match=r"more than 100 trusts"):
            check_isolated(_with_users(None, {"Trusts": many}), "corp.example")

    def test_one_guid_repeated_is_one_guid(self):
        data = _collection("corp.example", extra={"20261116120000_ous.json": _file("ous", [GPO] * 20_000)})
        assert parse_collection(data, "corp.example").guids.count(GPO["ObjectIdentifier"]) == 1
        collection, _ = check_isolated(data, "corp.example")
        assert collection.guids.count(GPO["ObjectIdentifier"]) == 1

    def test_more_distinct_guids_than_the_cap_are_refused(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "MAX_GUIDS", 1)
        data = _collection("corp.example", extra={"20261116120000_ous.json": _file("ous", [GPO])})
        with pytest.raises(CollectionRefused, match="distinct objects by GUID"):
            parse_collection(data, "corp.example")

    @pytest.mark.parametrize("field", ["guids", "trusts"])
    def test_an_answer_over_a_cap_never_reaches_a_query(self, monkeypatch, field):
        monkeypatch.setattr(bloodhound_check, "MAX_GUIDS", 1)
        monkeypatch.setattr(bloodhound_check, "MAX_TRUSTS", 1)
        values = {"guids": [GPO["ObjectIdentifier"], "31B2F340-016D-11D2-945F-00C04FB984F9"],
                  "trusts": [[OTHER_SID, "B.EXAMPLE"], ["S-1-5-21-8-8-8", "C.EXAMPLE"]]}  # fmt: skip
        good = {"domain": "CORP.EXAMPLE", "sid": SID, "guids": [], "trusts": [], "objects": 1, "left_out": 0}
        with pytest.raises(CollectionRefused, match="cannot use"):
            _checked({**good, field: values[field]}, "corp.example")

    def test_a_domain_that_is_not_a_dns_name_never_reaches_a_query(self):
        good = {"domain": "CORP' OR 1=1", "sid": SID, "guids": [], "trusts": [], "objects": 1, "left_out": 0}
        with pytest.raises(CollectionRefused, match="cannot use"):
            _checked(good, "corp' or 1=1")

    def test_a_summary_larger_than_its_cap_is_not_read(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "MAX_SUMMARY_BYTES", 10)
        with pytest.raises(CollectionRefused, match="summary is larger than"):
            check_isolated(_collection("corp.example"), "corp.example")

    def test_a_temporary_folder_that_cannot_be_used_is_a_refusal_not_a_crash(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check.tempfile, "tempdir", "/proc")
        with pytest.raises(CollectionRefused, match="temporary folder"):
            check_isolated(_collection("corp.example"), "corp.example")


def test_the_limits_never_ask_above_a_lower_hard_limit_and_no_core_file(monkeypatch):
    import resource

    hard = {resource.RLIMIT_AS: 1 << 30, resource.RLIMIT_CPU: resource.RLIM_INFINITY,
            resource.RLIMIT_CORE: resource.RLIM_INFINITY}  # fmt: skip
    asked = {}
    monkeypatch.setattr(bloodhound_check.resource, "getrlimit", lambda kind: (0, hard[kind]))
    monkeypatch.setattr(bloodhound_check.resource, "setrlimit", lambda kind, pair: asked.__setitem__(kind, pair))
    bloodhound_check._limit(bloodhound_check.CHECK_MEMORY, bloodhound_check.CHECK_TIMEOUT)
    assert asked[resource.RLIMIT_AS] == (1 << 30, 1 << 30)
    assert asked[resource.RLIMIT_CPU] == (bloodhound_check.CHECK_TIMEOUT,) * 2
    assert asked[resource.RLIMIT_CORE] == (0, 0)


# ── review of ba55bad: the rebuilt zip is bounded; BloodHound's odd answers are refusals ─────────────
class TestRebuiltAndAnswers:
    def test_the_rebuilt_files_are_utf8_not_escapes(self):
        user = {"ObjectIdentifier": f"{SID}-1105", "Properties": {"domain": "CORP.EXAMPLE", "name": "用户@CORP"}}
        rebuilt = rebuild(parse_collection(_with_users([user]), "corp.example"))
        assert "用户@CORP".encode() in zipfile.ZipFile(io.BytesIO(rebuilt)).read("posture_users.json")

    def test_a_rebuild_larger_than_posture_reads_is_refused(self, monkeypatch):
        collection = parse_collection(_collection("corp.example"), "corp.example")
        monkeypatch.setattr(bloodhound_check, "MAX_UNCOMPRESSED_BYTES", 100)
        with pytest.raises(CollectionRefused, match="rebuilt, it would unpack to more than"):
            rebuild(collection)

    def test_a_rebuilt_zip_larger_than_posture_reads_is_not_read(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "MAX_UNCOMPRESSED_BYTES", 10)
        with pytest.raises(CollectionRefused, match="rebuilt, it is larger than"):
            check_isolated(_collection("corp.example"), "corp.example")

    def test_text_that_is_not_valid_unicode_is_refused(self):
        users = _file("users", []).replace(b'"data": []', b'"data": [{"ObjectIdentifier": "' + SID.encode()
                                           + b'-1105", "Properties": {"domain": "CORP.EXAMPLE", "name": "\\ud800"}}]')  # fmt: skip
        members = _members_of(_collection("corp.example"))
        members["20261116120000_users.json"] = users
        with pytest.raises(CollectionRefused, match="not valid Unicode"):
            rebuild(parse_collection(_zip(members), "corp.example"))

    def test_a_child_killed_by_its_limit_says_so(self, monkeypatch):
        monkeypatch.setattr(bloodhound_check, "_CHILD", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)")
        with pytest.raises(CollectionRefused, match="stopped by its time or memory limit"):
            check_isolated(_collection("corp.example"), "corp.example")

    def test_a_node_of_another_shape_is_a_refusal_not_a_crash(self):
        class _Odd:
            def request(self, method, path, body=None, **_):
                return {"data": {"nodes": {"1": "not a node"}}}

        collection = parse_collection(_collection("corp.example"), "corp.example")
        with pytest.raises(CollectionRefused, match="could not be read"):
            check_against_graph(_Odd(), collection)


def test_a_zip_compressed_in_a_way_sharphound_does_not_write_is_refused():
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_LZMA) as archive:
        for name, data in _members_of(_collection("corp.example")).items():
            archive.writestr(name, data)
    with pytest.raises(CollectionRefused, match="compressed in a way"):
        parse_collection(bundle.getvalue(), "corp.example")


def test_two_different_entries_for_one_target_are_both_sent_and_queried_once():
    """Only exact copies are dropped: a weaker second entry (inbound, no SID filtering) must still
    reach BloodHound (review of 6ae28dc)."""
    trusts = [{"TargetDomainSid": OTHER_SID, "TargetDomainName": "B.EXAMPLE", "TrustDirection": "Outbound",
               "SidFilteringEnabled": True},
              {"TargetDomainSid": OTHER_SID, "TargetDomainName": "B.EXAMPLE", "TrustDirection": "Inbound",
               "SidFilteringEnabled": False}]  # fmt: skip
    collection, rebuilt = check_isolated(_with_users(None, {"Trusts": trusts}), "corp.example")
    assert collection.trusts == [(OTHER_SID, "B.EXAMPLE")]
    sent = json.loads(zipfile.ZipFile(io.BytesIO(rebuilt)).read("posture_domains.json"))["data"][0]["Trusts"]
    assert [t["TrustDirection"] for t in sent] == ["Outbound", "Inbound"]


def test_every_kept_trust_entry_counts_against_the_cap(monkeypatch):
    monkeypatch.setattr(bloodhound_check, "MAX_TRUSTS", 2)
    trusts = [{"TargetDomainSid": OTHER_SID, "TargetDomainName": "B.EXAMPLE", "TrustType": n} for n in range(3)]
    with pytest.raises(CollectionRefused, match="more than 2 trusts"):
        parse_collection(_with_users(None, {"Trusts": trusts}), "corp.example")


# ── review of d26f4f3: Python's upper() is not Go's (BloodHound): non-ASCII lookalikes are refused ──
FINANCE_SID = "S-1-5-21-5-5-5"


@pytest.mark.parametrize("name", ["\ufb01nance.example", "fina\u00dfe.example", 123, True, None])
def test_a_trust_named_by_a_lookalike_or_not_text_is_refused(name):
    """ﬁnance.example passes Python's upper() as FINANCE.EXAMPLE, but BloodHound keeps the ligature
    and would rename the node it holds for that SID."""
    trust = {"TargetDomainSid": FINANCE_SID, "TargetDomainName": name}
    with pytest.raises(CollectionRefused, match="names no plain domain"):
        parse_collection(_with_users(None, {"Trusts": [trust]}), "corp.example")


def test_a_domain_or_object_named_by_a_lookalike_is_refused():
    members = _members_of(_collection("finance.example"))
    domains = json.loads(members["20261116120000_domains.json"])
    domains["data"][0]["Properties"]["name"] = "\ufb01nance.example"
    members["20261116120000_domains.json"] = json.dumps(domains).encode()
    with pytest.raises(CollectionRefused, match="describes another domain"):
        parse_collection(_zip(members), "finance.example")
    user = {"ObjectIdentifier": f"{SID}-1105", "Properties": {"domain": "CORP.EXAMPLE"}}
    for odd in (
        {**user, "ObjectIdentifier": f"{SID}-11\u0130"},
        {**user, "Properties": {"domain": "corp.exampl\u0435"}},
    ):
        with pytest.raises(CollectionRefused):
            parse_collection(_with_users([odd]), "corp.example")


def test_a_name_bloodhound_holds_as_a_lookalike_never_matches_the_plain_one():
    class _Held:
        def request(self, method, path, body=None, **_):
            query = body["query"]
            if FINANCE_SID in query:  # the trust target's node, renamed earlier to a lookalike
                return {
                    "data": {"nodes": {"1": {"objectId": FINANCE_SID, "properties": {"name": "\ufb01NANCE.EXAMPLE"}}}}
                }
            return {"data": {"nodes": {}}}

    trust = {"TargetDomainSid": FINANCE_SID, "TargetDomainName": "FINANCE.EXAMPLE"}
    collection = parse_collection(_with_users(None, {"Trusts": [trust]}), "corp.example")
    with pytest.raises(CollectionRefused, match="under another name or SID"):
        check_against_graph(_Held(), collection)


# ── review of 1106d31: what is checked is exactly what is sent (SharpHound writes these upper-case) ──
@pytest.mark.parametrize(
    "trust",
    [
        {"TargetDomainSid": "s-1-5-21-7-7-7", "TargetDomainName": "B.EXAMPLE"},
        {"TargetDomainSid": OTHER_SID, "TargetDomainName": "b.example"},
    ],
)
def test_a_trust_not_written_as_sharphound_writes_it_is_refused(trust):
    """BloodHound stores a trust target's domainsid as sent: a lower-case copy checked as upper-case
    would overwrite another domain's node."""
    with pytest.raises(CollectionRefused, match="names no plain domain"):
        parse_collection(_with_users(None, {"Trusts": [trust]}), "corp.example")


@pytest.mark.parametrize(
    "props",
    [
        {"domain": "corp.example"},
        {"domain": "Corp.Example"},
        {"domain": "CORP.EXAMPLE", "domainsid": SID.lower()},
    ],
)
def test_a_stated_domain_or_sid_not_written_as_sharphound_writes_it_is_refused(props):
    user = {"ObjectIdentifier": f"{SID}-1105", "Properties": props}
    with pytest.raises(CollectionRefused, match="another domain"):
        parse_collection(_with_users([user]), "corp.example")


def test_a_stated_domain_that_python_but_not_go_upper_cases_alike_is_refused():
    """The case Python and Go disagree on: ﬁnance.example upper-cases to FINANCE.EXAMPLE in Python only."""
    members = _members_of(_collection("finance.example"))
    users = json.loads(members["20261116120000_users.json"])
    users["data"][0]["Properties"]["domain"] = "\ufb01NANCE.EXAMPLE"
    members["20261116120000_users.json"] = json.dumps(users).encode()
    with pytest.raises(CollectionRefused, match="another domain"):
        parse_collection(_zip(members), "finance.example")


def test_a_gpo_target_not_written_as_sharphound_writes_it_is_refused():
    gpo_target = {"ObjectIdentifier": f"{SID}-1105".lower()}
    domain_extra = {"GPOChanges": {"AffectedComputers": [gpo_target]}}
    with pytest.raises(CollectionRefused, match="its domains file holds objects of another domain"):
        parse_collection(_with_users(None, domain_extra), "corp.example")


def test_an_object_id_bloodhound_holds_in_another_case_never_matches():
    assert bloodhound_check._held_text("s-1-5-21-5-5-5") == "s-1-5-21-5-5-5" != FINANCE_SID
    assert bloodhound_check._held_text(None) == "" and bloodhound_check._held_text(FINANCE_SID) == FINANCE_SID


# ── review of 8bcdc88: a child domain's collection is not refused for the root's Enterprise DCs ────
def _child_with_root_enterprise_dcs(domain: str = "ROOT.EXAMPLE", identifier: str = "ROOT.EXAMPLE-S-1-5-9") -> bytes:
    """SharpHound's GetEnterpriseDCGroups: in a child domain, the forest root's Enterprise Domain
    Controllers group, under the root's name and domain, with the child's DCs as members."""
    members = _members_of(_collection("corp.example"))
    groups = json.loads(members["20261116120000_groups.json"])
    groups["data"].append({"ObjectIdentifier": identifier, "Properties": {"domain": domain, "name": f"ENTERPRISE DOMAIN CONTROLLERS@{domain}"},
                           "Members": [{"ObjectIdentifier": f"{SID}-1000", "ObjectType": "Computer"}]})  # fmt: skip
    members["20261116120000_groups.json"] = json.dumps(groups).encode()
    return _zip(members)


def test_the_root_s_enterprise_dcs_group_in_a_child_domain_is_left_out_not_refused():
    collection = parse_collection(_child_with_root_enterprise_dcs(), "corp.example")
    assert collection.left_out == 1
    assert all(g["ObjectIdentifier"] != "ROOT.EXAMPLE-S-1-5-9" for g in collection.documents["groups"]["data"])


@pytest.mark.parametrize("identifier", ["ROOT.EXAMPLE-S-1-5-11", "ROOT.EXAMPLE-S-1-1-0",
                                        "ROOT.EXAMPLE-S-1-5-32-544", "ROOT.EXAMPLE-S-1-5-32-554"])  # fmt: skip
def test_the_root_s_well_known_groups_named_by_configuration_acls_are_left_out(identifier):
    """A real child-domain DCOnly collection: sites and certificate templates live in the
    configuration partition, and SharpHound writes the principals their ACLs name under the root
    (review of 9f6462c)."""
    collection = parse_collection(_child_with_root_enterprise_dcs("ROOT.EXAMPLE", identifier), "corp.example")
    assert collection.left_out == 1


@pytest.mark.parametrize(("domain", "identifier"), [("OTHER.EXAMPLE", "ROOT.EXAMPLE-S-1-5-9"),
                                                    ("root.example", "root.example-S-1-5-9"),
                                                    ("ROOT.EXAMPLE", "ROOT.EXAMPLE-S-1-5-21-9"),
                                                    ("ROOT.EXAMPLE", "ROOT.EXAMPLE-S-1-5-X")])  # fmt: skip
def test_only_a_well_known_principal_under_its_own_root_name_is_left_out(domain, identifier):
    with pytest.raises(CollectionRefused, match="its groups file holds objects of another domain"):
        parse_collection(_child_with_root_enterprise_dcs(domain, identifier), "corp.example")


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda d: d["data"][0].update(ObjectIdentifier=SID.lower()), "describes another domain"),
        (lambda d: d["data"][0]["Properties"].update(name="corp.example"), "describes another domain"),
    ],
)
def test_the_domain_object_not_written_as_sharphound_writes_it_is_refused(change, reason):
    members = _members_of(_collection("corp.example"))
    domains = json.loads(members["20261116120000_domains.json"])
    change(domains)
    members["20261116120000_domains.json"] = json.dumps(domains).encode()
    with pytest.raises(CollectionRefused, match=reason):
        parse_collection(_zip(members), "corp.example")


@pytest.mark.parametrize("user", [{"ObjectIdentifier": f"{SID}-1105".lower(), "Properties": {"domain": "CORP.EXAMPLE"}},
                                  {"ObjectIdentifier": f"{SID}-1105", "Properties": {"domain": "CORP.EXAMPLE"},
                                   "DomainSID": SID.lower()}])  # fmt: skip
def test_an_object_id_or_domain_sid_not_written_as_sharphound_writes_it_is_refused(user):
    with pytest.raises(CollectionRefused, match="its users file holds objects of another domain"):
        parse_collection(_with_users([user]), "corp.example")


def test_a_trust_target_bloodhound_holds_under_another_case_is_refused():
    class _Held:
        def request(self, method, path, body=None, **_):
            if FINANCE_SID in body["query"]:
                return {
                    "data": {
                        "nodes": {"1": {"objectId": FINANCE_SID.lower(), "properties": {"name": "FINANCE.EXAMPLE"}}}
                    }
                }
            return {"data": {"nodes": {}}}

    trust = {"TargetDomainSid": FINANCE_SID, "TargetDomainName": "FINANCE.EXAMPLE"}
    with pytest.raises(CollectionRefused, match="under another name or SID"):
        check_against_graph(_Held(), parse_collection(_with_users(None, {"Trusts": [trust]}), "corp.example"))


def test_the_collected_domain_s_own_well_known_group_stating_another_sid_is_refused_not_left_out():
    members = _members_of(_collection("corp.example"))
    groups = json.loads(members["20261116120000_groups.json"])
    groups["data"].append({"ObjectIdentifier": "CORP.EXAMPLE-S-1-5-9",
                           "Properties": {"domain": "CORP.EXAMPLE", "domainsid": "S-1-5-21-9-9-9"}})  # fmt: skip
    members["20261116120000_groups.json"] = json.dumps(groups).encode()
    with pytest.raises(CollectionRefused, match="its groups file holds objects of another domain"):
        parse_collection(_zip(members), "corp.example")
