"""What posture accepts from a host for BloodHound (src/posture/bloodhound_check.py), against a
compromised host trying to rewrite another domain's graph. Every crafted zip of the review of
f5c0476 is here, refused."""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from tests.posture.test_bloodhound_collect import SID, _collection, _file, _zip

from src.posture import bloodhound
from src.posture.bloodhound_check import (
    CollectionRefused,
    check_against_graph,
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
        # review probe 3: DomainSID on the CA stores names the collected domain only
        (_collection("corp.example", extra={"20261116120000_ntauthstores.json": _file("ntauthstores", [
            {"ObjectIdentifier": "11111111-2222-3333-4444-555555555555", "DomainSID": OTHER_SID,
             "Properties": {"domain": "CORP.EXAMPLE"}}])}), "ntauthstores file holds objects of another domain"),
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
