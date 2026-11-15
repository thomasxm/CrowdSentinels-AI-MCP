"""FreeBSD VuXML feed (src/posture/enrich/vuxml.py): parsing untrusted documents, matching."""

import json
import lzma

import pytest

from src.posture.enrich import vuxml

HEAD = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<!DOCTYPE vuxml PUBLIC "-//vuxml.org//DTD VuXML 1.1//EN" "http://www.vuxml.org/dtd/vuxml-1/vuxml-11.dtd" [\n'
    '<!ENTITY vuln-2026 SYSTEM "vuln/2026.xml">\n]>\n'
)
VID1, VID2, VID3 = (
    "1fef3562-c848-11f1-ada3-bc241121aa0a",
    "e40e981e-c847-11f1-ada3-bc241121aa0a",
    "0a0b0c0d-0000-11f1-ada3-bc241121aa0a",
)


def _doc(body: str, head: str = HEAD) -> str:
    return f'{head}<vuxml xmlns="http://www.vuxml.org/apps/vuxml-1">{body}</vuxml>\n'


def _vuln(vid: str, packages: str, refs: str = "", extra: str = "", day: str = "2026-10-15") -> str:
    return (f'<vuln vid="{vid}"><topic>FreeBSD -- an issue</topic><affects>{packages}</affects>'
            f"<references>{refs}</references><dates><discovery>2026-10-14</discovery><entry>{day}</entry></dates>"
            f"{extra}</vuln>")  # fmt: skip


KERNEL = ("<package><name>FreeBSD-kernel</name><range><ge>14.4</ge><lt>14.4_11</lt></range>"
          "<range><ge>15.1</ge><lt>15.1_5</lt></range></package>")  # fmt: skip
CURL = "<package><name>curl</name><name>curl-lite</name><range><lt>8.11.1</lt></range></package>"
DOCUMENT = _doc(
    _vuln(VID1, KERNEL, "<cvename>CVE-2026-101308</cvename><freebsdsa>SA-26:71.sound</freebsdsa>")
    + _vuln(VID2, CURL, "<cvename>CVE-2026-0001</cvename><cvename>CVE-2026-0002</cvename>", day="2026-11-01")
    + _vuln(VID3, CURL, extra='<cancelled superseded="1b38aec4-4149-4c7d-851c-3c4de3a1fbd0"/>')
)


def test_rows_per_entry_and_name_without_cancelled_entries(tmp_path):
    path = tmp_path / "vuln.xml"
    path.write_text(DOCUMENT)
    rows = vuxml.parse_document(path)
    assert [(r[0], r[1]) for r in rows] == [(VID1, "FreeBSD-kernel"), (VID2, "curl"), (VID2, "curl-lite")]
    kernel = rows[0]
    assert json.loads(kernel[2]) == [[["ge", "14.4"], ["lt", "14.4_11"]], [["ge", "15.1"], ["lt", "15.1_5"]]]
    assert json.loads(kernel[3]) == ["CVE-2026-101308"] and kernel[5] == "SA-26:71.sound"
    assert json.loads(rows[1][3]) == ["CVE-2026-0001", "CVE-2026-0002"]


@pytest.mark.parametrize(
    "hostile",
    [
        _doc("", head='<?xml version="1.0"?>\n<!DOCTYPE x [<!ENTITY a "aaaa">]>\n<!DOCTYPE y>\n'),
        _doc('<vuln vid="x">&a;</vuln>', head='<?xml version="1.0"?>\n') + '<!ENTITY a "x">',
        _doc("", head='<?xml version="1.0"?>\n<!-- pad -->' + " " * (70 << 10) + "<!DOCTYPE x>\n"),
    ],
)
def test_entities_and_dtds_beyond_the_leading_doctype_are_refused(tmp_path, hostile):
    path = tmp_path / "vuln.xml"
    path.write_text(hostile)
    with pytest.raises(vuxml.VuxmlError, match="DTD or entities"):
        vuxml.parse_document(path)


def test_an_undefined_entity_or_broken_xml_is_a_vuxml_error(tmp_path):
    path = tmp_path / "vuln.xml"
    path.write_text(_doc('<vuln vid="x">&nope;</vuln>'))
    with pytest.raises(vuxml.VuxmlError, match="not well-formed"):
        vuxml.parse_document(path)


def test_ranges_with_bounds_it_does_not_understand_are_dropped(tmp_path):
    odd = ("<package><name>a</name><range><lt>1.0</lt><between>2</between></range></package>"
           "<package><name>b</name><range><lt>bad version!</lt></range></package>"
           "<package><name>bad name!</name><range><lt>1</lt></range></package>")  # fmt: skip
    path = tmp_path / "vuln.xml"
    path.write_text(_doc(_vuln(VID1, odd)))
    assert vuxml.parse_document(path) == []


def test_the_isolated_parser_round_trips_and_reports_failures(tmp_path):
    path = tmp_path / "vuln.xml"
    path.write_text(DOCUMENT)
    rows = vuxml.parse_isolated(path, tmp_path)
    assert len(rows) == 3 and all(isinstance(r, tuple) for r in rows)
    path.write_text(_doc("", head='<?xml version="1.0"?>\n<!DOCTYPE a>\n<!ENTITY b "c">'))
    with pytest.raises(vuxml.VuxmlError, match="could not be parsed .*DTD or entities"):
        vuxml.parse_isolated(path, tmp_path)


def test_parse_feed_expands_and_dates_the_data(tmp_path):
    download = tmp_path / "download"
    download.write_bytes(lzma.compress(DOCUMENT.encode(), format=lzma.FORMAT_XZ))
    built, rows = vuxml.parse_feed(download)
    assert built is not None and built.date().isoformat() == "2026-11-01" and len(rows) == 3


def test_expansion_is_bounded_and_truncation_refused(tmp_path, monkeypatch):
    download = tmp_path / "download"
    download.write_bytes(lzma.compress(b"x" * 4096, format=lzma.FORMAT_XZ))
    monkeypatch.setattr(vuxml, "EXPANDED_MAX_BYTES", 1024)
    with pytest.raises(vuxml.VuxmlError, match="expands beyond"):
        vuxml.expand(download, tmp_path / "out")
    monkeypatch.undo()
    whole = lzma.compress(b"y" * 4096, format=lzma.FORMAT_XZ)
    download.write_bytes(whole[: len(whole) // 2])
    with pytest.raises(vuxml.VuxmlError, match="truncated|not a valid"):
        vuxml.expand(download, tmp_path / "out")
    download.write_bytes(b"not xz at all")
    with pytest.raises(vuxml.VuxmlError, match="not a valid"):
        vuxml.expand(download, tmp_path / "out")


@pytest.mark.parametrize(
    ("version", "expected", "fixed"),
    [("14.4", True, "14.4_11"), ("14.4_10", True, "14.4_11"), ("14.4_11", False, None), ("14.3_9", False, None),
     ("15.1_4", True, "15.1_5"), ("15.1_5", False, None), ("15.2", False, None)],
)  # fmt: skip
def test_a_version_is_affected_inside_a_range_and_fixed_at_its_lt_bound(version, expected, fixed):
    ranges = [[["ge", "14.4"], ["lt", "14.4_11"]], [["ge", "15.1"], ["lt", "15.1_5"]]]
    bounds = vuxml.affected_by(version, ranges)
    assert (bounds is not None) is expected
    assert (vuxml.fixed_in(bounds) if bounds else None) == fixed


def test_le_eq_and_gt_bounds_and_no_fix_without_lt():
    assert vuxml.affected_by("2.0", [[["le", "2.0"]]]) == [["le", "2.0"]]
    assert vuxml.fixed_in([["le", "2.0"]]) is None
    assert vuxml.affected_by("1.5", [[["eq", "1.5"]]]) and not vuxml.affected_by("1.5_1", [[["eq", "1.5"]]])
    assert vuxml.affected_by("3.1", [[["gt", "3.0"], ["lt", "3.2"]]]) and not vuxml.affected_by(
        "3.0", [[["gt", "3.0"]]]
    )


def test_a_document_that_is_not_utf8_is_refused_before_any_entity_can_expand(tmp_path):
    # in UTF-16 the bytes "<!ENTITY" never appear, yet expat would honour the declarations
    bomb = '<?xml version="1.0"?>\n<!DOCTYPE v [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><v>&b;</v>'
    cases = {
        "utf16.xml": "﻿".encode("utf-16-le") + bomb.encode("utf-16-le"),
        "utf16be.xml": bomb.encode("utf-16"),
        "latin1.xml": _doc("", head='<?xml version="1.0" encoding="ISO-8859-1"?>\n').encode(),
        "nul.xml": DOCUMENT.encode().replace(b"<vuxml", b"\x00<vuxml", 1),
    }
    for name, data in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        with pytest.raises(vuxml.VuxmlError, match="not UTF-8|other than UTF-8"):
            vuxml.parse_document(path)
    path = tmp_path / "bom.xml"
    path.write_bytes(b"\xef\xbb\xbf" + DOCUMENT.encode())
    assert len(vuxml.parse_document(path)) == 3, "a UTF-8 byte-order mark is fine"


def test_any_version_with_an_epoch_is_a_bound_pkg_understands(tmp_path):
    samba = "<package><name>samba</name><range><gt>*,1</gt><lt>4.0,1</lt></range></package>"
    path = tmp_path / "vuln.xml"
    path.write_text(_doc(_vuln(VID1, samba)))
    (row,) = vuxml.parse_document(path)
    assert json.loads(row[2]) == [[["gt", "*,1"], ["lt", "4.0,1"]]]
    assert vuxml.affected_by("3.6,1", json.loads(row[2])) and not vuxml.affected_by("4.0,1", json.loads(row[2]))


def test_a_future_dated_entry_does_not_date_the_data(tmp_path):
    download = tmp_path / "download"
    typo = DOCUMENT.replace("<entry>2026-11-01</entry>", "<entry>2062-11-01</entry>", 1)
    download.write_bytes(lzma.compress(typo.encode(), format=lzma.FORMAT_XZ))
    built, rows = vuxml.parse_feed(download)
    assert built is not None and built.date().isoformat() == "2026-10-15" and len(rows) == 3


@pytest.mark.parametrize(
    "hostile",
    [
        '<?xml version="1.0"?>\n<!DOCTYPE v [<!ENTITY a "aaaa">]><v>&a;</v>',
        '<?xml version="1.0"?>\n<!DOCTYPE v SYSTEM "file:///etc/passwd"><v/>',
        '<?xml version="1.0"?>\n<!DOCTYPE v [<!ENTITY x SYSTEM "file:///etc/passwd">]><v>&x;</v>',
        '<?xml version="1.0"?>\n<!DOCTYPE v [<!ENTITY % p SYSTEM "http://example.invalid/x">%p;]><v/>',
    ],
)
def test_the_parser_itself_refuses_dtds_and_entities_even_past_the_byte_check(tmp_path, monkeypatch, hostile):
    monkeypatch.setattr(vuxml, "_without_doctype", lambda raw: raw)  # as if the byte check had been fooled
    path = tmp_path / "vuln.xml"
    path.write_text(hostile)
    with pytest.raises(vuxml.VuxmlError, match="DTD or entities"):
        vuxml.parse_document(path)
