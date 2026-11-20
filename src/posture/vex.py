"""VEX documents: a vendor's or the organisation's statement that a vulnerability does
not affect a product. Read: OpenVEX, CycloneDX VEX and CSAF VEX (JSON).

Each `not_affected` statement whose product is a package URL (purl) becomes a rule of one
`not_affected` exception request: that CVE, in that package of that ecosystem (and at that
version when the purl names one), on every host or on the hosts a selector names. A statement
without a CVE id, or whose product is not a purl with an ecosystem and a name, is skipped and
counted: it never widens to "every package". Statements of any other status (affected, fixed,
under investigation) change nothing and are counted. The request still needs a person's approval
and an end date, like any exception, and the document is kept verbatim with it as evidence.

The document is data from outside: read with a size cap, parsed as JSON only (nesting capped),
every value checked before it reaches a rule, text cleaned before it is shown.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import unquote

from src.posture.exceptions import PACKAGE, ExceptionError, _text, request

MAX_VEX_BYTES = 8 << 20
MAX_DEPTH = 32
NOT_AFFECTED = ("not_affected", "known_not_affected")
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
PURL_TYPE = re.compile(r"[a-z][a-z0-9.+-]{0,31}")
VERSION = re.compile(r"[A-Za-z0-9.+~:_!-]{1,256}")  # distro and language versions; nothing a terminal acts on
Statement = tuple[str, "tuple[str, str, str | None] | None", str]  # (CVE, (type, name, version) or None, why)


def read_document(path: Any) -> bytes:
    """A VEX file: a regular file, opened without following a link or blocking, read to the cap."""
    import os
    import stat

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        raise ExceptionError(f"{path}: {exc.strerror}") from None
    try:  # checked before fdopen, which refuses a directory itself (and the fd would stay open)
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        regular = False
    if not regular:
        os.close(fd)
        raise ExceptionError(f"{path}: not a regular file")
    with os.fdopen(fd, "rb") as handle:
        content = handle.read(MAX_VEX_BYTES + 1)
    if len(content) > MAX_VEX_BYTES:
        raise ExceptionError(f"{path}: larger than {MAX_VEX_BYTES} bytes")
    return content


def purl(value: Any) -> tuple[str, str, str | None] | None:
    """pkg:deb/debian/openssl@3.0.11-1?arch=amd64 -> ("deb", "openssl", "3.0.11-1"); None unless
    the purl has an ecosystem and a valid package name."""
    text = str(value or "")
    if not text.startswith("pkg:"):
        return None
    body = text[4:].split("?", 1)[0].split("#", 1)[0]
    path, _, version = body.partition("@")
    parts = path.split("/")
    if len(parts) < 2:
        return None
    kind, name = parts[0].lower(), unquote(parts[-1])
    version = unquote(version) or None
    if (
        not PURL_TYPE.fullmatch(kind)
        or not PACKAGE.fullmatch(name)
        or (version is not None and not VERSION.fullmatch(version))
    ):
        return None
    return kind, name, version


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _openvex(document: dict[str, Any]) -> tuple[list[Statement], int]:
    found: list[Statement] = []
    other = 0
    for statement in _list(document.get("statements")):
        if not isinstance(statement, dict):
            continue
        if statement.get("status") != "not_affected":
            other += 1
            continue
        vulnerability = statement.get("vulnerability")
        cve = vulnerability.get("name") if isinstance(vulnerability, dict) else vulnerability
        why = str(statement.get("justification") or statement.get("impact_statement") or "")
        products = [p.get("@id") if isinstance(p, dict) else p for p in _list(statement.get("products"))]
        found += [(str(cve), purl(p), why) for p in products] or [(str(cve), None, why)]
    return found, other


def _cyclonedx(document: dict[str, Any]) -> tuple[list[Statement], int]:
    refs = {c.get("bom-ref"): c.get("purl") for c in _list(document.get("components")) if isinstance(c, dict)}
    found: list[Statement] = []
    other = 0
    for vulnerability in _list(document.get("vulnerabilities")):
        if not isinstance(vulnerability, dict):
            continue
        analysis = vulnerability.get("analysis") if isinstance(vulnerability.get("analysis"), dict) else {}
        if analysis.get("state") != "not_affected":
            other += 1
            continue
        why = str(analysis.get("justification") or analysis.get("detail") or "")
        affects = [a.get("ref") for a in _list(vulnerability.get("affects")) if isinstance(a, dict)]
        cve = str(vulnerability.get("id"))
        found += [(cve, purl(refs.get(ref, ref)), why) for ref in affects] or [(cve, None, why)]
    return found, other


def _csaf_products(node: Any, into: dict[str, Any], depth: int = 0) -> None:
    if depth > MAX_DEPTH or not isinstance(node, dict):
        return
    product = node.get("product")
    if isinstance(product, dict) and product.get("product_id"):
        helper = product.get("product_identification_helper")
        into[str(product["product_id"])] = helper.get("purl") if isinstance(helper, dict) else None
    for key in ("branches", "relationships"):
        for child in _list(node.get(key)):
            _csaf_products(child, into, depth + 1)
    for child in _list(node.get("full_product_names")):
        _csaf_products({"product": child}, into, depth + 1)
    if isinstance(node.get("full_product_name"), dict):
        _csaf_products({"product": node["full_product_name"]}, into, depth + 1)


def _csaf(document: dict[str, Any]) -> tuple[list[Statement], int]:
    products: dict[str, Any] = {}
    _csaf_products(document.get("product_tree"), products)
    found: list[Statement] = []
    other = 0
    for vulnerability in _list(document.get("vulnerabilities")):
        if not isinstance(vulnerability, dict):
            continue
        status = vulnerability.get("product_status") if isinstance(vulnerability.get("product_status"), dict) else {}
        ids = [i for key in NOT_AFFECTED for i in _list(status.get(key))]
        other += sum(len(v) for k, v in status.items() if k not in NOT_AFFECTED and isinstance(v, list))
        why = " ".join(str(f.get("label") or "") for f in _list(vulnerability.get("flags")) if isinstance(f, dict))
        found += [(str(vulnerability.get("cve")), purl(products.get(str(i))), why) for i in ids]
    return found, other


def _format(document: dict[str, Any]) -> tuple[str, tuple[list[Statement], int], Any, Any]:
    meta = document.get("document") if isinstance(document.get("document"), dict) else None
    if "openvex" in str(document.get("@context", "")):
        return "openvex", _openvex(document), document.get("author"), document.get("@id")
    if document.get("bomFormat") == "CycloneDX":
        metadata = document.get("metadata") if isinstance(document.get("metadata"), dict) else {}
        supplier = metadata.get("supplier") if isinstance(metadata.get("supplier"), dict) else {}
        return "cyclonedx", _cyclonedx(document), supplier.get("name"), document.get("serialNumber")
    if meta is not None and (meta.get("category") == "csaf_vex" or "csaf_version" in meta):
        publisher = meta.get("publisher") if isinstance(meta.get("publisher"), dict) else {}
        tracking = meta.get("tracking") if isinstance(meta.get("tracking"), dict) else {}
        return "csaf", _csaf(document), publisher.get("name"), tracking.get("id")
    raise ExceptionError("not a VEX document posture reads (OpenVEX, CycloneDX VEX or CSAF VEX)")


def parse(content: bytes) -> dict[str, Any]:
    """{format, author, id, statements: [(CVE, (type, name, version), why)], other, skipped}."""
    if len(content) > MAX_VEX_BYTES:
        raise ExceptionError(f"VEX document larger than {MAX_VEX_BYTES} bytes")
    try:
        document = json.loads(content)
        if not isinstance(document, dict):
            raise ExceptionError("the VEX document is not a JSON object")
        fmt, (found, other), author, doc_id = _format(document)
    except ExceptionError:
        raise
    except RecursionError:
        raise ExceptionError("the VEX document is nested too deeply") from None
    except (ValueError, TypeError, AttributeError):
        raise ExceptionError("the VEX document is not JSON in a shape posture reads") from None
    usable = [(cve, package, why) for cve, package, why in found if CVE.fullmatch(cve) and package is not None]
    unique = {(cve, package, _text(why, "justification", required=False)[:200]) for cve, package, why in usable}
    statements = sorted(unique, key=lambda s: (s[0], s[1][0], s[1][1], s[1][2] is not None, s[1][2] or "", s[2]))
    return {"format": fmt, "author": _text(author, "author", required=False)[:200],
            "id": _text(doc_id, "id", required=False)[:200], "statements": statements, "other": other,
            "skipped": len(found) - len(usable)}  # fmt: skip


def vex_import(ctx: Any, actor: str, content: bytes, until: str, owner: str, selector: str | None = None) -> dict:
    """A `not_affected` exception request from a VEX document (approve it like any other)."""
    from src.posture.exceptions import _hosts

    parsed = parse(content)
    if not parsed["statements"]:
        raise ExceptionError(f"the {parsed['format']} document has no usable not_affected statement (a CVE id and a "
                             f"package URL with its ecosystem and name); {parsed['skipped']} skipped")  # fmt: skip
    hosts = _hosts(ctx, selector)
    rules = [{"issue_id": cve, "host": host, "package_name": name, "package_type": kind, "package_version": version}
             for cve, (kind, name, version), _ in parsed["statements"] for host in hosts]  # fmt: skip
    reasons = sorted({why for _, _, why in parsed["statements"] if why})[:5]
    justification = (f"VEX ({parsed['format']}) {parsed['id'] or 'document'} by {parsed['author'] or 'unknown author'}: "
                     f"{len(parsed['statements'])} not_affected statement(s)" + (f"; {'; '.join(reasons)}" if reasons else ""))  # fmt: skip
    source = {"vex_format": parsed["format"], "vex_sha256": hashlib.sha256(content).hexdigest(),
              "vex_author": parsed["author"], "vex_id": parsed["id"], "other_statements": parsed["other"],
              "skipped_statements": parsed["skipped"]}  # fmt: skip
    result = request(ctx, actor, kind="not_affected", justification=justification[:2000], owner=owner, until=until,
                     rules=rules, source=source, attachment=content)  # fmt: skip
    return {**result, "vex": {k: parsed[k] for k in ("format", "author", "id", "other", "skipped")}}
