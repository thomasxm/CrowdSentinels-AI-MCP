"""VEX documents (plan §7.8): a vendor's or the organisation's statement that a vulnerability does
not affect a product. Read: OpenVEX, CycloneDX VEX and CSAF VEX (JSON).

Each `not_affected` statement becomes a rule of one `not_affected` exception request: that CVE in
that package (the purl's name), on every host or on the hosts a selector names. Statements of
any other status (affected, fixed, under investigation) change nothing and are counted. The
request still needs a person's approval and an end date like any exception; the document is
kept verbatim with it, so `not_affected` has its evidence.

The document is data from outside: read with a size cap, parsed as JSON only, every value
checked before it reaches a rule.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import unquote

from src.posture.exceptions import ISSUE, PACKAGE, ExceptionError, request

MAX_VEX_BYTES = 8 << 20
NOT_AFFECTED = {"not_affected", "known_not_affected"}


def read_document(path: Any) -> bytes:
    """A VEX file: a regular file, opened without following a link or blocking, read to the cap."""
    import os
    import stat

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        raise ExceptionError(f"{path}: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ExceptionError(f"{path}: not a regular file")
        content = handle.read(MAX_VEX_BYTES + 1)
    if len(content) > MAX_VEX_BYTES:
        raise ExceptionError(f"{path}: larger than {MAX_VEX_BYTES} bytes")
    return content


def purl_name(purl: Any) -> str | None:
    """pkg:deb/debian/openssl@3.0.11-1?arch=amd64 -> openssl."""
    text = str(purl or "")
    if not text.startswith("pkg:"):
        return None
    path = text[4:].split("?", 1)[0].split("#", 1)[0].split("@", 1)[0]
    name = unquote(path.rsplit("/", 1)[-1]) if "/" in path else None
    return name if name and PACKAGE.fullmatch(name) else None


def _openvex(document: dict[str, Any]) -> tuple[list[tuple[str, str | None, str]], int]:
    found, other = [], 0
    for statement in document.get("statements") or []:
        if not isinstance(statement, dict):
            continue
        if statement.get("status") != "not_affected":
            other += 1
            continue
        vulnerability = statement.get("vulnerability")
        cve = vulnerability.get("name") if isinstance(vulnerability, dict) else vulnerability
        why = str(statement.get("justification") or statement.get("impact_statement") or "")
        products = [p.get("@id") if isinstance(p, dict) else p for p in statement.get("products") or []]
        found += [(str(cve), purl_name(p), why) for p in products or [None]]
    return found, other


def _cyclonedx(document: dict[str, Any]) -> tuple[list[tuple[str, str | None, str]], int]:
    refs = {c.get("bom-ref"): c.get("purl") for c in document.get("components") or [] if isinstance(c, dict)}
    found, other = [], 0
    for vulnerability in document.get("vulnerabilities") or []:
        if not isinstance(vulnerability, dict):
            continue
        analysis = vulnerability.get("analysis") or {}
        if analysis.get("state") != "not_affected":
            other += 1
            continue
        why = str(analysis.get("justification") or analysis.get("detail") or "")
        affects = [a.get("ref") for a in vulnerability.get("affects") or [] if isinstance(a, dict)]
        found += [(str(vulnerability.get("id")), purl_name(refs.get(ref, ref)), why) for ref in affects or [None]]
    return found, other


def _csaf_products(node: Any, into: dict[str, str]) -> None:
    if isinstance(node, dict):
        product = node.get("product")
        if isinstance(product, dict) and product.get("product_id"):
            purl = (product.get("product_identification_helper") or {}).get("purl")
            into[str(product["product_id"])] = purl
        for key in ("branches", "full_product_names", "relationships"):
            for child in node.get(key) or []:
                _csaf_products(child if key != "full_product_names" else {"product": child}, into)
        if isinstance(node.get("full_product_name"), dict):
            _csaf_products({"product": node["full_product_name"]}, into)


def _csaf(document: dict[str, Any]) -> tuple[list[tuple[str, str | None, str]], int]:
    products: dict[str, str] = {}
    _csaf_products(document.get("product_tree") or {}, products)
    found, other = [], 0
    for vulnerability in document.get("vulnerabilities") or []:
        if not isinstance(vulnerability, dict):
            continue
        status = vulnerability.get("product_status") or {}
        ids = [i for key in NOT_AFFECTED for i in status.get(key) or []]
        other += sum(len(v) for k, v in status.items() if k not in NOT_AFFECTED and isinstance(v, list))
        why = " ".join(str(f.get("label") or "") for f in vulnerability.get("flags") or [] if isinstance(f, dict))
        found += [(str(vulnerability.get("cve")), purl_name(products.get(i)), why) for i in ids]
    return found, other


def parse(content: bytes) -> dict[str, Any]:
    """{format, author, id, statements: [(issue, package or None, justification)], other}."""
    if len(content) > MAX_VEX_BYTES:
        raise ExceptionError(f"VEX document larger than {MAX_VEX_BYTES} bytes")
    try:
        document = json.loads(content)
    except ValueError:
        raise ExceptionError("the VEX document is not JSON (OpenVEX, CycloneDX VEX or CSAF VEX)") from None
    if not isinstance(document, dict):
        raise ExceptionError("the VEX document is not a JSON object")
    if "openvex" in str(document.get("@context", "")):
        fmt, (found, other) = "openvex", _openvex(document)
        author, doc_id = document.get("author"), document.get("@id")
    elif document.get("bomFormat") == "CycloneDX":
        fmt, (found, other) = "cyclonedx", _cyclonedx(document)
        author, doc_id = (
            ((document.get("metadata") or {}).get("supplier") or {}).get("name"),
            document.get("serialNumber"),
        )
    elif isinstance(document.get("document"), dict) and (document["document"].get("category") == "csaf_vex"
                                                       or "csaf_version" in document["document"]):  # fmt: skip
        meta = document["document"]
        fmt, (found, other) = "csaf", _csaf(document)
        author, doc_id = (meta.get("publisher") or {}).get("name"), (meta.get("tracking") or {}).get("id")
    else:
        raise ExceptionError("not a VEX document posture reads (OpenVEX, CycloneDX VEX or CSAF VEX)")
    statements = sorted({(i, p, " ".join(w.split())[:200]) for i, p, w in found if ISSUE.fullmatch(i)})
    skipped = sum(1 for i, _p, _w in found if not ISSUE.fullmatch(i))  # no usable vulnerability id
    return {"format": fmt, "author": str(author or "")[:200], "id": str(doc_id or "")[:200],
            "statements": statements, "other": other, "skipped": skipped}  # fmt: skip


def vex_import(ctx: Any, actor: str, content: bytes, until: str, owner: str, selector: str | None = None) -> dict:
    """A `not_affected` exception request from a VEX document (approve it like any other)."""
    from src.posture.exceptions import _hosts

    parsed = parse(content)
    if not parsed["statements"]:
        raise ExceptionError(f"the {parsed['format']} document has no not_affected statement posture can use")
    hosts = _hosts(ctx, selector)
    rules = [{"issue_id": issue, "host": host, "package_name": package}
             for issue, package, _ in parsed["statements"] for host in hosts]  # fmt: skip
    reasons = sorted({why for _, _, why in parsed["statements"] if why})[:5]
    justification = (f"VEX ({parsed['format']}) {parsed['id'] or 'document'} by {parsed['author'] or 'unknown author'}: "
                     f"{len(parsed['statements'])} not_affected statement(s)" + (f"; {'; '.join(reasons)}" if reasons else ""))  # fmt: skip
    source = {"vex_format": parsed["format"], "vex_sha256": hashlib.sha256(content).hexdigest(),
              "vex_author": parsed["author"], "vex_id": parsed["id"], "other_statements": parsed["other"]}  # fmt: skip
    result = request(ctx, actor, kind="not_affected", justification=justification[:2000], owner=owner, until=until,
                     rules=rules, source=source, attachment=content)  # fmt: skip
    return {**result, "vex": {k: parsed[k] for k in ("format", "author", "id", "other", "skipped")}}
