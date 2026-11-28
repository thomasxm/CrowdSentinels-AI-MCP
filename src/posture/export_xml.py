"""Findings as one XML document, for consumers that want a structured, vendor-neutral XML report.

Streamed a finding at a time: a `<posture_findings>` root, one `<finding>` per finding with its
host, issue, package, fix and risk. Every attribute value is XML-escaped (quoteattr), so untrusted
package names, titles and paths cannot break the markup. The document is well-formed XML 1.0.
"""

from __future__ import annotations

import re
from typing import Any
from xml.sax.saxutils import quoteattr

HEADER = '<?xml version="1.0" encoding="UTF-8"?>\n'
# characters XML 1.0 forbids even inside an escaped value (C0 controls bar tab/newline/return): a NUL
# or 0x01 from a scanner string would otherwise make the whole document unparseable. Dropped here.
_FORBIDDEN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _a(value: Any) -> str:
    """One `key="value"` is built by the caller; this returns the escaped, quoted value, with any
    XML-1.0-invalid control characters stripped first so the document always parses."""
    return quoteattr(_FORBIDDEN.sub("", "" if value is None else str(value)))


def _attrs(pairs: list[tuple[str, Any]]) -> str:
    return "".join(f" {key}={_a(value)}" for key, value in pairs if value not in (None, ""))


def root_open(meta: dict[str, Any], count: int | None = None) -> bytes:
    attrs = _attrs([("generated", meta.get("generated_at")), ("tenant", meta.get("tenant")),
                    ("filters", meta.get("filters"))])  # fmt: skip
    more = f" count={_a(count)}" if count is not None else ""
    return (HEADER + f"<posture_findings{attrs}{more}>\n").encode("utf-8")


ROOT_CLOSE = b"</posture_findings>\n"


def finding_element(document: dict[str, Any]) -> bytes:
    posture = document["posture"]
    risk = posture.get("risk") or {}
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    package, fix = document.get("package") or {}, posture.get("fix") or {}
    host = document.get("host") or {}
    severity = vulnerability.get("severity") or rule.get("severity") or "unknown"
    issue = vulnerability.get("id") or rule.get("id") or posture.get("check_id")
    title = (posture.get("untrusted") or {}).get("title") or rule.get("name")

    attrs = _attrs(
        [
            ("fingerprint", posture.get("fingerprint")),
            ("severity", severity),
            ("state", posture.get("state")),
            ("layer", posture.get("layer")),
            ("kev", "yes" if (risk.get("kev") or {}).get("listed") else "no"),
        ]
    )
    children = [
        f"<host{_attrs([('name', host.get('name')), ('id', host.get('id'))])}/>",
        f"<issue{_attrs([('id', issue), ('title', title)])}/>",
        f"<package{_attrs([('name', package.get('name')), ('version', package.get('version'))])}/>",
        f"<fix{_attrs([('version', fix.get('version')), ('available', '' if not fix else ('yes' if fix.get('available') else 'no'))])}/>",
        f"<risk{_attrs([('epss', (risk.get('epss') or {}).get('score')), ('ssvc', (risk.get('ssvc') or {}).get('decision')), ('due', (risk.get('sla') or {}).get('due'))])}/>",
    ]
    return ("  <finding" + attrs + ">\n    " + "\n    ".join(children) + "\n  </finding>\n").encode("utf-8")
