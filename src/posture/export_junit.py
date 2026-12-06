"""Findings as a JUnit XML report: `posture export -f junit`. The format Jenkins, GitLab CI,
Azure DevOps and GitHub actions all parse as a "test results" tab, so a posture run surfaces
vulnerabilities on the CI's own view without extra wiring. Pass = finding is fixed or an
accepted exception; fail = finding is open / new / reopened / not_affected is unverified.

Shape (one <testsuites> root, one <testsuite> per posture layer, one <testcase> per finding):

    <testsuites name="crowdsentinel-posture" tests="N" failures="M" time="0">
      <testsuite name="os_packages" tests="n" failures="m">
        <testcase name="<title or issue>" classname="<host>.<package>" time="0">
          <failure type="<severity>" message="<one-line summary>">
            <![CDATA[fingerprint=... host=... package=... fixed_in=... due=...]]>
          </failure>
        </testcase>
        <testcase name="<title>" classname="<host>" time="0" />  <!-- fixed: no failure -->
        <testcase name="<title>" classname="<host>" time="0">
          <skipped message="risk accepted (exception)" />
        </testcase>
      </testsuite>
    </testsuites>

Host-derived text (titles, package names, paths) is untrusted; every value is XML-escaped and,
where it goes into an attribute, stripped of control characters and clipped to a reasonable
length (long titles survive; a 20-KB blob does not).
"""

from __future__ import annotations

from typing import Any
from xml.sax.saxutils import escape, quoteattr

_MAX_ATTR = 1024  # a finding title has no business being longer; longer values are clipped
_CONTROL = {chr(c) for c in range(32) if c not in (0x09, 0x0A, 0x0D)} | {chr(0x7F)}


def _attr(value: Any) -> str:
    """XML attribute value — escaped, control-char-stripped, clipped."""
    text = "" if value is None else str(value)
    text = "".join(c for c in text if c not in _CONTROL)
    return quoteattr(text[:_MAX_ATTR])


def _cdata_safe(value: Any) -> str:
    """Safe inside a <![CDATA[...]]> block: strip control chars and split the CDATA terminator
    `]]>` by closing-reopening around it. Host-derived text (titles, package names, inventory
    names, scanner strings) must go through this before interpolation into a CDATA body."""
    text = "" if value is None else str(value)
    text = "".join(c for c in text if c not in _CONTROL)
    return text.replace("]]>", "]]]]><![CDATA[>")


def _text(value: Any) -> str:
    """XML element text — escaped, control-char-stripped."""
    text = "" if value is None else str(value)
    return escape("".join(c for c in text if c not in _CONTROL))


def _is_pass(posture: dict[str, Any]) -> bool:
    """A testcase passes when the finding is fixed or carries an accepted exception."""
    return posture.get("state") == "fixed"


def _is_skip(posture: dict[str, Any]) -> bool:
    """A testcase is skipped when the finding is a risk exception (accepted / not_affected / false_positive)."""
    return posture.get("state") in ("accepted", "not_affected", "false_positive")


def _severity(document: dict[str, Any]) -> str:
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    return vulnerability.get("severity") or rule.get("severity") or "unknown"


def _title(document: dict[str, Any]) -> str:
    posture = document["posture"]
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    return (
        (posture.get("untrusted") or {}).get("title")
        or rule.get("name")
        or vulnerability.get("id")
        or rule.get("id")
        or posture.get("check_id")
        or posture["fingerprint"][:12]
    )


def _classname(document: dict[str, Any]) -> str:
    host = (document.get("host") or {}).get("name") or (document.get("host") or {}).get("id") or "unknown"
    package = (document.get("package") or {}).get("name")
    return f"{host}.{package}" if package else host


def _details(document: dict[str, Any]) -> str:
    """One-line-per-key block that lands inside the <failure>'s CDATA; what a reader needs.
    Every host-derived or scanner-derived value is run through `_cdata_safe` so a `]]>` or a
    C0 control in a package name / title / inventory host / CVE id does not break the CDATA."""
    posture = document["posture"]
    risk = posture.get("risk") or {}
    package, fix = document.get("package") or {}, posture.get("fix") or {}
    vulnerability, rule = document.get("vulnerability") or {}, document.get("rule") or {}
    s = _cdata_safe
    lines = [
        f"fingerprint={s(posture['fingerprint'])}",
        f"state={s(posture['state'])}",
        f"layer={s(posture['layer'])}",
        f"host={s((document.get('host') or {}).get('name') or (document.get('host') or {}).get('id') or '-')}",
        f"issue={s(vulnerability.get('id') or rule.get('id') or posture.get('check_id') or '-')}",
    ]
    if package:
        lines.append(f"package={s(package.get('name'))}={s(package.get('version'))}")
    if fix:
        lines.append(f"fixed_in={s(fix.get('version') or '-')} fix_available={'yes' if fix.get('available') else 'no'}")
    if (risk.get("kev") or {}).get("listed"):
        lines.append("kev=yes")
    if (risk.get("epss") or {}).get("score") is not None:
        lines.append(f"epss={s((risk.get('epss') or {})['score'])}")
    if (risk.get("ssvc") or {}).get("decision"):
        lines.append(f"ssvc={s((risk.get('ssvc') or {})['decision'])}")
    if (risk.get("sla") or {}).get("due"):
        lines.append(f"due={s((risk.get('sla') or {})['due'])}")
    lines += [f"first_seen={s(posture.get('first_seen'))}", f"last_seen={s(posture.get('last_seen'))}"]
    scanners = sorted({str(x.get("scanner")) for x in posture.get("sources") or []})
    if scanners:
        lines.append(f"scanners={s(' '.join(scanners))}")
    return "\n".join(lines)


class JUnitReport:
    """An accumulator: each document appended as it arrives, grouped by layer; one XML at the end."""

    def __init__(self, meta: dict[str, Any]) -> None:
        self.meta = meta
        self._by_layer: dict[str, list[dict[str, Any]]] = {}

    def add(self, document: dict[str, Any]) -> None:
        self._by_layer.setdefault(document["posture"]["layer"], []).append(document)

    def _testcase(self, document: dict[str, Any]) -> str:
        posture, severity = document["posture"], _severity(document)
        header = f'    <testcase name={_attr(_title(document))} classname={_attr(_classname(document))} time="0"'
        if _is_pass(posture):
            return header + " />"
        if _is_skip(posture):
            return header + ">\n" + f"      <skipped message={_attr(posture.get('state'))} />\n" + "    </testcase>"
        return (
            header
            + ">\n"
            + f"      <failure type={_attr(severity)} message={_attr(_title(document))}>"
            + f"<![CDATA[{_details(document)}]]></failure>\n"
            + "    </testcase>"
        )

    def text(self) -> str:
        total, failures, skipped = 0, 0, 0
        parts = []
        for layer, documents in sorted(self._by_layer.items()):
            suite_tests, suite_failures, suite_skipped = 0, 0, 0
            cases = []
            for document in documents:
                posture = document["posture"]
                suite_tests += 1
                if _is_skip(posture):
                    suite_skipped += 1
                elif not _is_pass(posture):
                    suite_failures += 1
                cases.append(self._testcase(document))
            total += suite_tests
            failures += suite_failures
            skipped += suite_skipped
            parts.append(
                f'  <testsuite name={_attr(layer)} tests="{suite_tests}"'
                f' failures="{suite_failures}" skipped="{suite_skipped}" time="0">\n'
                + "\n".join(cases)
                + "\n  </testsuite>"
            )
        header = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            f"<testsuites name={_attr('crowdsentinel-posture')}"
            f' tests="{total}" failures="{failures}" skipped="{skipped}" time="0"'
            f" tenant={_attr(self.meta.get('tenant'))} version={_attr(self.meta.get('version'))}>\n"
        )
        return header + ("\n".join(parts) + "\n" if parts else "") + "</testsuites>\n"
