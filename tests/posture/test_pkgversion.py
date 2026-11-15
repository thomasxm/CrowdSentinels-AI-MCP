"""FreeBSD pkg version comparison, ported from pkg's libpkg/pkg_version.c (pkg_version_cmp).

Vectors: pkg's own tests (tests/frontend/version.sh) and the worked examples in the comment above
get_component() in pkg_version.c.
"""

import pytest

from src.posture.enrich.pkgversion import compare


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        # tests/frontend/version.sh
        ("1", "2", -1),
        ("2", "1", 1),
        ("2", "2", 0),
        ("2", "1,1", -1),
        ("1.pl1", "1.alpha1", -1),
        ("1.alpha1", "1.beta1", -1),
        ("1.beta1", "1.pre1", -1),
        ("1.pre1", "1.rc1", -1),
        ("1.rc1", "1", -1),
        ("1.pl1", "1.snap1", -1),
        ("1.snap1", "1.alpha1", 1),
        # pkg_version.c, get_component()
        ("1.0:2003.09.16", "1.0.2003.09.16", 0),
        ("1.0.1:2003.09.16", "1.0:2003.09.16", -1),
        ("10..1", "10.1", 0),
        ("10a1b2", "10a1.b2", 0),
        ("10", "10.0", 0),
        ("10.0", "10.0.0", 0),
        ("10", "10a", -1),
        ("10a", "10b", -1),
        ("a", "0", -1),
        ("10.a", "10", -1),
        ("10alpha", "10.a", 0),
        ("10alpha", "10", -1),
        ("pl11", "alpha3", -1),
        ("alpha3", "0.1beta2", -1),
        ("0.1beta2", "0.1.b2", 0),
        ("0.1.b2", "0.1", -1),
        ("1.d2", "1.dev2", 0),
        ("1.dev2", "1.Development2", 0),
        ("2.*", "2pl1", -1),
        ("2pl1", "2alpha3", -1),
        ("2alpha3", "2.9f7", -1),
        ("2.9f7", "3.*", -1),
        # revisions, epochs, package names
        ("1.2_1", "1.2_2", -1),
        ("1.2_10", "1.2_9", 1),
        ("1.2_1", "1.2", 1),
        ("1.3", "1.2_9", 1),
        ("1.0,1", "2.0", 1),
        ("1.0_1,1", "1.0,1", 1),
        ("openssl-3.0.15,1", "3.0.16,1", -1),
        ("14.4_11", "14.4_2", 1),
        ("14.4", "14.4_11", -1),
        ("14.4_11", "14.4_11", 0),
        ("1.2+foo", "1.2", -1),  # past a `+`, the other side's components compare against 0
        ("1.2.3", "1.2+3", 1),
        ("2.4.0rc1", "2.4.0", -1),
        ("2.4.0p1", "2.4.0", 1),
        ("2.4.0.p1", "2.4.0.pre1", 0),  # "pre" sorts as the letter p
    ],
)
def test_compare_matches_pkg(left, right, expected):
    assert compare(left, right) == expected
    assert compare(right, left) == -expected


def test_case_is_ignored_and_huge_numbers_saturate_like_strtoll():
    assert compare("1.0A", "1.0a") == 0
    # pkg reads numbers with strtoll, which saturates at LLONG_MAX: both are LLONG_MAX there
    assert compare("99999999999999999999999", "99999999999999999999998") == 0
    assert compare("9223372036854775806", "9223372036854775807") == -1


@pytest.mark.parametrize("bad", ["", "-", "_", ",", "+", "*", "\x00", "1.2_", "1.2,", "\u00e91"])
def test_odd_input_never_raises(bad):
    assert compare(bad, bad) == 0
    assert compare(bad, "1") in (-1, 0, 1)
