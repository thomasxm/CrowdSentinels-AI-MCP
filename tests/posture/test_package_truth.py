"""File modes and unowned files judged against the packages' own record; the package file reader.

Names of packages, programs and paths are random for every run: no check may depend on one."""

import gzip
import hashlib
import io
import json
import secrets
import tarfile
from pathlib import Path

import pytest

from src.posture import package_modes
from src.posture.home import PostureHome
from src.posture.scanners import package_truth


def _name(prefix: str = "") -> str:
    return prefix + secrets.token_hex(4)


def _tar(entries: dict[str, tuple[int, bytes | None]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path, (mode, body) in entries.items():
            info = tarfile.TarInfo("." + path)
            info.mode = mode
            if body is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


def _deb(files: dict[str, tuple[int, bytes | None]], postinst: str = "") -> bytes:
    """A Debian package (ar archive: debian-binary, control.tar.gz, data.tar.gz)."""
    control = _tar({"/postinst": (0o755, postinst.encode())} if postinst else {"/control": (0o644, b"Package: x\n")})
    members = [("debian-binary", b"2.0\n"), ("control.tar.gz", gzip.compress(control)),
               ("data.tar.gz", gzip.compress(_tar(files)))]  # fmt: skip
    out = b"!<arch>\n"
    for name, body in members:
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}`\n".encode()
        out += header + body + (b"\n" if len(body) % 2 else b"")
    return out


class TestPackageFile:
    def test_modes_come_from_the_file_list_plus_what_the_install_script_sets(self, tmp_path):
        program, helper, plain = f"/usr/bin/{_name()}", f"/usr/lib/{_name()}/{_name()}", f"/usr/bin/{_name()}"
        deb = tmp_path / "p.deb"
        deb.write_bytes(_deb({"/usr": (0o755, None), program: (0o4755, b"a"), helper: (0o755, b"b"), plain: (0o755, b"c")},
                             postinst=f"#!/bin/sh\nchmod 2755 {helper}\n"))  # fmt: skip
        modes, md5 = package_modes.read_modes(deb, {plain}, tmp_path / "w")
        assert (modes[program], modes[helper], modes[plain]) == (0o4755, 0o2755, 0o755)
        assert md5 == {plain: hashlib.md5(b"c").hexdigest()}

    @pytest.mark.parametrize(("script", "bits"), [("chmod u+s {p}", 0o4000), ("chmod g+s {p}", 0o2000),
                                                  ("dpkg-statoverride --update --add root grp 4754 {p}", 0o4000),
                                                  ("chmod o+w {p}", 0o002)])  # fmt: skip
    def test_install_script_mode_changes_in_every_spelling(self, tmp_path, script, bits):
        path = f"/usr/bin/{_name()}"
        deb = tmp_path / "p.deb"
        deb.write_bytes(_deb({path: (0o755, b"x")}, postinst=script.format(p=path)))
        assert package_modes.read_modes(deb, set(), tmp_path / "w")[0][path] & bits == bits

    def test_what_is_not_a_package_is_refused(self, tmp_path):
        bad = tmp_path / "x.deb"
        bad.write_bytes(b"not an ar archive")
        with pytest.raises(package_modes.PackageError):
            package_modes.read_modes(bad, set(), tmp_path / "w")


class TestVerifiedOrNothing:
    def _facts(self, deb: bytes, **over) -> package_modes.Facts:
        fields = {"name": _name("p"), "version": "1.0-1", "arch": "amd64", "filename": "pool/main/x/x/x_1.0-1_amd64.deb",
                  "sha256": hashlib.sha256(deb).hexdigest()} | over  # fmt: skip
        return package_modes.Facts(**fields)

    def _serve(self, monkeypatch, deb: bytes):
        def fake(url, destination, **_kw):
            destination.write_bytes(deb)

        monkeypatch.setattr(package_modes, "download", fake)

    def test_a_package_matching_the_hosts_sha256_is_read_and_cached(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        deb = _deb({path: (0o755, b"x")})
        self._serve(monkeypatch, deb)
        home, facts = PostureHome(tmp_path / "ph"), self._facts(deb)
        home.state_dir.mkdir(parents=True)
        assert package_modes.modes(home, facts, "ubuntu", [], {path})[path] == 0o755
        cached = json.loads((home.state_dir / "package-modes" / f"{facts.key()}.json").read_text())
        assert cached["modes"][path] == 0o755 and "x" not in json.dumps(cached).replace(path, ""), "modes only"

    def test_a_package_that_is_not_the_installed_one_vouches_for_nothing(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        self._serve(monkeypatch, _deb({path: (0o4755, b"x")}))
        home = PostureHome(tmp_path / "ph")
        home.state_dir.mkdir(parents=True)
        with pytest.raises(package_modes.PackageError, match="not the installed package"):
            package_modes.modes(home, self._facts(b"other", sha256="0" * 64), "ubuntu", [], {path})

    def test_without_apt_lists_the_hosts_recorded_checksums_must_match(self, tmp_path, monkeypatch):
        path = f"/usr/bin/{_name()}"
        deb = _deb({path: (0o755, b"body")})
        self._serve(monkeypatch, deb)
        home = PostureHome(tmp_path / "ph")
        home.state_dir.mkdir(parents=True)
        good = self._facts(deb, sha256="", filename="", md5={path: hashlib.md5(b"body").hexdigest()})
        assert package_modes.modes(home, good, "ubuntu", [], {path})[path] == 0o755
        bad = self._facts(deb, sha256="", filename="", name=_name("q"), md5={path: "0" * 32})
        with pytest.raises(package_modes.PackageError):
            package_modes.modes(home, bad, "ubuntu", [], {path})

    def test_only_https_sources_are_tried_and_host_values_are_checked(self):
        facts = package_modes.Facts(_name("p"), "1.0", "amd64", "pool/main/p/p/p_1.0_amd64.deb", "a" * 64)
        urls = package_modes._candidates(facts, "ubuntu", ["http://mirror.example/ubuntu", "ftp://x/y"])
        assert urls and all(u.startswith("https://") for u in urls)
        assert urls[0] == "https://mirror.example/ubuntu/pool/main/p/p/p_1.0_amd64.deb"
        assert (
            not package_modes.Facts("-rf", "1", "amd64").valid()
            and not package_modes.Facts("p", "1", "a", "../x").valid()
        )


def _owners(*rows: tuple[str, str, str, str, str], extra: str = "") -> dict:
    return {"stdout": "".join("\t".join(row) + "\n" for row in rows) + extra, "rc": 0}


class TestJudged:
    def _outputs(self, suid=(), writable=(), owners=(), unowned=(), extra="", manager="dpkg"):
        return {"package_manager": {"msg": manager}, "suid": {"stdout": "".join(p + "\n" for p in suid), "rc": 0},
                "writable": {"stdout": "".join(p + "\n" for p in writable), "rc": 0},
                "owners": _owners(*owners, extra=extra), "unowned": {"stdout": "".join(p + "\n" for p in unowned), "rc": 0},
                "verify": {"stdout": "", "rc": 0}}  # fmt: skip

    def _ids(self, found):
        return {(f["rule"]["id"], f["rule"]["severity"], f["package"]["path"]) for f in found}

    def test_suid_its_package_does_not_set_is_high_and_what_it_sets_is_not_a_finding(self):
        added, intended, pkg = f"/usr/bin/{_name()}", f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(
            suid=[added, intended], owners=[("0", "0", "4755", pkg, added), ("0", "0", "4755", pkg, intended)]
        )
        found = package_truth.findings("h", outputs, {pkg: {added: 0o755, intended: 0o4755}})
        assert self._ids(found) == {("integrity.unexpected_suid", "high", added)}

    def test_without_the_packages_own_mode_it_is_reported_unconfirmed(self):
        path, pkg = f"/usr/bin/{_name()}", _name("pk")
        found = package_truth.findings(
            "h", self._outputs(suid=[path], owners=[("0", "0", "4755", pkg, path)]), {pkg: None}
        )
        assert (
            self._ids(found) == {("integrity.unexpected_suid", "medium", path)} and "not confirmed" in found[0]["title"]
        )

    def test_a_recorded_dpkg_override_is_listed_not_flagged(self):
        path, pkg = f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(suid=[path], owners=[("0", "0", "2755", pkg, path)], extra=f"S\troot g 2755 {path}\n")
        assert self._ids(package_truth.findings("h", outputs, {pkg: {path: 0o755}})) == {
            ("integrity.mode_override", "info", path)
        }

    def test_writable_files_unowned_or_against_their_package(self):
        system, packaged, pkg = f"/etc/{_name()}", f"/usr/share/{_name()}", _name("pk")
        outputs = self._outputs(writable=[system, packaged],
                                owners=[("1", "0", "646", "", system), ("0", "0", "666", pkg, packaged)])  # fmt: skip
        found = package_truth.findings("h", outputs, {pkg: {packaged: 0o644}})
        assert self._ids(found) == {
            ("integrity.writable_file", "high", system),
            ("integrity.mode_drift", "high", packaged),
        }

    def test_rpm_uses_its_own_mode_check(self):
        changed, same, pkg = f"/usr/bin/{_name()}", f"/usr/bin/{_name()}", _name("pk")
        outputs = self._outputs(suid=[changed, same], owners=[("0", "0", "4755", pkg, changed), ("0", "0", "4755", pkg, same)],
                                manager="rpm")  # fmt: skip
        outputs["verify"] = {"stdout": f".M....... {changed}\n", "rc": 1}
        assert self._ids(package_truth.findings("h", outputs, {})) == {("integrity.unexpected_suid", "high", changed)}

    def test_unowned_programs_high_in_system_folders_inventory_under_usr_local(self):
        system, local = f"/usr/lib/{_name()}/{_name()}.so", f"/usr/local/bin/{_name()}"
        found = package_truth.findings("h", self._outputs(unowned=[system, local]), {})
        assert self._ids(found) == {
            ("integrity.unowned_program", "high", system),
            ("integrity.unowned_program", "info", local),
        }

    def test_unreadable_folders_or_a_cut_list_retire_nothing(self):
        outputs = self._outputs()
        outputs["unowned"] = {"stdout": "", "rc": 1, "stderr": "find: '/etc/x': Permission denied"}
        assert any("not readable" in g for g in package_truth.gaps(outputs))
        outputs["unowned"] = {"stdout": "".join(f"/usr/bin/{i}\n" for i in range(2000)), "rc": 0}
        assert any("more files" in g for g in package_truth.gaps(outputs))
        outputs["unowned"] = {"stdout": "", "rc": 1, "stderr": "find: '/usr/lib32': No such file or directory"}
        assert package_truth.gaps(outputs) == []


def test_facts_parse_only_what_the_host_loop_prints():
    pkg = _name("pk")
    lines = ["O\tubuntu", f"P\t{pkg}\t{pkg}\t2:1.0-1\tamd64", f"F\t{pkg}\tpool/main/x/{pkg}/{pkg}_1.0-1_amd64.deb",
             f"H\t{pkg}\t{'b' * 64}", f"M\t{pkg}\t{'c' * 32}  usr/bin/{pkg}", "junk", "P\tonly\ttwo"]  # fmt: skip
    distro, facts = package_modes.parse_facts(lines)
    assert distro == "ubuntu" and set(facts) == {pkg}
    assert facts[pkg].md5 == {f"/usr/bin/{pkg}": "c" * 32} and facts[pkg].deb_name() == f"{pkg}_1.0-1_amd64.deb"


def test_with_downloads_turned_off_owned_files_are_reported_unconfirmed(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from src.posture import integrity as layer

    path, pkg = f"/usr/bin/{_name()}", _name("pk")
    outputs = {"package_manager": {"msg": "dpkg"}, "suid": {"stdout": path + "\n"},
               "owners": _owners(("0", "0", "4755", pkg, path))}  # fmt: skip
    config = SimpleNamespace(data_sources=SimpleNamespace(package_downloads=False))
    monkeypatch.setattr(layer, "load_posture_config", lambda home: SimpleNamespace(config=config))
    references, notes = layer._references(SimpleNamespace(home=PostureHome(tmp_path)), outputs)
    assert references == {pkg: None} and "turned off" in notes[0]


def test_the_host_scripts_pass_host_data_only_as_checked_arguments():
    import yaml

    play = Path(package_truth.__file__).parents[1] / "ansible" / "playbooks" / "collect_integrity.yml"
    tasks = {t["name"]: t for t in yaml.safe_load(play.read_text())[0]["tasks"]}
    owners, unowned = tasks["collect: owners"]["vars"]["script"], tasks["collect: unowned"]["vars"]["script"]
    assert "case \"$pkg\" in ''|-*|*[!a-z0-9+.:-]*) continue" in owners, "only plain package names are used"
    assert owners.rstrip().endswith("exit 0") and "/var/lib/dpkg/statoverride" in owners
    assert "-name '*.so.[0-9]*'" in unowned and "head -n 2000" in unowned, "versioned libraries only; bounded"
