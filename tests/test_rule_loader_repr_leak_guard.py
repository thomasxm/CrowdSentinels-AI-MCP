"""Rules with a leaked Sigma-converter repr must not load (OBS12).

37 of 1977 shipped .lucene rules have queries like
`...:SigmaRegularExpression(regexp=SigmaString([...]))` — the Sigma->Lucene converter
leaked a Python repr instead of a pattern. Loaded, they match garbage (the
obfuscation-stdin rule fired ~387 false positives). Reject them at load time.
"""

from src.clients.common.rule_loader import RuleLoader


def _loader(tmp_path):
    return RuleLoader(rules_directory=str(tmp_path))


def test_leaked_repr_rule_is_skipped(tmp_path):
    leaked = tmp_path / "windows__powershell__script__leaked.lucene"
    leaked.write_text(
        "powershell.file.script_block_text:SigmaRegularExpression\\(regexp\\=SigmaString\\(\\['\\(', "
        "\\<SpecialChars.WILDCARD_SINGLE\\:\\ 2\\>\\]\\)\\)"
    )
    assert _loader(tmp_path)._load_rule_file(leaked, "lucene") is None


def test_clean_rule_still_loads(tmp_path):
    clean = tmp_path / "windows__powershell__script__clean.lucene"
    clean.write_text("powershell.file.script_block_text:(*Invoke\\-Mimikatz* OR *DownloadString*)")
    rule = _loader(tmp_path)._load_rule_file(clean, "lucene")
    assert rule is not None
    assert "SigmaRegularExpression" not in rule.query


def test_eql_repr_leak_also_guarded(tmp_path):
    leaked = tmp_path / "windows__process_creation__proc__leaked.eql"
    leaked.write_text('process where process.command_line == SigmaString(["x"])')
    assert _loader(tmp_path)._load_rule_file(leaked, "eql") is None
