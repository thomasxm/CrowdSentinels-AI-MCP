"""Explicit decoding recipes: named decoding operations in order, for what no automatic pass can
guess (a cipher key, a multi-byte XOR key). Backs decode_command's `recipe` (MCP) and
`crowdsentinel decode --recipe` (CLI)."""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP

from src.clients.common.deobfuscate import MAX_RECIPE_STEPS, apply_recipe
from src.clients.common.ioc_analysis import IoCAnalysisClient
from src.tools.ioc_analysis import IoCAnalysisTools

_URL = "http://203.0.113.9/beacon"
_KEY = b"K3y"
_XORED_B64 = base64.b64encode(bytes(b ^ _KEY[i % 3] for i, b in enumerate(_URL.encode()))).decode()
_XOR_RECIPE = [{"op": "from_base64"}, {"op": "xor", "kwargs": {"key": "K3y", "key_type": "utf8"}}]


def _chepy_vigenere_case() -> dict:
    """A real chepy 7.6.0 Vigenère case (input, key, output) from the reference vectors."""
    fixture = Path(__file__).parent / "fixtures" / "chepy_7_6_0_vectors.jsonl.gz"
    with gzip.open(fixture, "rt") as lines:
        for line in lines:
            row = json.loads(line)
            if row["op"] == "vigenere_decode" and "out" in row and row["args"]["l"]:
                given = row["in"]["s"] if "s" in row["in"] else base64.b64decode(row["in"]["b"]).decode()
                return {"in": given, "key": row["args"]["l"][0]["s"], "out": row["out"]["s"]}
    raise AssertionError("no Vigenère vector")


def test_a_keyed_cipher_decodes_with_its_key_as_chepy_does():
    case = _chepy_vigenere_case()
    (layer,) = apply_recipe(case["in"], [{"op": "vigenere_decode", "args": [case["key"]]}])
    assert layer.text == case["out"] and layer.recipe.startswith("recipe:vigenere_decode(")


def test_steps_chain_on_the_raw_result_like_chepy():
    """base64 of a multi-byte XOR: the bytes from step 1 go to step 2 as bytes."""
    layers = apply_recipe(_XORED_B64, _XOR_RECIPE)
    assert [layer.recipe for layer in layers] == ["recipe:from_base64()", "recipe:xor(key='K3y', key_type='utf8')"]
    assert layers[-1].text == _URL


@pytest.mark.parametrize(
    ("recipe", "message"),
    [
        ([], "a recipe is a list of steps"),
        ("from_base64", "a recipe is a list of steps"),
        (["load_command"], "unknown decoding operation: load_command"),
        ([{"op": "xor", "kwargs": {"key": {"nested": {"deep": 1}}}}], "arguments are plain values"),
        ([{"op": "xor", "shell": "id"}], "a recipe step is an operation name"),
        (["reverse"] * (MAX_RECIPE_STEPS + 1), f"at most {MAX_RECIPE_STEPS} steps"),
        (["from_base64", {"op": "vigenere_decode"}], "step 2 (vigenere_decode) could not decode"),
    ],
)
def test_a_bad_recipe_is_refused_with_the_reason(recipe, message):
    with pytest.raises(ValueError, match=message.replace("(", r"\(").replace(")", r"\)")):
        apply_recipe(_XORED_B64, recipe)


async def _over_mcp(arguments: dict) -> dict:
    mcp = FastMCP("decode-test")
    IoCAnalysisTools(object.__new__(IoCAnalysisClient)).register_tools(mcp)
    async with Client(mcp) as client:
        content = await client.call_tool("decode_command", arguments)
    return json.loads(content[0].text)


@pytest.mark.asyncio
async def test_decode_command_takes_a_recipe_over_mcp():
    out = await _over_mcp({"text": _XORED_B64, "recipe": _XOR_RECIPE})
    assert out["decoded"] and out["recipe"][-1] == "recipe:xor(key='K3y', key_type='utf8')"
    assert {"type": "url", "value": _URL} in out["iocs"] and {"type": "ip", "value": "203.0.113.9"} in out["iocs"]


@pytest.mark.asyncio
async def test_a_bad_recipe_over_mcp_is_an_error_not_a_crash():
    out = await _over_mcp({"text": _XORED_B64, "recipe": ["load_command"]})
    assert out == {"error": "unknown decoding operation: load_command"}
