# CrowdSentinel decoders: adapted from chepy

The decoding operations in this folder are adapted from **chepy 7.6.0**
(<https://github.com/securisec/chepy>, Copyright securisec, licensed under the GNU General Public
License v3.0). CrowdSentinel is also licensed under the GPL-3.0 (see `LICENSE` at the repository
root), and this adaptation is distributed under the same terms.

## What was kept

Every decoding operation chepy 7.6.0 has, 62 in all (`OPERATIONS` in `__init__.py`): base encodings,
number/byte/text encodings, ROT and XOR (with brute force), classical ciphers, JWT, MessagePack,
rison, and gzip/zlib/bzip2/lzma/zip. Each one's code is chepy's, method for method, together with
chepy's conversion helpers (`_core.py`), tables (`_constants.py`), helpers (`_helpers.py`) and rison
module (`_rison.py`).

## What was changed

- Only the decoding operations are kept. Removed: chepy's encoders and every other module, its
  recipe decorator and recipe files, and its file, web, HTTP, clipboard, shell (`load_command`),
  script (`run_script`) and plugin operations, so nothing here reads or writes files, runs
  commands or reaches the network.
- `from_pickle` is not included: unpickling hostile input runs code.
- `from_morse_code` decodes from a copy of the Morse table: chepy changed the shared table in place
  when given custom dot/dash characters, which would corrupt later decodes in a long-running server.
- `from_morse_code`'s `re.sub(..., re.I)` passes `re.I` positionally, which is `count=2`; it is
  written as `count=2` so the behaviour stays chepy's.
- Third-party calls replaced by small ports, each credited in `_helpers.py`: `b58decode` (base58
  2.1.1, MIT), `restore_hexdump` (hexdump 3.3, public domain), `affine_decipher` (pycipher 0.5.2,
  MIT) and `int2byte` (six, MIT). The `regex` module is replaced by the standard `re`; MessagePack
  uses `msgpack`.
- Style only: chepy's code is reformatted to this repository's lint rules (comprehensions, type
  hints, f-strings).

## How faithfulness is checked

`tests/clients/test_decoders.py` replays 1,525 reference vectors recorded from real chepy 7.6.0
(`tests/clients/fixtures/chepy_7_6_0_vectors.jsonl.gz`): every call chepy's own test suite makes to
these operations, plus differential cases where chepy's own encoders made the input. Every vector
must give chepy's exact output. `scripts/dev/chepy_vectors/` regenerates them.
