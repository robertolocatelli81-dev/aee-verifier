# Changelog

0.1.0 is the code of `main` at cbb79e5 (no tag was made of it). The sections of SPEC_NOTES named below give every
rule with the measure behind it.

## 0.3.0 — released on 2026-12-30: `null` is not a statement, base64 has one spelling

Until 0.2.1 a file holding only the JSON text `null`, or a DSSE envelope whose payload is `null`, was accepted: exit 0
and `{"verdict":"accept","codes":[],"result":null,"tiers":[]}`, with no key and no signature needed. It is now
`statement-not-object`, exit 1, as every other JSON text that is not an object already was (SPEC_NOTES N70). A caller
that read the exit status or `verdict` alone should update; one that also required a `result` was not misled.

Until 0.2.1 `QQ==`, `QR==`, `QQ` and `QQ=` were read as the same byte: a payload could be respelled without the
verifier noticing. The suite of the predicate, now run by the CI (revision 32, 288 vectors), refuses two such
statements that 0.2.1 accepted. The rule and its sources are in SPEC_NOTES N67.

Changes of verdict or tier:

- a record `payload` that is not the canonical base64 of its bytes in the standard alphabet (absent or excess padding,
  unused bits that are not zero, the URL-safe alphabet) is `observation-records-malformed`; before, accepted;
- a record `sig` in such a spelling verifies nothing, so a row citing the record is `unattested` unless another entry
  verifies; a note names it. The verdict does not move;
- the payload of a DSSE envelope around the statement is read in either alphabet, as before, and refused
  (`envelope-payload-not-base64`) when its padding is absent or its unused bits are not zero.

An encoder that follows RFC 4648 with the standard alphabet is not affected.

The key policy: a file carrying `NaN`, `Infinity` or `-Infinity`, which are not JSON, pins no key and is named in a
warning, as a file with a repeated member name already was; before, its keys were pinned (SPEC_NOTES N69).

Not changed: a substrate row whose `attribution` is missing or out of vocabulary is still accepted with `result: fail`,
where two vectors of the suite expect the statement to be invalid; the text admits both readings (SPEC_NOTES N68).

The CI runs macOS on Intel Macs only, 3.9 on macOS 15 and 3.14 on macOS 26; Apple chips are tested on the author's Mac,
not by the CI. Linux and Windows still run 3.9 to 3.14.

New: `tests/run_suite.py`, `tests/test_base64_20261229.py`, `tests/test_not_an_object_20261230.py`; the CI also runs every week; `SOURCES.json` and
`.github/workflows/sources-drift.yml` report when the suite or the proposed text moves; `.github/dependabot.yml`.

## 0.2.1 — released on 2026-11-27: a secret given does not come out

A secret given to the verifier does not come out of it (SPEC_NOTES N66, `tests/test_secrets_20261127.py`). Measured
on 0.2.0 (the PyPI wheel, whose package files are those of the tag): 6 of the 13 new tests fail there. A key set
where the `AEE_SUBSTRATE_KEYS` path or the statement path goes, a key used as a member name, `keyid` or repeated name
of the key policy, and a value of a limit variable were written to stderr; a policy file that is not UTF-8 had one byte
written. Now:

- warnings show a name or `keyid` of the key policy only when it is a string of at most 32 characters, otherwise its
  length (or the type of a value that is not a string);
- why the key policy or the statement could not be read is said by the exception's type, errno name, JSON line and
  column, never by its text; the path in `AEE_SUBSTRATE_KEYS`, the statement path and the value of a limit variable
  only by their length; a warning about an entry of the policy names the entry by its index;
- a name of at most 32 characters is still shown as written, so a secret that short put where a name goes (a 128-bit
  key in hex is 32 characters) still comes out; every form of an Ed25519 private key (64 hex, 43 or 44 base64) is
  longer;
- a key-policy entry carrying a private JWK member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`; RFC 7518 section
  6, RFC 8037 section 2) is skipped with a warning naming the member; in 0.2.0 it was kept: such an entry no longer
  pins its key;
- the key policy file is read under the limit of the statement (16 MiB, N62): a larger file, or an endless device,
  is treated as no pinned key (in 0.2.0 it was read whole: `AEE_SUBSTRATE_KEYS=/dev/zero` grew to the memory limit).
  These two are the only changes of outcome.

Unchanged: verdicts, codes, exit statuses and the JSON line for every other input; a private key file where the
policy goes and secrets elsewhere in the environment came out nowhere on 0.2.0 either. The member names of the
statement are quoted on purpose (N61): the statement is the evidence the verifier is asked about, held whole by whoever
reads its output. The CI runs on every branch, the whole suite on Linux, macOS and Windows (`tests/portable.py`: a
named pipe for `/dev/zero` on Windows, the `MemoryError` branches by fault injection where `RLIMIT_AS` is not
enforced).

## 0.2.0 — released on 2026-11-22: outputs change

Verdicts, exit statuses and tiers change only in the cases listed here. The 225 tests of 0.1.0
(`tests/test_verifier.py` 163, `test_units.py` 27, `test_review_fixes.py` 26, `test_interop_20261114.py` 9, as they
were at cbb79e5) all pass on 0.2.0 (measured on CPython 3.11.2).

Changes of verdict, exit status or tier:

- an input longer than `AEE_MAX_INPUT_BYTES` (default 16 MiB) is unreadable input, exit 2 (N62); before, it was read
  whole;
- an input larger than the memory the process may use, at the read or later, is exit 2 with the JSON line (N61);
  before, a traceback and exit 1, the reject status;
- a limit variable that is not ASCII decimal digits of value at least 1 is exit 2, `usage` (N62);
- a substrate row is `unattested`, with a note, where the spec alone would say `attested`, when a record it cites
  carries more than `AEE_MAX_SIGNATURES_PER_RECORD` (default 16) signature entries whose `sig` is base64 of 64 bytes,
  or is left untried once the counted failed verifications reach `AEE_MAX_FAILED_VERIFICATIONS` (default 256) (N63);
- `Verifier(keys)` used as a library skips keys of small or mixed order, as the command line already did (N60): a
  row whose records only such a key verified is now `unattested`.

Packaging (new in 0.2.0): `pyproject.toml` (distribution `aee-verifier`, Python 3.9 or later, no dependency), the
console script `aee-verify`, so `python3 -m aee_verifier` works from any directory once installed; the workflows
`release-build.yml` (builds the wheel and sdist of a GitHub Release and runs the tests against the installed wheel) and
`pypi.yml` (uploads those files, checked against the release's `SHA256SUMS`, by PyPI Trusted Publishing).

Changes of the human-readable lines and of the library only (the JSON line does not move):

- line-breaking characters quoted from the statement are escaped (N61);
- notes name the members nothing reads inside the predicate, signature entries that verify nothing, and the predicate
  members L779-L781 reserves (N59);
- the refinement `attested-sealed` (N64): `Report.refined_tiers` and one note;
- the signatures of `moat-drop` and `uncommitted-observation` records are verified, as L1396 requires; one that does
  not verify is named (`Report.non_covering_unverified`, N65);
- repeated `observationRefs` indexes cost linear time, not quadratic (N23).
