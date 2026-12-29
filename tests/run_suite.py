"""The conformance suite of the predicate (agent-evidence-vectors, suiteRevision 32) through this verifier.

    python3 tests/run_suite.py <the vectors/ folder at the commit named in tests/interop/SOURCES.md>

The suite is not copied here: the CI fetches it by commit, and nothing is run unless MANIFEST.json has the SHA-256 below
and the statements give its corpusDigest.  Compared: the verdict, the result of a valid statement, and the tiers where
the manifest states them, with and without the pinned key.  Exit 0 only when every vector agrees except the two of
AMBIGUOUS, and those two still differ (so an entry that is no longer needed turns the run red too)."""

from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aee_verifier import ed25519  # noqa: E402
from aee_verifier.verifier import Verifier  # noqa: E402

MANIFEST_SHA256 = "5f828f57e4e6845a48d802ae6c9a32d3365b092aa7d23969a2daa7438ac7f368"
REVISION, VECTORS = 32, 288
# A substrate row whose `attribution` is missing or out of vocabulary: the text admits two readings (SPEC_NOTES N68).
AMBIGUOUS = {"v590d80afd6a67f0f", "vb370622a59690b75"}
# vectors/keys/README.md: seed(role) = SHA-256("in-toto-aee-test-key/<role>/v1"), keyid = SHA-256(public key)
PUBLIC = ed25519.public_key_from_seed(hashlib.sha256(b"in-toto-aee-test-key/substrate-observation-test/v1").digest())


def read(*parts) -> bytes:
    with open(os.path.join(*parts), "rb") as fh:
        return fh.read()


def load(root: str) -> list:
    """The vectors of the manifest with their bytes; SystemExit when anything is not the pinned suite."""
    raw = read(root, "MANIFEST.json")
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise SystemExit("MANIFEST.json is not the pinned one")
    manifest = json.loads(raw)
    vectors = [(v, read(root, *v["file"].split("/"))) for v in manifest["vectors"]]
    lines = sorted((v["file"], hashlib.sha256(data).hexdigest()) for v, data in vectors)
    digest = hashlib.sha256("".join("%s\0%s\n" % line for line in lines).encode()).hexdigest()
    if digest != manifest["corpusDigest"]:
        raise SystemExit("the statements do not give the corpusDigest of the manifest")
    if (manifest["suiteRevision"], len(vectors)) != (REVISION, VECTORS):
        raise SystemExit("not suiteRevision %d with %d vectors" % (REVISION, VECTORS))
    return vectors


def differences(expected: dict, data: bytes) -> list:
    out = []
    for name, keys in (("tierWithoutKey", None), ("tierWithPinnedKey", [(hashlib.sha256(PUBLIC).hexdigest(), PUBLIC)])):
        got = Verifier(keys).verify_bytes(data).to_json_line()
        want = {"verdict": {"valid": "accept", "invalid": "reject"}[expected["verdict"]]}
        if want["verdict"] == "accept":
            want["result"] = expected["result"]
        if name in expected:
            want["tiers"] = expected[name]
        out += ["%s %s: %r, the suite says %r" % (name, k, got[k], w) for k, w in want.items() if got[k] != w]
    return out


def main(argv: list) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    differ = {}
    vectors = load(argv[0])
    for v, data in vectors:
        found = differences(v["expected"], data)
        if found:
            differ[v["id"]] = found
            print("%s%s: %s" % (v["id"], " (ambiguous text, N68)" if v["id"] in AMBIGUOUS else "", "; ".join(found)))
    print("suiteRevision %d: %d vectors, %d agree, %d differ" % (REVISION, len(vectors), len(vectors) - len(differ), len(differ)))
    return 0 if set(differ) == AMBIGUOUS else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
