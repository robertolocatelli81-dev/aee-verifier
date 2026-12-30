"""A JSON text that is not an object is no statement (SPEC_NOTES N70, 2026-12-30).

Until 0.2.1 the text ``null``, bare or as the payload of a DSSE envelope, was accepted (exit 0, ``result`` null): the
parser's answer None was read as "already refused".  All three tests fail there."""

from __future__ import annotations

import base64
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import builder as B  # noqa: E402
from aee_verifier import cli  # noqa: E402
from aee_verifier.verifier import RESULTS, Verifier  # noqa: E402

NOT_OBJECTS = (b"null", b" null\n", b"true", b"false", b"0", b"-1.5", b'""', b'"null"', b"[]", b"[null]", b"[{}]")
VALUES = (None, True, False, 0, "", [], {})


def envelope(payload: bytes) -> bytes:
    return json.dumps({"payloadType": "application/vnd.in-toto+json", "signatures": [],
                       "payload": base64.b64encode(payload).decode()}).encode()


def paths(node, path=()):
    yield path
    for k, v in node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ():
        yield from paths(v, path + (k,))


class TestNotAnObject(unittest.TestCase):
    def test_refused_bare_and_in_an_envelope(self):
        for text in NOT_OBJECTS:
            for data in (text, envelope(text)):
                line = Verifier().verify_bytes(data).to_json_line()
                self.assertEqual((line["verdict"], line["codes"]), ("reject", ["statement-not-object"]), data)

    def test_the_command_line_exits_1_on_null(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.json")
            for data in (b"null", envelope(b"null")):
                with open(path, "wb") as fh:
                    fh.write(data)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = cli.main([path])
                self.assertEqual((rc, json.loads(out.getvalue().splitlines()[-1])["verdict"]), (1, "reject"), data)

    def test_an_accept_always_carries_a_recomputed_result_and_a_tier_per_row(self):
        """Every node of three valid statements, the whole text included, replaced by each of VALUES or removed."""
        accepted = 0
        for scenario in (B.scenario_fail, B.scenario_artifact_only, B.scenario_fully_skipped):
            statement = scenario()[0]
            for path in paths(statement):
                for value in VALUES + (KeyError,):
                    root = [copy.deepcopy(statement)]
                    parent, key = root, 0
                    for step in path:
                        parent, key = parent[key], step
                    if value is not KeyError:
                        parent[key] = value
                    elif path:
                        del parent[key]
                    line = Verifier().verify_bytes(B.dumps(root[0])).to_json_line()
                    if line["verdict"] == "accept":
                        accepted += 1
                        self.assertIn(line["result"], RESULTS, (path, value))
                        self.assertEqual(len(line["tiers"]), len(root[0]["predicate"]["attackResults"]), (path, value))
                        self.assertNotIn("attested", line["tiers"], (path, value))          # no key was given
        self.assertGreater(accepted, 100)


if __name__ == "__main__":
    unittest.main()
