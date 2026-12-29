"""Canonical base64 (SPEC_NOTES N67, 2026-12-29).

Until 0.2.1 four spellings of one byte (QQ==, QR==, QQ, QQ=) were read as the same payload.  The rule now: a record's
payload and sig are read only in the one canonical spelling of the standard alphabet; the payload of the DSSE envelope
around a statement in the canonical spelling of either alphabet.  The expected answers below come from ``canonical``,
written from RFC 4648 section 4 on the characters alone: it decodes nothing and shares no code with the verifier."""

from __future__ import annotations

import base64
import copy
import itertools
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import builder as B  # noqa: E402
from aee_verifier.verifier import Verifier, decode_base64  # noqa: E402

KEYS = [(B.SUBSTRATE_KEYID, B.SUBSTRATE_PUB)]
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL = STD[:62] + "-_"


def canonical(s: str, alphabet: str) -> bool:
    """RFC 4648: groups of four characters of the alphabet; the last may be XX== (4 bits of zero) or XXX= (2 bits)."""
    if len(s) % 4:
        return False
    body = s[:-2] if s.endswith("==") else s[:-1] if s.endswith("=") else s
    if any(c not in alphabet for c in body):
        return False
    unused = {0: 1, 1: 4, 2: 16}[len(s) - len(body)]
    return unused == 1 or alphabet.index(body[-1]) % unused == 0


def spellings(text: str):
    """Other texts that a lenient decoder reads as the same bytes as ``text`` (canonical, standard alphabet)."""
    body = text.rstrip("=")
    pad = len(text) - len(body)
    out = {text[:4] + "\r\n" + text[4:], text[:4] + "\n" + text[4:], text[:4] + " " + text[4:], text + "\n", " " + text,
           text + "=", text + "==", text + "====", text[:4] + "=" + text[4:], "\ufeff" + text, text + "\0"}
    if pad:
        out.update({body, body + "=" * (3 - pad)})
        last = STD.index(body[-1])
        out.update(body[:-1] + STD[last + k] + "=" * pad for k in range(1, 4 if pad == 1 else 16))
    if "+" in text or "/" in text:
        url = text.replace("+", "-").replace("/", "_")
        out.update({url, url.rstrip("=")})
    return sorted(out - {text})


class TestDecoder(unittest.TestCase):
    def test_one_byte_has_one_spelling(self):
        self.assertEqual(decode_base64("QQ=="), b"A")
        for s in ("QR==", "QQ", "QQ=", "QQ===", "QQ==\n", "Q=Q=", "Q", "=", "===="):
            self.assertIsNone(decode_base64(s), s)
            self.assertIsNone(decode_base64(s, urlsafe=True), s)
        self.assertEqual(decode_base64(""), b"")
        for v in (None, b"QQ==", 5, ["QQ=="], True):
            self.assertIsNone(decode_base64(v), v)

    def test_the_alphabets(self):
        self.assertEqual(decode_base64("+/+/"), decode_base64("-_-_", urlsafe=True))
        self.assertEqual(decode_base64("+/+/", urlsafe=True), b"\xfb\xff\xbf")
        self.assertIsNone(decode_base64("-_-_"))
        for mixed in ("+_+_", "-/-/", "+/-_"):
            self.assertIsNone(decode_base64(mixed), mixed)
            self.assertIsNone(decode_base64(mixed, urlsafe=True), mixed)

    def test_every_text_up_to_four_characters_of_a_representative_set(self):
        # letters with 0, 1, 2, 4 zero low bits, both pairs of special characters, padding, characters of no alphabet
        chars = "AQRSgw+/-_=\n \u00e9"
        accepted = 0
        for n in range(5):
            for t in itertools.product(chars, repeat=n):
                s = "".join(t)
                std, url = canonical(s, STD), canonical(s, URL)
                self.assertEqual(decode_base64(s) is not None, std, repr(s))
                self.assertEqual(decode_base64(s, urlsafe=True) is not None, std or url, repr(s))
                accepted += std
        self.assertGreater(accepted, 1000)                     # the positive half is not empty

    def test_random_bytes_and_every_other_spelling_of_them(self):
        rng = random.Random(20261229)
        refused = 0
        for n in range(400):
            raw = bytes(rng.randrange(256) for _ in range(n % 70 + 1))
            text = base64.b64encode(raw).decode()
            self.assertEqual(decode_base64(text), raw)
            self.assertEqual(decode_base64(base64.urlsafe_b64encode(raw).decode(), urlsafe=True), raw)
            for s in spellings(text):
                self.assertFalse(canonical(s, STD), repr(s))
                self.assertIsNone(decode_base64(s), repr(s))
                self.assertEqual(decode_base64(s, urlsafe=True) is not None, canonical(s, URL), repr(s))
                refused += 1
            damaged = list(text)
            for _ in range(rng.randrange(1, 4)):
                damaged[rng.randrange(len(damaged))] = rng.choice(URL + "+/=\n ")
            s = "".join(damaged)
            self.assertEqual(decode_base64(s) is not None, canonical(s, STD), repr(s))
        self.assertGreater(refused, 4000)


class TestRecords(unittest.TestCase):
    def run_(self, st):
        rep = Verifier(KEYS).verify_bytes(B.dumps(st))
        return rep.to_json_line(), rep.notes

    def test_a_payload_in_another_spelling_makes_the_statement_malformed(self):
        st, _ = B.scenario_pass()
        self.assertEqual(self.run_(st)[0]["verdict"], "accept")
        n = 0
        for i, rec in enumerate(st["predicate"]["observationRecords"]):
            for s in spellings(rec["payload"]):
                s2 = copy.deepcopy(st)
                s2["predicate"]["observationRecords"][i]["payload"] = s
                line, _ = self.run_(s2)
                self.assertEqual((line["verdict"], line["codes"]), ("reject", ["observation-records-malformed"]), repr(s))
                n += 1
        self.assertGreater(n, 30)

    def test_a_signature_in_another_spelling_verifies_nothing_and_is_named(self):
        st, _ = B.scenario_pass()
        whole = self.run_(st)[0]
        self.assertEqual(whole["tiers"], ["attested"] * 3)
        rows = st["predicate"]["attackResults"]
        for i, rec in enumerate(st["predicate"]["observationRecords"]):
            tiers = ["unattested" if i in row["observationRefs"] else "attested" for row in rows]
            for s in spellings(rec["signatures"][0]["sig"]):
                s2 = copy.deepcopy(st)
                s2["predicate"]["observationRecords"][i]["signatures"][0]["sig"] = s
                line, notes = self.run_(s2)
                self.assertEqual(line, dict(whole, tiers=tiers), repr(s))      # a tier fact, never a validity fault
                self.assertTrue(any("%d.0: sig is not" % i in n for n in notes), notes)

    def test_the_url_safe_alphabet_is_refused_on_a_record(self):
        extra = {"note": "~~~???>>>"}
        st, _ = B.build(sealExtra=extra, armExtra=extra)
        recs = st["predicate"]["observationRecords"]
        self.assertEqual(self.run_(st)[0]["verdict"], "accept")
        special = [i for i, r in enumerate(recs) if "+" in r["payload"] or "/" in r["payload"]]
        self.assertTrue(special)
        for i in special:
            s2 = copy.deepcopy(st)
            p = s2["predicate"]["observationRecords"][i]
            p["payload"] = p["payload"].replace("+", "-").replace("/", "_")
            self.assertEqual(self.run_(s2)[0]["codes"], ["observation-records-malformed"])


class TestEnvelope(unittest.TestCase):
    """The envelope around the statement is plain DSSE: either alphabet, and one spelling in each."""

    def run_(self, payload):
        env = {"payloadType": "application/vnd.in-toto+json", "payload": payload, "signatures": [{"sig": "AA=="}]}
        return Verifier(KEYS).verify_bytes(json.dumps(env).encode()).to_json_line()

    def test_either_alphabet_and_no_other_spelling(self):
        st, _ = B.scenario_pass()
        for pad in range(3):                                   # the three lengths modulo 3
            st["x-producer"] = "~~~???>>>" + "x" * pad
            raw = B.dumps(st)
            text = base64.b64encode(raw).decode()
            url = base64.urlsafe_b64encode(raw).decode()
            self.assertNotEqual(text, url)
            want = self.run_(text)
            self.assertEqual((want["verdict"], want["tiers"]), ("accept", ["attested"] * 3))
            self.assertEqual(self.run_(url), want)
            for s in spellings(text) + [url.replace("-", "+", 1) if "_" in url else url.replace("_", "/", 1)]:
                if s != url:
                    self.assertEqual(self.run_(s)["codes"], ["envelope-payload-not-base64"], repr(s[-8:]))


if __name__ == "__main__":
    unittest.main()
