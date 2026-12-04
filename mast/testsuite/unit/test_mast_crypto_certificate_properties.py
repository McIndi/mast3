# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Properties of `mast.crypto.certificates.parse`, with certificates that
a target or the wire can send: valid ones with odd names, and damaged
copies of them (Hypothesis).

The collectors and the TLS probe keep what `parse` returns as JSON,
and turn an exception into a problem of the snapshot. So:

* `parse` returns facts that are JSON, or raises an Exception (never
  hangs, never raises a BaseException that ends the job).
* A certificate that parses keeps its fingerprint, the SHA-256 of
  its bytes, so that copies of it are found in the inventory.
"""
import datetime
import hashlib
import json
import unittest
import warnings

try:
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st
except ImportError:
    # A development dependency: the tests of a bundle run without it
    raise unittest.SkipTest("needs hypothesis (uv sync --dev)")

from mast.crypto.certificates import parse


def _certificate(common_name, dns_names):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1)))
    if dns_names:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.DNSName(n) for n in dns_names]
            + [x509.DirectoryName(name), x509.RFC822Name("a@b.example")]),
            critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(
        serialization.Encoding.DER)


# A common name of 1 to 64 bytes of UTF-8: control characters, line
# separators, quotes and other text that a report shows
NAMES = st.text(min_size=1, max_size=64).filter(lambda t: len(t.encode()) <= 64)
# A few certificates to damage; making a key for each example is slow
BASES = [_certificate("plain.example", ["plain.example"]),
         _certificate("a\x00b c\"'<x>", ["x", "*.y"]),
         _certificate("é" * 32, [])]


@st.composite
def damaged(draw):
    """A certificate with bytes changed, cut out or put in."""
    der = bytearray(draw(st.sampled_from(BASES)))
    for _ in range(draw(st.integers(1, 8))):
        at = draw(st.integers(0, len(der) - 1))
        how = draw(st.sampled_from(("change", "cut", "insert")))
        if how == "change":
            der[at] = draw(st.integers(0, 255))
        elif how == "cut":
            del der[at:at + draw(st.integers(1, 8))]
        else:
            der[at:at] = draw(st.binary(min_size=1, max_size=8))
        if not der:
            break
    return bytes(der)


def _facts(der):
    """What parse gives, or None if it raised an Exception."""
    with warnings.catch_warnings():
        # cryptography warns of what it will refuse in a later release
        warnings.simplefilter("ignore")
        try:
            return parse(der)
        except Exception:
            return None


class Properties(unittest.TestCase):

    def check(self, der):
        facts = _facts(der)
        if facts is not None:
            json.dumps(facts)
            self.assertEqual(facts["sha256"], hashlib.sha256(der).hexdigest())
        return facts

    @settings(max_examples=40, deadline=None,
              suppress_health_check=[HealthCheck.too_slow])
    @given(NAMES, st.lists(st.from_regex(r"\A[a-z0-9.*-]{1,20}\Z"),
                           max_size=3))
    def test_a_certificate_with_any_name_parses_to_json(self, name, dns):
        facts = self.check(_certificate(name, dns))
        self.assertIsNotNone(facts)
        self.assertEqual(facts["key_alg"], "EC")

    @settings(max_examples=600, deadline=None)
    @given(damaged())
    def test_a_damaged_certificate_parses_to_json_or_raises(self, der):
        self.check(der)

    @settings(max_examples=200, deadline=None)
    @given(st.binary(max_size=512))
    def test_any_bytes_parse_to_json_or_raise(self, der):
        self.check(der)


class KeyAlgorithms(unittest.TestCase):

    def test_ml_dsa_is_named_by_its_oid(self):
        # From the lab: the key of an ML-DSA certificate was named
        # MLDSA65PublicKey, the class of cryptography
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError:
            # The lowest supported cryptography (43) has no ML-DSA
            self.skipTest("this cryptography cannot make ML-DSA keys")
        from cryptography.x509.oid import NameOID
        key = mldsa.MLDSA65PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                             "pqc.example")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name)
                .issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=30))
                .sign(key, None))
        facts = parse(cert.public_bytes(serialization.Encoding.DER))
        self.assertEqual(facts["key_alg"], "ML-DSA-65")
        self.assertEqual(facts["sig_alg"], "ML-DSA-65")
        # What the target says wins over the name of the OID only for a
        # key that cryptography cannot read
        self.assertEqual(parse(cert.public_bytes(serialization.Encoding.DER),
                               key_alg="mldsa65")["key_alg"], "ML-DSA-65")
