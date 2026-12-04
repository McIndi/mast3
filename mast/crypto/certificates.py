# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.certificates`

The facts of a certificate, read with `cryptography`: what the
collectors and the TLS probe keep of it.
"""
import hashlib

__all__ = ["parse"]


def _name_text(name):
    try:
        return name.rfc4514_string()
    except Exception:
        return str(name)


def _key_algorithm_name(cert):
    """The name of the OID of a certificate's public key algorithm
    (ML-DSA-65), its dotted form if `cryptography` has no name for it,
    or None."""
    try:
        oid = cert.public_key_algorithm_oid
    except Exception:
        return None
    name = getattr(oid, "_name", None)
    return name if name and name != "Unknown OID" else oid.dotted_string


def parse(der, key_alg=None, key_bits=None):
    """
    _function_: `mast.crypto.certificates.parse(der, key_alg=None,
    key_bits=None)`

    The facts of one certificate (DER bytes) as JSON types. `key_alg`
    and `key_bits`, if the collector read them from the target, are
    those of a key that `cryptography` cannot read. Without them, the name
of the key's OID (ML-DSA-65) is its algorithm.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import (
        dsa, ec, ed448, ed25519, rsa)
    found = {"sha256": hashlib.sha256(der).hexdigest()}
    cert = x509.load_der_x509_certificate(der)
    found["subject"] = _name_text(cert.subject)
    found["issuer"] = _name_text(cert.issuer)
    found["serial"] = format(cert.serial_number, "x")
    found["not_before"] = cert.not_valid_before_utc.isoformat()
    found["not_after"] = cert.not_valid_after_utc.isoformat()
    found["self_signed"] = cert.subject == cert.issuer
    try:
        found["sig_alg"] = cert.signature_algorithm_oid._name
    except Exception:
        found["sig_alg"] = cert.signature_algorithm_oid.dotted_string
    try:
        sans = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        found["sans"] = [str(v.value) for v in sans]
    except x509.ExtensionNotFound:
        found["sans"] = []
    found["key_alg"] = found["key_bits"] = found["curve"] = None
    try:
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            found["key_alg"], found["key_bits"] = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            found["key_alg"], found["key_bits"] = "EC", key.curve.key_size
            found["curve"] = key.curve.name
        elif isinstance(key, ed25519.Ed25519PublicKey):
            found["key_alg"], found["key_bits"] = "Ed25519", 256
        elif isinstance(key, ed448.Ed448PublicKey):
            found["key_alg"], found["key_bits"] = "Ed448", 456
        elif isinstance(key, dsa.DSAPublicKey):
            found["key_alg"], found["key_bits"] = "DSA", key.key_size
        else:
            # ML-DSA and the others by the name of their OID (ML-DSA-65),
            # not by the class of cryptography (MLDSA65PublicKey)
            found["key_alg"] = _key_algorithm_name(cert)
    except Exception:
        # A key that this cryptography cannot read
        pass
    if found["key_alg"] is None:
        found["key_alg"] = key_alg or _key_algorithm_name(cert)
    if found["key_bits"] is None and key_bits is not None:
        found["key_bits"] = key_bits
    return found
