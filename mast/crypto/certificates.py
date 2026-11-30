# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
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


def parse(der, key_alg=None, key_bits=None):
    """
    _function_: `mast.crypto.certificates.parse(der, key_alg=None,
    key_bits=None)`

    The facts of one certificate (DER bytes) as JSON types. `key_alg`
    and `key_bits`, if the collector read them from the target, are
    those of a key that `cryptography` cannot read, such as ML-DSA.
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
            found["key_alg"] = type(key).__name__
    except Exception:
        # A key that this cryptography cannot read (ML-DSA, for example)
        pass
    if found["key_alg"] is None and key_alg:
        found["key_alg"] = key_alg
    if found["key_bits"] is None and key_bits is not None:
        found["key_bits"] = key_bits
    return found
