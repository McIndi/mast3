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
_module_: `mast.crypto.rules.pqc`

The PQC pack of core: readiness for post-quantum cryptography, on the
normalized records.

* **Key exchange** is urgent: traffic recorded today can be decrypted
when a quantum computer can break the classical exchange ("harvest
now, decrypt later"). A TLS server or client is judged by the groups
that it can negotiate (`crypto_tls.groups`), which its collector worked
out (for DataPower, from the firmware, `KEMAlgs` and `Protocols`).
`classical` stands for every classical group.
* **Authentication** (the keys of the certificates) is not urgent: a
signature cannot be forged after the fact. The dates of NIST IR 8547
are in `crypto.conf`.

A plugin adds the remediation of its product (`mast.crypto.rules.advice`).
"""
from datetime import datetime, timezone

from . import Finding, rule
from .baseline import certificates, profiles

HYBRID = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
PURE = ("MLKEM512", "MLKEM768", "MLKEM1024")
CLASSICAL = "classical"


def _side(asset):
    return "clients" if asset.role == "tls-server" else "servers"


def negotiating(view):
    """The TLS servers and clients that are up (or whose state is not
    known) and whose groups are known."""
    for asset, tls in profiles(view):
        if asset.state == "down" or tls.groups is None:
            continue
        yield asset, tls


@rule("core.pqc-no-hybrid", "high", "No hybrid PQC key exchange", pack="pqc",
      needs=("groups",))
def no_hybrid(view):
    """A TLS server or client with TLS 1.3 on that can negotiate none of
    X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. Its
    traffic can be recorded now and decrypted later."""
    for asset, tls in negotiating(view):
        if not tls.groups or any(g in tls.groups for g in HYBRID):
            continue
        yield Finding(
            asset=asset,
            message="{} cannot negotiate a hybrid PQC group (it can: {}), so "
                    "its key exchange is classical only; {}.".format(
                        asset.name, ", ".join(tls.groups),
                        view.describe_users(asset)),
            remediation="Let {} negotiate X25519MLKEM768 first, then the "
                        "classical groups, so that the {} that can use it "
                        "do.".format(asset.name, _side(asset)))


@rule("core.pqc-tls13-off", "high", "TLS 1.3 off: no PQC possible",
      pack="pqc", needs=("protocols",))
def tls13_off(view):
    """A TLS server or client with TLS 1.3 off. Post-quantum key
    exchange exists only in TLS 1.3."""
    for asset, tls in profiles(view):
        if tls.protocols is not None and "TLSv1.3" not in tls.protocols:
            yield Finding(
                asset=asset,
                message="TLS 1.3 is off in {}, so it can never use "
                        "post-quantum key exchange; {}.".format(
                            asset.name, view.describe_users(asset)),
                remediation="Turn on TLS 1.3 in {}, after checking that its "
                            "peers have it.".format(asset.name))


@rule("core.pqc-only", "medium", "PQC-only key exchange", pack="pqc",
      needs=("groups",))
def pqc_only(view):
    """A TLS server or client whose groups are PQC only: it refuses every
    peer that cannot use one of them, and all of TLS 1.2."""
    for asset, tls in negotiating(view):
        if not tls.groups or CLASSICAL in tls.groups:
            continue
        tls12 = "TLSv1.2" in (tls.protocols or ())
        yield Finding(
            asset=asset,
            message="{} can negotiate only {}, so it refuses the {} that do "
                    "not offer one of these groups{}; {}.".format(
                        asset.name, ", ".join(sorted(tls.groups)),
                        _side(asset),
                        ", and all of TLS 1.2 although it is on"
                        if tls12 else "", view.describe_users(asset)),
            remediation="Let {} negotiate the classical groups after the PQC "
                        "ones, unless every peer is known to support the PQC "
                        "groups (then add an exception).".format(asset.name))


@rule("core.pqc-pure-mlkem", "info", "ML-KEM without a hybrid", pack="pqc",
      needs=("groups",))
def pure_mlkem(view):
    """A TLS server or client that can negotiate ML-KEM alone (MLKEM512,
    MLKEM768, MLKEM1024) and no hybrid group. Few peers offer pure
    ML-KEM yet, and it rests on ML-KEM only."""
    for asset, tls in negotiating(view):
        pure = [g for g in tls.groups if g in PURE]
        if pure and not any(g in HYBRID for g in tls.groups):
            yield Finding(
                asset=asset,
                message="{} can negotiate {} without a hybrid group.".format(
                    asset.name, ", ".join(pure)),
                remediation="Put X25519MLKEM768 before them, so that the "
                            "peers that support the hybrid use it.")


def strength(cert):
    """The NIST IR 8547 group of a certificate's key: 112 (deprecated,
    then disallowed), 128 (disallowed), or None (not RSA or EC)."""
    algorithm = (cert.key_alg or "").upper()
    bits = cert.key_bits or 0
    if algorithm == "RSA":
        return 112 if bits < 3072 else 128
    if algorithm in ("EC", "ECDSA", "ED25519", "ED448") or \
            algorithm.startswith("EC"):
        return 112 if bits and bits < 256 else 128
    return None


def _severity(view, year):
    """The severity of a deadline at the end of `year`, now."""
    lead = view.settings.get("pqc", "lead_years")
    left = year - view.now.year
    if left < 0:
        return "high"
    if left < lead:
        return "medium"
    if left < 2 * lead:
        return "low"
    return "info"


@rule("core.pqc-classical-certificate", "info",
      "Certificate with a classical key", pack="pqc",
      needs=("certificate",))
def classical_certificate(view):
    """A certificate with an RSA or elliptic-curve key, by its NIST IR
    8547 date: RSA under 3072 bits is deprecated after [pqc]
    deprecated_year (2030), and every RSA and EC key is disallowed after
    disallowed_year (2035). Info today; the severity rises as the year
    comes nearer ([pqc] lead_years). A certificate that expires before
    its date is info."""
    deprecated = view.settings.get("pqc", "deprecated_year")
    disallowed = view.settings.get("pqc", "disallowed_year")
    for asset, cert in certificates(view):
        found = strength(cert)
        if found is None:
            continue
        year = deprecated if found == 112 else disallowed
        when = "deprecated" if found == 112 else "disallowed"
        not_after = cert.not_after
        if not_after is not None and not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        ends = datetime(year + 1, 1, 1, tzinfo=timezone.utc)
        expires_first = not_after is not None and not_after < ends
        severity = "info" if expires_first else _severity(view, year)
        key = "{} {}".format(cert.key_alg, cert.key_bits or "").strip()
        yield Finding(
            asset=asset, severity=severity,
            message="{} has an {} key, {} by NIST IR 8547 after {}{}.".format(
                cert.subject or asset.name, key, when, year,
                "; it expires before then" if expires_first else ""),
            remediation="Plan its replacement with a post-quantum "
                        "certificate (ML-DSA) when the peers and the target "
                        "support one for TLS.")
