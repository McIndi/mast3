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
_module_: `mast.crypto.rules.baseline`

The baseline rules of core, on the normalized records of any kind of
target: certificates, keys, protocols, and assets that are disabled but
still used.
"""
from datetime import timezone

from . import Finding, rule

# The old protocols: (normalized name, name for people, critical)
_OLD = (("SSLv3", "SSL 3.0", True), ("TLSv1.0", "TLS 1.0", False),
        ("TLSv1.1", "TLS 1.1", False))
_TLS = ("tls-server", "tls-client")


def _day(value):
    return value.strftime("%Y-%m-%d")


def _days(later, earlier):
    return int((later - earlier).total_seconds() // 86400)


def _aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def certificates(view):
    """The certificates that are not disabled, with their details."""
    for asset in view.active("certificate"):
        cert = view.certificates.get(asset.id)
        if cert is not None:
            yield asset, cert


def profiles(view):
    """The TLS servers and clients that are not disabled, with their
    facts."""
    for asset in view.active(*_TLS):
        tls = view.tls.get(asset.id)
        if tls is not None:
            yield asset, tls


@rule("core.cert-expired", "critical", "Certificate expired", needs=("certificate",))
def cert_expired(view):
    """A certificate whose not-after date is before the snapshot."""
    for asset, cert in certificates(view):
        not_after = _aware(cert.not_after)
        if not_after is None or not_after > view.now:
            continue
        yield Finding(
            asset=asset,
            message="{} expired on {} ({} days before the snapshot); "
                    "{}.".format(cert.subject or asset.name, _day(not_after),
                                 _days(view.now, not_after),
                                 view.describe_users(asset)),
            remediation="Replace the certificate with a new one and point "
                        "what uses it at the new one, or remove it if "
                        "nothing uses it.")


@rule("core.cert-expiring", "high", "Certificate expiring soon", needs=("certificate",))
def cert_expiring(view):
    """A certificate that expires within `[expiry] low_days` of the
    snapshot: high within `high_days`, medium within `medium_days`, low
    within `low_days`."""
    levels = [("high", view.settings.get("expiry", "high_days")),
              ("medium", view.settings.get("expiry", "medium_days")),
              ("low", view.settings.get("expiry", "low_days"))]
    for asset, cert in certificates(view):
        not_after = _aware(cert.not_after)
        if not_after is None or not_after <= view.now:
            continue
        days = _days(not_after, view.now)
        for severity, limit in levels:
            if days < limit:
                yield Finding(
                    asset=asset, severity=severity,
                    message="{} expires on {}, {} days after the snapshot; "
                            "{}.".format(cert.subject or asset.name,
                                         _day(not_after), days,
                                         view.describe_users(asset)),
                    remediation="Get a new certificate and put it in place "
                                "before {}.".format(_day(not_after)))
                break


@rule("core.tls-old-protocol", "high", "Old SSL or TLS protocol enabled", needs=("protocols",))
def tls_old_protocol(view):
    """A TLS server or client with SSL 3.0, TLS 1.0 or TLS 1.1 on. SSL is
    critical."""
    for asset, tls in profiles(view):
        if tls.protocols is None:
            continue
        on = [(title, critical) for name, title, critical in _OLD
              if name in tls.protocols]
        if not on:
            continue
        names = [name for name, _ in on]
        yield Finding(
            asset=asset,
            severity="critical" if any(c for _, c in on) else None,
            message="{} {} enabled.".format(
                " and ".join(names), "is" if len(names) == 1 else "are"),
            remediation="Turn off {} in {}, after checking that its peers "
                        "can use TLS 1.2 or newer.".format(
                            ", ".join(names), asset.name))


@rule("core.tls13-off", "low", "TLS 1.3 off", needs=("protocols",))
def tls13_off(view):
    """A TLS server or client with TLS 1.3 off."""
    for asset, tls in profiles(view):
        if tls.protocols is not None and "TLSv1.3" not in tls.protocols:
            yield Finding(
                asset=asset, message="TLS 1.3 is off.",
                remediation="Turn on TLS 1.3 in {}.".format(asset.name))


@rule("core.weak-rsa-key", "high", "RSA key too short", needs=("certificate",))
def weak_rsa_key(view):
    """A certificate with an RSA key of fewer bits than
    `[keys] rsa_min_bits` (2048)."""
    minimum = view.settings.get("keys", "rsa_min_bits")
    for asset, cert in certificates(view):
        if (cert.key_alg or "").upper() == "RSA" and cert.key_bits \
                and cert.key_bits < minimum:
            yield Finding(
                asset=asset,
                message="{} has an RSA key of {} bits; {}.".format(
                    cert.subject or asset.name, cert.key_bits,
                    view.describe_users(asset)),
                remediation="Replace it with a certificate of a key of at "
                            "least {} bits (or an EC key).".format(minimum))


@rule("core.weak-signature", "high", "SHA-1 or MD5 signature", needs=("certificate",))
def weak_signature(view):
    """A certificate signed with SHA-1 or MD5. A self-signed
    certificate is left out: nobody checks the signature of a trust
    anchor."""
    for asset, cert in certificates(view):
        algorithm = (cert.sig_alg or "").lower().replace("-", "")
        if cert.self_signed or not ("sha1" in algorithm or "md5" in algorithm):
            continue
        yield Finding(
            asset=asset,
            message="{} is signed with {}; {}.".format(
                cert.subject or asset.name, cert.sig_alg,
                view.describe_users(asset)),
            remediation="Get a new certificate signed with SHA-256 or "
                        "stronger.")


@rule("core.self-signed-production", "medium",
      "Self-signed certificate on production", needs=("certificate",))
def self_signed_production(view):
    """A self-signed certificate that an identity presents, on a target
    in a fleet marked production. A self-signed CA certificate in a
    trust store is normal."""
    if not view.production:
        return
    presented = view.presented()
    for asset, cert in certificates(view):
        if not cert.self_signed or asset.id not in presented:
            continue
        identities = sorted(
            i.name for i in view.linked_to(asset, "presents")
            if i.role == "identity")
        yield Finding(
            asset=asset,
            message="{} is self-signed, and the identity {} presents "
                    "it.".format(cert.subject or asset.name,
                                 ", ".join(identities)),
            remediation="Use a certificate that a CA signed, which the "
                        "peers can validate.")


@rule("core.disabled-in-use", "medium", "Disabled object still referenced")
def disabled_in_use(view):
    """A disabled asset that an asset that is not disabled still uses.
    (An object only in the saved configuration is disabled, and nothing
    of the running configuration links to it.)"""
    for asset in view.assets.values():
        if asset.state != "disabled":
            continue
        users = sorted({view.label(u) for u in view.linked_to(asset)
                        if u.state != "disabled"})
        if users:
            yield Finding(
                asset=asset,
                message="{} is disabled, but {} still refer{} to it."
                .format(view.label(asset), ", ".join(users[:5]) +
                        (" and {} more".format(len(users) - 5)
                         if len(users) > 5 else ""),
                        "s" if len(users) == 1 else ""),
                remediation="Enable it, or change what refers to it to use "
                            "another one.")
