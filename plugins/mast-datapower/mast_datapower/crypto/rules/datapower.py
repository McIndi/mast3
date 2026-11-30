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
_module_: `mast_datapower.crypto.rules.datapower`

The posture rules of DataPower (`datapower.`), and its advice for the
rules of core. They read the native records of a snapshot (`Native`:
the configuration of each object, kept in the `native` of its asset),
which core does not: passwords in the configuration, files that nothing
names, what is not saved, `KEMAlgs`, the firmware and the older
profiles.
"""
from mast.crypto.rules import Finding, advice, rule

from .. import pqc
from .native import Native

KINDS = ("datapower",)

# The profiles that have KEMAlgs
PROFILES = ("SSLServerProfile", "SSLClientProfile")
_ALL_PROFILES = PROFILES + ("SSLSNIServerProfile", "SSLProxyProfile")
_UPGRADE = "Upgrade the firmware to 10.6.4 or newer"
# The offers of the probe that are groups of TLS 1.3
_PROBE_GROUPS = pqc.HYBRID + ("MLKEM768",)
# The SSLOptions of a CryptoProfile (older firmware): a protocol is on
# unless its Disable- flag is on
_OLD_CRYPTO_PROFILE = (("Disable-SSLv2", "SSL 2.0", "critical"),
                       ("Disable-SSLv3", "SSL 3.0", "critical"),
                       ("Disable-TLSv1", "TLS 1.0", None),
                       ("Disable-TLSv1d1", "TLS 1.1", None))
# The locations whose unused files are findings. pubcert: holds the CA
# certificates that come with the firmware, most of which nothing uses.
_UNUSED_LOCATIONS = ("cert:", "sharedcert:")
_KEYS_AND_CERTS = ("CryptoKey", "CryptoCertificate", "CryptoSSKey")
# The files that the firmware makes and uses itself, which no object
# names: the key and the self-signed certificate of the WebGUI when it
# has no TLS profile (seen on 2018.4, 10.0 and 11.0)
_FIRMWARE_FILES = {("default", "cert:///webgui-privkey.pem"),
                   ("default", "cert:///webgui-sscert.pem")}


def groups_of(view, obj):
    """The `pqc.Groups` of a server or client profile."""
    attrs = obj.attrs or {}
    return pqc.effective_groups(view.firmware, pqc.kem_algs_of(attrs),
                                attrs.get("Protocols"))


def _side(obj):
    return "clients" if obj.class_ == "SSLServerProfile" else "servers"


def _object(view, finding):
    asset = finding.asset
    return Native.of(view).object_of(asset) if asset is not None \
        else finding.obj


# Advice for the rules of core
# ============================

@advice("core.cert-expired", KINDS)
def _expired(view, finding):
    obj = _object(view, finding)
    if obj is not None and (obj.attrs or {}).get("IgnoreExpiration") == "on":
        finding.message += " IgnoreExpiration is on, so DataPower still " \
                           "uses it."
    return "Replace the certificate with a new one and point the object at " \
           "it, or remove the object if nothing uses it."


@advice("core.tls-old-protocol", KINDS)
def _old_protocol(view, finding):
    finding.message = finding.message.rstrip(".") + " in Protocols."
    return finding.remediation.replace(
        " in {},".format(finding.name),
        " in the Protocols of {},".format(finding.name))


def _has_tls13(view, finding):
    """Whether the firmware has TLS 1.3 (the Protocols of the profile have
    a TLSv1d3 setting)."""
    obj = _object(view, finding)
    protocols = (obj.attrs or {}).get("Protocols") if obj is not None \
        else None
    return not isinstance(protocols, dict) or "TLSv1d3" in protocols


@advice("core.tls13-off", KINDS)
def _tls13(view, finding):
    if not _has_tls13(view, finding):
        return False
    finding.message = "TLS 1.3 is off in Protocols."
    return "Turn on TLS 1.3 in the Protocols of {}.".format(finding.name)


@advice("core.pqc-tls13-off", KINDS)
def _pqc_tls13(view, finding):
    if not _has_tls13(view, finding):
        return False
    return "Turn on TLS 1.3 in the Protocols of {}, after checking that its " \
           "peers have it.".format(finding.name)


@advice("core.pqc-no-hybrid", KINDS)
def _no_hybrid(view, finding):
    obj = _object(view, finding)
    if obj is None or obj.class_ not in PROFILES:
        return None
    groups = groups_of(view, obj)
    support = pqc.firmware_support(view.firmware)
    if groups.configured:
        text = ("Put X25519MLKEM768 first in the KEMAlgs of {}, then "
                "classical, so that the {} that can use it do.".format(
                    obj.name, _side(obj)))
        if support == "preview":
            text += (" {} first: this firmware has only the preview of "
                     "ML-KEM.".format(_UPGRADE))
        return text
    if support == "preview":
        return ("{}: its default negotiates X25519MLKEM768. Or set the "
                "KEMAlgs of {} to X25519MLKEM768 then classical, with TLS "
                "1.3 only.".format(_UPGRADE, obj.name))
    return ("{}: its default negotiates X25519MLKEM768, and KEMAlgs can "
            "choose the groups.".format(_UPGRADE))


@advice("core.pqc-only", KINDS)
def _pqc_only(view, finding):
    return "Add classical at the end of the KEMAlgs of {}, unless every " \
           "peer is known to support the PQC groups (then add an " \
           "exception).".format(finding.name)


@advice("core.cnsa-key-exchange", KINDS)
def _cnsa(view, finding):
    return "On 10.6.4 or newer, put SecP384r1MLKEM1024 (or MLKEM1024) in " \
           "the KEMAlgs of {}, with TLS 1.3 only.".format(finding.name)


@advice("core.pqc-classical-certificate", KINDS)
def _classical(view, finding):
    return "Plan its replacement with a post-quantum certificate (ML-DSA) " \
           "when the peers and the firmware support one for TLS (DataPower " \
           "11.0.0.3 loads ML-DSA certificates but cannot use them for TLS)."


# The rules of DataPower
# ======================

@rule("datapower.tls-old-protocol", "high",
      "Old SSL or TLS protocol in a crypto profile", kinds=KINDS)
def crypto_profile_old_protocol(view):
    """A crypto profile (older firmware) that does not disable SSL 2.0,
    SSL 3.0, TLS 1.0 or TLS 1.1 in its SSLOptions. SSL is critical."""
    for obj in Native.of(view).crypto("CryptoProfile"):
        options = (obj.attrs or {}).get("SSLOptions")
        if not isinstance(options, dict):
            continue
        on = [(name, severity) for key, name, severity in _OLD_CRYPTO_PROFILE
              if key in options and options.get(key) != "on"]
        if not on:
            continue
        names = [name for name, _ in on]
        yield Finding(
            obj=obj, severity="critical" if any(s for _, s in on) else None,
            message="{} {} enabled in SSLOptions.".format(
                " and ".join(names), "is" if len(names) == 1 else "are"),
            remediation="Turn off {} in the SSLOptions of {}, after checking "
                        "that its peers can use TLS 1.2 or newer.".format(
                            ", ".join(names), obj.name))


@rule("datapower.plaintext-password", "high", "Plaintext password in use",
      kinds=KINDS)
def plaintext_password(view):
    """A key or certificate that uses a password written in its
    configuration (`PasswordAlias` off). get-config shows it to anyone
    who may read the configuration."""
    for obj in Native.of(view).crypto(*_KEYS_AND_CERTS):
        if obj.has_plaintext_password and \
                (obj.attrs or {}).get("PasswordAlias") != "on":
            yield Finding(
                obj=obj,
                message="The password of {} is in its configuration as "
                        "plain text, and get-config returns it.".format(
                            obj.name),
                remediation="Make a password alias for it, set the object "
                            "to use the alias instead of the password, and "
                            "save the configuration.")


@rule("datapower.plaintext-password-unused", "medium",
      "Plaintext password left over", kinds=KINDS)
def plaintext_password_unused(view):
    """A key or certificate that uses a password alias, but still has a
    password in its configuration. DataPower uses the alias and keeps
    the password, and get-config returns it."""
    for obj in Native.of(view).crypto(*_KEYS_AND_CERTS):
        attrs = obj.attrs or {}
        if obj.has_plaintext_password and attrs.get("PasswordAlias") == "on":
            alias = attrs.get("Alias")
            alias = alias.get("name") if isinstance(alias, dict) else alias
            yield Finding(
                obj=obj,
                message="{} uses the password alias {}, but a plaintext "
                        "password is still in its configuration, and "
                        "get-config returns it.".format(
                            obj.name, alias or "(none named)"),
                remediation="Set the object again with the alias only, so "
                            "that the password is gone, and save the "
                            "configuration.")


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _named_in_attrs(view):
    """The `(domain, file)` that the kept crypto objects name: for a
    snapshot from before MAST recorded the users of each file."""
    from ..inventory import file_name
    used = set()
    for obj in Native.of(view).objects.values():
        for text in _strings(obj.attrs or {}):
            name = file_name(text)
            if name:
                used.add((obj.domain, name))
    return used


@rule("datapower.unused-file", "low", "File that nothing uses", kinds=KINDS)
def unused_file(view):
    """A file in `cert:` or `sharedcert:` that no object of the running
    configuration names, whatever its class. A file of `cert:` belongs
    to its domain; one of `sharedcert:` to every domain. Nothing is said
    about a domain that could not be read. `pubcert:` is left out: it
    holds the CA certificates that come with the firmware. So are the
    files that the firmware makes for the WebGUI (`webgui-privkey.pem`,
    `webgui-sscert.pem` in `default`)."""
    fallback = None
    for item in Native.of(view).files:
        if item.location not in _UNUSED_LOCATIONS or \
                (item.domain, item.name) in _FIRMWARE_FILES:
            continue
        if item.location == "sharedcert:":
            if view.unread_domains:
                continue
        elif item.domain in view.unread_domains:
            continue
        if item.users is not None:
            if item.users:
                continue
        else:
            if fallback is None:
                fallback = _named_in_attrs(view)
            if item.location == "sharedcert:":
                if any(name == item.name for _, name in fallback):
                    continue
            elif (item.domain, item.name) in fallback:
                continue
        yield Finding(
            subject="{}/{}".format(item.domain, item.name), asset=item.asset,
            domain=item.domain, name=item.name,
            message="No object {} names {}.".format(
                "of the domain " + item.domain if item.location == "cert:"
                else "of any domain", item.name),
            remediation="Check that nothing outside the configuration uses "
                        "it (a stylesheet can name a file), then delete it, "
                        "keeping a copy elsewhere if it may be needed: a "
                        "forgotten key or certificate is a liability.")


@rule("datapower.not-saved", "low", "Running and saved configuration differ",
      kinds=KINDS)
def not_saved(view):
    """A domain where objects of the inventory differ between the
    running and the saved configuration, or are only in one of them. A
    restart would change them. One finding for each domain, which names
    the objects."""
    by_domain = {}
    for obj in Native.of(view).objects.values():
        if not (obj.running and obj.saved):
            by_domain.setdefault(obj.domain, []).append(obj)
    for domain, objects in sorted(by_domain.items()):
        names = sorted("{} {}{}".format(
            o.class_, o.name, "" if o.running else " (saved, not running)")
            for o in objects)
        yield Finding(
            subject=domain, domain=domain, name=domain,
            message="{} object{} of the domain {} differ{} from the saved "
                    "configuration: {}.".format(
                        len(names), "" if len(names) == 1 else "s", domain,
                        "s" if len(names) == 1 else "",
                        ", ".join(names[:8]) + (
                            " and {} more".format(len(names) - 8)
                            if len(names) > 8 else "")),
            remediation="Save the configuration of the domain {} if the "
                        "running one is right, or put the objects back as "
                        "they were saved.".format(domain))


@rule("datapower.pqc-profile-down", "high", "TLS profile down", pack="pqc",
      kinds=KINDS)
def profile_down(view):
    """A TLS profile that ObjectStatus shows down, for any reason. One
    reason is KEMAlgs with TLS 1.2 on, on firmware from 10.6.2 to
    11.0.0.1: set-config says OK, and the profile goes down. When the
    state is not known (an older snapshot), a profile that the
    firmware would take down. The services that use it refuse
    connections."""
    for obj in Native.of(view).crypto(*_ALL_PROFILES):
        if obj.op_state == "down":
            why = obj.status_error or "no reason given"
        elif obj.op_state is None and obj.class_ in PROFILES and \
                groups_of(view, obj).down:
            why = "not read; the configuration would take it down " \
                  "on this firmware"
        else:
            continue
        kem = "KEM algorithm selection" in why or "configuration would" in why
        yield Finding(
            obj=obj,
            message="{} {} is down ({}); {}, and they refuse "
                    "connections.".format(obj.class_, obj.name, why,
                                          Native.of(view).describe_users(obj)),
            remediation=("Turn off TLS 1.2 (and older) in the Protocols of "
                         "{}, or clear its KEMAlgs. From 11.0.0.2, KEMAlgs "
                         "and TLS 1.2 can be on together.".format(obj.name)
                         if kem else
                         "Look at the event log of the domain {} for why, "
                         "and correct the profile.".format(obj.domain)))


@rule("datapower.pqc-preview-names", "medium", "Preview ML-KEM names",
      pack="pqc", kinds=KINDS)
def preview_names(view):
    """A profile whose KEMAlgs has the names of the technology preview
    of 10.6.2 and 10.6.3 (mlkem768, x448_mlkem768, p384_mlkem1024...).
    Standard clients cannot negotiate them."""
    for obj in Native.of(view).crypto(*PROFILES):
        names = [n for n in pqc.kem_algs_of(obj.attrs) if pqc.is_preview(n)]
        if names:
            yield Finding(
                obj=obj,
                message="The KEMAlgs of {} have the preview names {}, which "
                        "standard TLS libraries (OpenSSL 3.5) cannot "
                        "negotiate.".format(obj.name, ", ".join(names)),
                remediation="{}, and use the standard names "
                            "(X25519MLKEM768, then classical).".format(
                                _UPGRADE))


@rule("datapower.pqc-firmware", "medium", "Firmware without PQC control",
      pack="pqc", kinds=KINDS)
def firmware(view):
    """Firmware that cannot choose its PQC key exchange: 10.5 and older,
    and 10.6.0.x (10.6.0.11 negotiates X25519MLKEM768 by default, but
    cannot be changed; it is low). 10.6.2 and 10.6.3 have only the
    preview (low)."""
    support = pqc.firmware_support(view.firmware)
    if support in ("control", "unknown"):
        return
    texts = {
        "none": ("medium", "has classical key exchange only, and KEMAlgs "
                           "cannot be set"),
        "default-only": ("low", "negotiates X25519MLKEM768 by default, but "
                                "KEMAlgs cannot be set, so it cannot be "
                                "turned on or off by profile"),
        "preview": ("low", "has only the technology preview of ML-KEM: its "
                           "default is classical, and the names are not "
                           "the standard ones"),
    }
    severity, text = texts[support]
    name = view.appliance_name or "the appliance"
    yield Finding(
        subject=name, name=name, severity=severity,
        message="{} runs {}, which {}.".format(name, view.firmware, text),
        remediation="{} to control PQC key exchange.".format(_UPGRADE))


def _profile_of(view, listener):
    """The one server profile that a listener uses, or None."""
    native = Native.of(view)
    found = [native.objects[i] for i, _ in native.uses.get(listener.id, ())
             if i in native.objects
             and native.objects[i].class_ == "SSLServerProfile"]
    return found[0] if len(found) == 1 else None


def _seen(result, name):
    value = (result.get("offers") or {}).get(name)
    return value if isinstance(value, bool) else None


@rule("datapower.pqc-probe-mismatch", "medium",
      "Probe and configuration disagree", pack="pqc", kinds=KINDS)
def probe_mismatch(view):
    """A port whose probe (mast crypto probe) accepted or refused a
    group or TLS 1.3 other than the configuration of its server profile
    predicts. The probe is taken as the truth: the configuration is not
    what runs, or another device answers on the port."""
    for probe in view.probes:
        result = probe["result"]
        target = result.get("target") or {}
        listener = Native.of(view).by_key.get(
            (target.get("domain"), target.get("class"), target.get("name")))
        if listener is None or not result.get("ok"):
            continue
        profile = _profile_of(view, listener)
        if profile is None or profile.op_state == "down":
            continue
        groups = groups_of(view, profile)
        if groups.down:
            continue
        expected = {"TLSv1.3": bool(groups.tls13),
                    "classical": pqc.CLASSICAL in groups.tls13}
        expected.update({g: g in groups.tls13 for g in _PROBE_GROUPS})
        wrong = []
        for name, predicted in expected.items():
            seen = _seen(result, name)
            if seen is not None and seen != predicted:
                wrong.append("{} {} (the configuration says {})".format(
                    name, "accepted" if seen else "refused",
                    "accepted" if predicted else "refused"))
        if wrong:
            yield Finding(
                obj=listener,
                message="The probe of {}:{} on {} saw {}; its profile is {} "
                        "({}).".format(probe["host"], probe["port"],
                                       probe["probed_at"].strftime("%Y-%m-%d"),
                                       "; ".join(wrong), profile.name,
                                       groups.reason),
                remediation="Check what answers on the port, and whether "
                            "the running configuration of {} is the one "
                            "in the snapshot. The probe shows what peers "
                            "get.".format(profile.name))


@rule("datapower.pqc-legacy-profile", "medium", "Legacy SSL proxy profile",
      pack="pqc", kinds=KINDS)
def legacy_profile(view):
    """An SSL proxy profile: it uses crypto profiles, which have no
    KEMAlgs, so it can never use post-quantum key exchange. The ones that
    the firmware makes for itself (system-..., in default) are left
    out."""
    for obj in Native.of(view).crypto("SSLProxyProfile"):
        if obj.domain == "default" and obj.name.startswith("system-"):
            continue
        yield Finding(
            obj=obj,
            message="{} is an SSL proxy profile, whose crypto profiles "
                    "cannot use post-quantum key exchange; {}.".format(
                        obj.name, Native.of(view).describe_users(obj)),
            remediation="Replace it with an SSL server profile and an SSL "
                        "client profile, and set the services to use them.")
