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
_module_: `mast.datapower.crypto.normalize`

What `mast.datapower.crypto.inventory.collect` read on one appliance,
as the normalized records of core (`mast.crypto.records.Collected`).
The product's interpretation is done here, not in core: the role of
each class (`ROLES`), the protocols and cipher suites of a TLS profile
in IANA names, and the key-exchange groups it can negotiate, from its
firmware, `Protocols` and `KEMAlgs` (`mast.datapower.crypto.pqc`).

The configuration of each object (without its secrets) is its native
record, which only the rules and pages of DataPower read.
"""
from mast.crypto.records import Collected

from mast.crypto import suites

from . import pqc
from .inventory import MGMT_CLASSES, file_name

__all__ = ["ROLES", "COLLECTOR", "normalize"]

COLLECTOR = "datapower.config"

# The role of each class whose configuration is kept. SecureBackupMode
# is a setting, not an asset: it stays a native record of the older
# tables only.
ROLES = {
    "CryptoCertificate": "certificate",
    "CryptoKey": "private-key",
    "CryptoSSKey": "secret-key",
    "CryptoKerberosKeytab": "secret-key",
    "CryptoIdentCred": "identity",
    "CryptoValCred": "trust-store",
    # The keys and certificates that a firewall accepts
    "CryptoFWCred": "trust-store",
    "PasswordAlias": "password",
    "SSLServerProfile": "tls-server",
    "SSLSNIServerProfile": "tls-server",
    "SSLClientProfile": "tls-client",
    # The older profiles: a CryptoProfile is either end; a proxy profile
    # takes its role from its direction (see _role)
    "CryptoProfile": "tls-server",
    "SSLProxyProfile": "tls-server",
}

_PROTOCOLS = {"SSLv3": "SSLv3", "TLSv1d0": "TLSv1.0", "TLSv1d1": "TLSv1.1",
              "TLSv1d2": "TLSv1.2", "TLSv1d3": "TLSv1.3"}

# A TLS profile whose facts are read from its configuration
_TLS_FACTS = ("SSLServerProfile", "SSLClientProfile")


def _key(domain, _class, name):
    return "{}/{}/{}".format(domain, _class, name)


def _role(_class, item):
    if _class == "SSLProxyProfile":
        direction = (item.get("attrs") or {}).get("Direction")
        return "tls-client" if direction == "forward" else "tls-server"
    if _class in ROLES:
        return ROLES[_class]
    if item.get("listen") or _class in MGMT_CLASSES \
            or _class.endswith("SourceProtocolHandler"):
        return "listener"
    return "service"


def _state(item):
    if item.get("running") is False:
        # Only in the saved configuration: not in effect
        return "disabled", "in the saved configuration only"
    admin = item.get("admin_state")
    if admin == "disabled":
        return "disabled", None
    op_state = item.get("op_state")
    if op_state in ("up", "down"):
        return op_state, item.get("status_error") if op_state == "down" \
            else None
    return ("enabled", None) if admin == "enabled" else ("unknown", None)


def _references(attrs):
    """The `(class, name, via)` of each object that `attrs` (the
    configuration of an object) names."""
    for via, value in (attrs or {}).items():
        values = value if isinstance(value, list) else [value]
        for item in values:
            if isinstance(item, dict) and item.get("class") and \
                    item.get("name"):
                yield item["class"], item["name"], via


def _native(item):
    native = {"attrs": item.get("attrs"), "running": item.get("running"),
              "saved": item.get("saved")}
    for name in ("admin_state", "op_state", "status_error", "listen",
                 "has_plaintext_password"):
        if item.get(name) is not None:
            native[name] = item[name]
    return native


def _tls(key, _class, attrs, firmware):
    protocols = attrs.get("Protocols")
    protocols = protocols if isinstance(protocols, dict) else {}
    on = [name for flag, name in _PROTOCOLS.items()
          if protocols.get(flag) == "on"]
    ciphers = attrs.get("Ciphers")
    ciphers = ciphers if isinstance(ciphers, list) else \
        [ciphers] if isinstance(ciphers, str) and ciphers else []
    groups = pqc.effective_groups(firmware, pqc.kem_algs_of(attrs),
                                  protocols)
    if _class == "SSLServerProfile":
        peer = attrs.get("RequireClientAuth") == "on"
    else:
        peer = attrs.get("ValidateServerCert") == "on"
    record = {"asset": key, "protocols": on,
              "ciphers": [suites.iana_name(c) for c in ciphers],
              "groups": sorted(groups.tls13) if groups.tls13 else [],
              "signature_algorithms": None, "peer_authenticated": peer,
              "source": "configured"}
    return record, groups


def _relation(source_role, target_role, via=None):
    if source_role == "identity" and target_role == "certificate" \
            and via == "Certificate":
        # The certificate that the identity presents; its CA
        # certificates it only contains
        return "presents"
    if target_role in ("tls-server", "tls-client"):
        return "uses"
    if source_role in ("tls-server", "tls-client"):
        if target_role == "identity":
            return "presents"
        if target_role == "trust-store":
            return "trusts"
    if source_role in ("identity", "trust-store"):
        return "contains"
    return "uses"


def normalize(found, collector_version=None, started_at=None,
              collected_at=None):
    """
    _function_: `mast.datapower.crypto.normalize.normalize(found,
    collector_version=None, started_at=None, collected_at=None)`

    The `Collected` of what `collect` returned (`found`).
    """
    firmware = found.get("firmware")
    assets, roles = [], {}
    certificates, keys, tls, endpoints, relations = [], [], [], [], []
    objects = found.get("objects", {})
    for (domain, _class, name), item in sorted(objects.items()):
        key = _key(domain, _class, name)
        role = _role(_class, item)
        state, reason = _state(item)
        missing = {}
        asset = {"key": key, "role": role, "scope": domain, "name": name,
                 "state": state, "state_reason": reason,
                 "native_class": _class, "native": _native(item),
                 "facts_missing": missing}
        attrs = item.get("attrs") or {}
        if role in ("tls-server", "tls-client"):
            if _class in _TLS_FACTS and item.get("attrs") is not None:
                record, groups = _tls(key, _class, attrs, firmware)
                tls.append(record)
                missing["signature_algorithms"] = "unsupported"
                if groups.down and state != "disabled":
                    asset["state"] = "down"
                    asset["state_reason"] = groups.reason
            elif _class == "SSLSNIServerProfile" and \
                    item.get("attrs") is not None:
                # Its own protocols; the cipher suites, the groups and
                # the client authentication are those of the server
                # profiles that it maps, which have their own records
                protocols = attrs.get("Protocols")
                protocols = protocols if isinstance(protocols, dict) else {}
                tls.append({"asset": key, "source": "configured",
                            "protocols": [
                                name for flag, name in _PROTOCOLS.items()
                                if protocols.get(flag) == "on"]})
                missing.update({fact: "not collected" for fact in (
                    "ciphers", "groups", "peer_authenticated")})
                missing["signature_algorithms"] = "unsupported"
            else:
                tls.append({"asset": key, "source": "configured"})
                missing.update({fact: "unsupported" for fact in (
                    "protocols", "ciphers", "groups", "signature_algorithms",
                    "peer_authenticated")})
        if role == "listener":
            listen = item.get("listen") or ""
            address, _, port = listen.rpartition(":")
            endpoints.append({
                "asset": key, "address": address or None,
                "port": int(port) if port.isdigit() else None})
            if not listen:
                missing["port"] = "unavailable"
        assets.append(asset)
        roles[key] = role
    # What the objects name that the configuration does not have: a
    # built-in object (the crypto profile system-default), or one that
    # is missing
    named = []
    for (domain, _class, name), item in sorted(objects.items()):
        for target_class, target_name, via in _references(item.get("attrs")):
            target = _key(domain, target_class, target_name)
            if (domain, target_class, target_name) in objects:
                continue
            if target not in roles:
                role = _role(target_class, {})
                assets.append({
                    "key": target, "role": role, "scope": domain,
                    "name": target_name, "state": "unknown",
                    "state_reason": "not in the configuration",
                    "facts_missing": {},
                    "native_class": target_class,
                    "native": {"in_configuration": False}})
                roles[target] = role
            named.append({"source": _key(domain, _class, name),
                          "target": target, "via": via})
    # The certificates and the keys
    by_certificate = {}
    for (domain, name), parsed in sorted(found.get("certs", {}).items()):
        key = _key(domain, "CryptoCertificate", name)
        if roles.get(key) != "certificate":
            continue
        record = {name: parsed.get(name) for name in (
            "sha256", "subject", "issuer", "serial", "sig_alg", "key_alg",
            "key_bits", "curve", "not_before", "not_after", "sans",
            "self_signed")}
        record["asset"] = key
        certificates.append(record)
        by_certificate[key] = record
    read = {c["asset"] for c in certificates}
    for asset in assets:
        if asset["role"] == "certificate" and asset["key"] not in read:
            asset["facts_missing"]["certificate"] = "unavailable"
    # The edges of the configuration; an identity pairs a key with the
    # certificate whose public key it is
    paired = {}
    pairs = {}
    for domain, fc, fn, tc, tn, via in sorted(found.get("edges", ())):
        source, target = _key(domain, fc, fn), _key(domain, tc, tn)
        if source not in roles or target not in roles:
            continue
        relations.append({
            "source": source, "target": target, "via": via,
            "type": _relation(roles[source], roles[target], via)})
        if roles[source] == "identity":
            if via == "Key":
                pairs.setdefault(source, {})["key"] = target
            elif via == "Certificate":
                pairs.setdefault(source, {})["certificate"] = target
    for item in named:
        relations.append(dict(item, type=_relation(
            roles[item["source"]], roles[item["target"]], item["via"])))
    for pair in pairs.values():
        if "key" in pair and "certificate" in pair:
            paired[pair["key"]] = pair["certificate"]
    for asset in assets:
        if asset["role"] not in ("private-key", "secret-key"):
            continue
        filename = ((asset["native"] or {}).get("attrs") or {}).get(
            "Filename") or ""
        location = "hsm" if filename.startswith("hsm") else \
            "file" if file_name(filename) else "unknown"
        certificate = paired.get(asset["key"])
        record = {"asset": asset["key"], "location": location,
                  "certificate": certificate}
        parsed = by_certificate.get(certificate)
        if parsed is not None:
            record.update(algorithm=parsed.get("key_alg"),
                          bits=parsed.get("key_bits"),
                          curve=parsed.get("curve"))
        else:
            asset["facts_missing"]["algorithm"] = "unavailable"
        keys.append(record)
    # Where each listener's TLS comes from
    for endpoint in endpoints:
        for relation in relations:
            if relation["source"] == endpoint["asset"] and \
                    roles[relation["target"]] == "tls-server":
                endpoint["tls"] = relation["target"]
                break
    # The files, and the objects stored in them. Whether nothing uses a
    # file is known only with the users of each file (`file_users`)
    file_users = found.get("file_users")
    files = {}
    for item in found.get("files", []):
        key = "{}/file/{}".format(item["domain"], item["name"])
        if key in roles:
            continue
        assets.append({
            "key": key, "role": "file", "scope": item["domain"],
            "name": item["name"], "state": "unknown",
            "facts_missing": {} if file_users is not None
            else {"users": "unavailable"},
            "native_class": "File", "native": {
                "location": item["location"], "size": item.get("size"),
                "modified": item.get("modified")}})
        roles[key] = "file"
        files.setdefault(item["name"], []).append((item["domain"], key))
    stored = set()
    for asset in list(assets):
        if asset["role"] not in ("certificate", "private-key", "secret-key"):
            continue
        name = file_name(((asset["native"] or {}).get("attrs") or {}).get(
            "Filename") or "")
        for domain, key in files.get(name, ()):
            # A file of cert: is the domain's own; pubcert: and
            # sharedcert: are for every domain
            if name.startswith("cert:") and domain != asset["scope"]:
                continue
            relations.append({"source": asset["key"], "target": key,
                              "type": "stored-in", "via": "Filename"})
            stored.add((asset["key"], key))
    # Any other object that names a file (an AAA policy with an LTPA
    # key, for example) uses it too
    for name, users in sorted((file_users or {}).items()):
        for domain, key in files.get(name, ()):
            for user in sorted(users):
                user_domain, _, rest = user.partition("/")
                _class, _, user_name = rest.partition("/")
                if name.startswith("cert:") and user_domain != domain:
                    continue
                source = _key(user_domain, _class, user_name)
                if (source, key) in stored:
                    continue
                if source not in roles:
                    role = _role(_class, {})
                    assets.append({
                        "key": source, "role": role, "scope": user_domain,
                        "name": user_name, "state": "unknown",
                        "facts_missing": {},
                        "native_class": _class, "native": {"attrs": None}})
                    roles[source] = role
                stored.add((source, key))
                relations.append({
                    "source": source, "target": key, "via": None,
                    "type": "stored-in" if roles[source] in (
                        "certificate", "private-key", "secret-key")
                    else "uses"})
    problems = []
    for problem in found.get("problems", []):
        # A location of files that could not be listed is an object of
        # default, not a domain that could not be read
        if problem.get("location"):
            scope, what = "default", problem["location"]
        else:
            scope, what = problem.get("domain") or "", problem.get("object")
        problems.append({"scope": scope, "object": what,
                         "reason": problem.get("problem") or ""})
    return Collected(
        kind="datapower", collector=COLLECTOR,
        collector_version=collector_version, started_at=started_at,
        collected_at=collected_at,
        facts={name: found.get(name) for name in (
            "firmware", "spec_file", "method") if found.get(name)},
        assets=assets, certificates=certificates, keys=keys, tls=tls,
        endpoints=endpoints, relations=relations, problems=problems)

