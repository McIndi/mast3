# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.inventory`

What a Linux host has, read and parsed into records: its users, groups,
packages, services and firewall. The live commands (`list-users`,
`list-packages`, ...) and the host index (`mast_linux.index`) read them
alike. Each `read_*` function takes a logged-in `Host` and its target;
each `parse_*` function takes the text that the host gave, so that the
parsing is tested with no host.

The users and groups are read with no privilege (`getent`); the state of
each password comes from the root helper's `shadow-summary`, which
never gives a hash. Packages, services and the firewall come from the
helper.
"""
import json

from mast_linux import privileged

__all__ = ["parse_passwd", "parse_group", "parse_shadow", "parse_packages",
           "parse_services", "parse_firewall", "read_users", "read_groups",
           "read_packages", "read_services", "read_firewall", "read_keys",
           "ADMIN_GROUPS", "PARTS"]

# The groups whose members can become root with sudo or su
ADMIN_GROUPS = ("sudo", "wheel", "admin")

# The parts of the index, in the order that they are read
PARTS = ("users", "groups", "packages", "services", "firewall")


def parse_passwd(text):
    """The users of `getent passwd` output: dicts of name, uid, gid,
    comment, home and shell."""
    users = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        users.append({"name": parts[0], "uid": uid, "gid": gid,
                      "comment": parts[4], "home": parts[5],
                      "shell": parts[6]})
    return users


def parse_group(text):
    """The groups of `getent group` output: dicts of name, gid and
    members (a list)."""
    groups = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        members = [m for m in parts[3].split(",") if m]
        groups.append({"name": parts[0], "gid": gid, "members": members})
    return groups


def parse_shadow(text):
    """`{name: {"password": "set"|"locked"|"empty", "changed_days":
    int|None, "max_days": int|None, "expires_days": int|None}}` from the
    helper's `shadow-summary`."""
    states = {"P": "set", "L": "locked", "N": "empty"}
    found = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue

        def number(index):
            try:
                return int(parts[index])
            except (IndexError, ValueError):
                return None
        found[parts[0]] = {"password": states.get(parts[1], "unknown"),
                           "changed_days": number(2), "max_days": number(3),
                           "expires_days": number(4)}
    return found


def parse_packages(text):
    """The packages of the helper's `packages`: dicts of name, version,
    arch, source and installed (seconds since 1970, or None)."""
    packages = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[0]:
            continue
        installed = None
        if len(parts) > 4 and parts[4].strip().isdigit():
            installed = int(parts[4].strip())
        packages.append({
            "name": parts[0], "version": parts[1],
            "arch": parts[2] if len(parts) > 2 else "",
            "source": parts[3] if len(parts) > 3 else "",
            "installed": installed})
    return packages


def parse_services(text):
    """The services of the helper's `services`, systemd or OpenRC: dicts
    of name, enabled ("yes", "no", "static" or ""), state ("running",
    "stopped", "failed", "exited", ...)."""
    found = {}

    def entry(name):
        return found.setdefault(name, {"name": name, "enabled": "",
                                       "state": "stopped"})
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        kind, name = parts[0], parts[1]
        if kind == "U" and len(parts) >= 4:
            # systemd: a unit, its ACTIVE and SUB
            if not name.endswith(".service"):
                continue
            item = entry(name[:-len(".service")])
            active, sub = parts[2], parts[3]
            if active == "failed":
                item["state"] = "failed"
            elif active == "active":
                item["state"] = "running" if sub == "running" else sub
            else:
                item["state"] = "stopped"
        elif kind == "F":
            # systemd: a unit file and its state
            if not name.endswith(".service") or "@" in name:
                continue
            item = entry(name[:-len(".service")])
            state = parts[2]
            item["enabled"] = {"enabled": "yes", "disabled": "no",
                               "static": "static", "masked": "masked",
                               "indirect": "indirect",
                               "alias": "alias"}.get(state, state)
        elif kind == "B":
            # OpenRC: rc-update show -v, a service and its runlevels
            item = entry(name)
            item["enabled"] = "yes" if parts[2].strip() else "no"
        elif kind == "S":
            # OpenRC: rc-status, a service and its state
            item = entry(name)
            state = parts[2].strip().lower()
            item["state"] = {"started": "running",
                             "crashed": "failed"}.get(state, state)
    return sorted(found.values(), key=lambda item: item["name"])


def _rule(action, proto, port, source, place=""):
    return {"action": action, "proto": proto, "port": str(port),
            "source": source or "any", "place": place}


def parse_firewall(text):
    """The firewall of the helper's `firewall`: `{"backend", "active",
    "policy", "rules": [{action, proto, port, source, place}],
    "native"}`. The policy is that of incoming traffic ("drop",
    "accept" or ""), as far as it can be said."""
    backend, active, native = "none", False, []
    lines = text.splitlines()
    rest = []
    for n, line in enumerate(lines):
        if line.startswith("backend "):
            backend = line.split(" ", 1)[1].strip()
        elif line.startswith("active "):
            active = line.split(" ", 1)[1].strip() == "yes"
        elif line == "native":
            rest = lines[n + 1:]
            break
    native = "\n".join(rest)
    parse = {"firewalld": _firewalld, "ufw": _ufw, "nftables": _nftables,
             "iptables": _iptables}.get(backend)
    policy, rules = parse(rest) if parse else ("", [])
    return {"backend": backend, "active": active,
            "policy": policy if active else "accept", "rules": rules,
            "native": native}


def _firewalld(lines):
    rules, zone, policy = [], "", ""
    for line in lines:
        word, _, value = line.partition(" ")
        if word == "zone":
            zone = value.strip()
        elif word == "target":
            target = value.strip().lower()
            if not policy or target in ("drop", "reject", "%%reject%%",
                                        "default"):
                policy = "drop" if target in (
                    "drop", "reject", "%%reject%%", "default") else "accept"
        elif word == "ports":
            for item in value.split():
                port, _, proto = item.partition("/")
                rules.append(_rule("allow", proto, port, "any", zone))
        elif word == "service":
            name, _, ports = value.partition(" ")
            for item in ports.split():
                port, _, proto = item.partition("/")
                rules.append(_rule("allow", proto, port, "any",
                                   "{} ({})".format(zone, name)))
        elif word == "rich":
            fields = value.split()
            source, port, proto = "any", "", ""
            for i, field in enumerate(fields):
                if field.startswith("address="):
                    source = field.split("=", 1)[1].strip('"')
                elif field.startswith("port=") and fields[i - 1] == "port":
                    port = field.split("=", 1)[1].strip('"')
                elif field.startswith("protocol="):
                    proto = field.split("=", 1)[1].strip('"')
            action = "deny" if fields and fields[-1] in ("drop",
                                                         "reject") else "allow"
            if port:
                rules.append(_rule(action, proto, port, source, zone))
    return policy or "drop", rules


def _ufw(lines):
    policy, rules = "", []
    for line in lines:
        text = line.strip()
        if text.startswith("Default:"):
            policy = "drop" if "deny (incoming)" in text or \
                "reject (incoming)" in text else "accept"
            continue
        parts = text.split()
        if len(parts) < 3 or parts[0] in ("To", "--", "Status:",
                                          "Logging:", "New"):
            continue
        # "443/tcp  ALLOW IN  Anywhere" or "5432/tcp  ALLOW IN  10.0.0.0/8"
        where, action = parts[0], parts[1].lower()
        if action not in ("allow", "deny", "reject", "limit"):
            continue
        port, _, proto = where.partition("/")
        source = parts[-1]
        if source.lower() == "anywhere" or "(v6)" in text:
            source = "any"
        if "(v6)" in text:
            continue
        rules.append(_rule("allow" if action in ("allow", "limit") else
                           "deny", proto or "any", port, source))
    return policy, rules


def _nftables(lines):
    try:
        data = json.loads("\n".join(lines) or "{}")
    except ValueError:
        return "", []
    policy, rules = "accept", []
    for item in data.get("nftables", []):
        chain = item.get("chain")
        if chain and chain.get("hook") == "input":
            if chain.get("policy") == "drop":
                policy = "drop"
        rule = item.get("rule")
        if not rule or rule.get("chain") != "input":
            continue
        proto, port, source, action = "", "", "any", ""
        for expr in rule.get("expr", []):
            match = expr.get("match")
            if match:
                left = match.get("left", {})
                payload = left.get("payload", {})
                right = match.get("right")
                if payload.get("field") == "dport":
                    proto = payload.get("protocol", "")
                    if isinstance(right, dict) and "range" in right:
                        port = "{}-{}".format(*right["range"])
                    elif isinstance(right, dict) and "set" in right:
                        port = ",".join(str(p) for p in right["set"])
                    else:
                        port = str(right)
                elif payload.get("field") == "saddr":
                    if isinstance(right, dict) and "prefix" in right:
                        source = "{}/{}".format(right["prefix"]["addr"],
                                                right["prefix"]["len"])
                    else:
                        source = str(right)
            if "accept" in expr:
                action = "allow"
            elif "drop" in expr or "reject" in expr:
                action = "deny"
        if port and action:
            rules.append(_rule(action, proto, port, source,
                               "{} {}".format(rule.get("family", ""),
                                              rule.get("table", ""))))
    return policy, rules


def _iptables(lines):
    policy, rules = "accept", []
    for line in lines:
        parts = line.split()
        if parts[:2] == ["-P", "INPUT"] and len(parts) > 2:
            policy = parts[2].lower()
        if len(parts) < 2 or parts[:2] != ["-A", "INPUT"]:
            continue
        proto, port, source, action = "", "", "any", ""
        for i, part in enumerate(parts):
            if part == "-p" and i + 1 < len(parts):
                proto = parts[i + 1]
            elif part == "--dport" and i + 1 < len(parts):
                port = parts[i + 1].replace(":", "-")
            elif part == "-s" and i + 1 < len(parts):
                source = parts[i + 1]
            elif part == "-j" and i + 1 < len(parts):
                action = {"ACCEPT": "allow", "DROP": "deny",
                          "REJECT": "deny"}.get(parts[i + 1], "")
        if port and action:
            rules.append(_rule(action, proto, port, source))
    return policy, rules


# Reading a host
# ==============

def read_users(host, target, with_shadow=True):
    """The users of the host, each with the state of its password (from
    the helper; "unknown" without it) and its groups."""
    users = parse_passwd(host.run("passwd"))
    groups = parse_group(host.run("group"))
    shadow = {}
    problem = None
    if with_shadow:
        try:
            shadow = parse_shadow(privileged.call(host, target,
                                                  "shadow-summary"))
        except privileged.HelperError as exc:
            problem = str(exc)
    by_gid = {g["gid"]: g["name"] for g in groups}
    for user in users:
        names = [by_gid.get(user["gid"], str(user["gid"]))]
        names += [g["name"] for g in groups if user["name"] in g["members"]
                  and g["name"] not in names]
        user["groups"] = names
        user["admin"] = any(name in ADMIN_GROUPS for name in names) or \
            user["uid"] == 0
        state = shadow.get(user["name"], {})
        user["password"] = state.get("password", "unknown")
        user["changed_days"] = state.get("changed_days")
        user["max_days"] = state.get("max_days")
        user["expires_days"] = state.get("expires_days")
    return users, problem


def read_groups(host, target):
    return parse_group(host.run("group"))


def read_packages(host, target):
    return parse_packages(privileged.call(host, target, "packages",
                                          timeout=300))


def read_services(host, target):
    return parse_services(privileged.call(host, target, "services"))


def read_firewall(host, target):
    return parse_firewall(privileged.call(host, target, "firewall"))


def read_keys(host, target, user):
    """The authorized keys of `user`: dicts of line, fingerprint, type
    and comment."""
    keys = []
    for line in privileged.call(host, target, "keys-list", user).splitlines():
        parts = line.split("\t", 2)
        if len(parts) < 3:
            continue
        fields = parts[2].split()
        kind = next((f for f in fields if f.startswith(("ssh-", "ecdsa-",
                                                        "sk-"))), "")
        comment = ""
        if kind and fields.index(kind) + 2 < len(fields):
            comment = " ".join(fields[fields.index(kind) + 2:])
        keys.append({"line": int(parts[0]), "fingerprint": parts[1],
                     "type": kind, "comment": comment})
    return keys
