# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.listening`

Whether a listener of the crypto inventory really listens. A listener is
in the configuration of a target, but it may not be in effect: a
DataPower handler that is down ("Cannot install without a service") has
a port in its configuration and listens on nothing. A finding on its TLS
profile is then about a port that no peer can reach, and the probe
would only time out on it.

`verdict` decides, in this order:

1. The state of the listener in its snapshot: `up` listens (the target,
   or a handshake, said that it runs); `down` and `disabled` do not.
2. When its state is not known, the network of the target
   (`mast.status.network`, from its status polls): it listens when a
   TCP socket listens on its port, on its address or on every address.
3. Otherwise nobody knows (None).
"""
__all__ = ["verdict", "network_of", "networks_of", "listens_on"]

_ANY = ("", "0.0.0.0", "::", "*", None)


def listens_on(address, port, network):
    """
    _function_: `mast.crypto.listening.listens_on(address, port,
    network)`

    True when `network` (the shape of `mast.status.network`) has a TCP
    socket that listens on `port` at `address` (or on every address);
    False when it has none; None when the network is not known (none, or
    it could not be read).
    """
    if not network or network.get("error") or port is None:
        return None
    for item in network.get("listening") or []:
        if item.get("protocol", "tcp") != "tcp" or item.get("port") != port:
            continue
        if address in _ANY or item.get("address") in _ANY or \
                item.get("address") == address:
            return True
    return False


def verdict(state, state_reason=None, address=None, port=None,
            network=None):
    """
    _function_: `mast.crypto.listening.verdict(state, state_reason=None,
    address=None, port=None, network=None)`

    `(listening, why)` for a listener with the `state` (and its reason)
    of its snapshot and its endpoint (`address`, `port`), given the
    `network` of its target or None: `listening` is True, False or None
    (not known), `why` says it in words.
    """
    if state == "up":
        return True, "up"
    if state == "disabled":
        return False, "disabled" + (
            ": " + state_reason if state_reason else "")
    if state == "down":
        return False, "down" + (": " + state_reason if state_reason else "")
    found = listens_on(address, port, network)
    if found is None:
        return None, "not known"
    when = network.get("read_at") or ""
    if found:
        return True, "port {} listens (network read {})".format(port, when)
    return False, "nothing listens on port {} (network read {})".format(
        port, when)


def networks_of(target_ids):
    """
    _function_: `mast.crypto.listening.networks_of(target_ids)`

    `{target id: network}` from the latest status of each target, for
    those whose monitor read one.
    """
    from sqlalchemy import select
    from mast.jobs import db
    from mast.status.models import MonitorLatest
    ids = [i for i in set(target_ids) if i is not None]
    if not ids:
        return {}
    found = {}
    with db.session(write=False) as session:
        for row in session.scalars(select(MonitorLatest).where(
                MonitorLatest.target_id.in_(ids))):
            network = (row.detail or {}).get("network") \
                if isinstance(row.detail, dict) else None
            if isinstance(network, dict):
                found[row.target_id] = network
    return found


def network_of(target_id):
    """
    _function_: `mast.crypto.listening.network_of(target_id)`

    The network of the latest status of a target, or None.
    """
    return networks_of([target_id]).get(target_id)
