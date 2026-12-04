# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.crypto.ports`

The TLS ports of an appliance for `mast crypto probe`
(`mast.plugins.Collector.ports` of the collector `datapower.config`):
the listeners of a snapshot that use a server-side TLS profile, the
management services (they have no profile of their own), and the
WebGUI. The XML management port is an endpoint of the kind, which core
adds.

Behind NAT or a port mapping, the registry has the ports that MAST
reaches; the configuration has those of the appliance itself. For the
XML management and the WebGUI, the port of the registry is used if it
has one.
"""
from sqlalchemy import select

from mast.crypto.models import CryptoAsset, CryptoEndpoint, CryptoRelation

from .inventory import MGMT_CLASSES

__all__ = ["ports"]

_SERVER_SIDE = ("SSLServerProfile", "SSLSNIServerProfile", "SSLProxyProfile")
# The management services whose port the registry has
_MAPPED = {"MgmtInterface": "soma_port", "WebGUI": "web_port"}


def ports(appliance, snapshot_id):
    """
    _function_: `mast_datapower.crypto.ports.ports(appliance,
    snapshot_id)`

    The ports to probe of the registered appliance `appliance` (a
    `mast.registry.Target`) from the snapshot `snapshot_id` (None if it
    has none yet), as `[(host, port, what)]` (see
    `mast.crypto.probe.targets_of`).
    """
    found = {}
    if snapshot_id is not None:
        _listeners(appliance, snapshot_id, found)
    found.setdefault((appliance.address, appliance.attr("web_port", 9090)),
                     {"kind": "management", "name": "WebGUI"})
    return [(host, port, what) for (host, port), what in found.items()]


def _listeners(appliance, snapshot_id, found):
    from mast.crypto.listening import network_of, verdict
    from mast.crypto.probe import host_of
    from mast.jobs import db
    network = network_of(appliance.id)
    with db.session(write=False) as session:
        assets = {a.id: a for a in session.scalars(select(CryptoAsset).where(
            CryptoAsset.snapshot_id == snapshot_id))}
        endpoints = {e.asset_id: e for e in session.scalars(
            select(CryptoEndpoint).where(
                CryptoEndpoint.snapshot_id == snapshot_id))}
        # The listeners that use a server-side TLS profile
        tls = set()
        for relation in session.scalars(select(CryptoRelation).where(
                CryptoRelation.snapshot_id == snapshot_id)):
            to = assets.get(relation.target_id)
            if to is not None and to.native_class in _SERVER_SIDE:
                tls.add(relation.source_id)
        for asset in sorted(assets.values(), key=lambda a: a.id):
            endpoint = endpoints.get(asset.id)
            if endpoint is None or endpoint.port is None or \
                    asset.state == "disabled":
                continue
            # A handler that is down listens on nothing: a peer cannot
            # reach it, and the probe would only wait on it
            if verdict(asset.state, asset.state_reason, endpoint.address,
                       endpoint.port, network)[0] is False:
                continue
            if asset.id not in tls and asset.native_class not in MGMT_CLASSES:
                continue
            host = host_of(endpoint.address, appliance.address)
            port = endpoint.port
            mapped = _MAPPED.get(asset.native_class)
            if mapped and appliance.attributes.get(mapped):
                host, port = appliance.address, appliance.attributes[mapped]
            found.setdefault((host, port), {
                "kind": "listener", "domain": asset.scope,
                "class": asset.native_class, "name": asset.name})
