# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.monitor`

The status of a Linux host for the status monitoring of core
(`mast.plugins.Monitor`, see `mast.status`): its load, its memory, its
swap and the free space of `/`, with its OS, its kernel and how long it
has run. It logs in over SSH and runs only the fixed operations of
`mast_linux.host` (`os-release`, `kernel`, `uptime`, `loadavg`,
`meminfo`, `nproc` and `df-root`), as `mast linux get-status` does. Its metrics are in the manifest
(`mast_linux.plugin.MONITOR`).
"""
__all__ = ["read"]


def _pct(part, whole):
    if not whole or part is None:
        return None
    return 100.0 * part / whole


def read(target, login, timeout, previous):
    """
    _function_: `mast_linux.monitor.read(target, login, timeout,
    previous)`

    Read the status of the host `target` (a `mast.registry.Target`) with
    `login` (a `mast.status.Login`), each operation within `timeout`
    seconds, and return a `mast.status.Reading`. Raises when the host
    cannot be reached or an operation fails.
    """
    from mast.status import Reading
    from mast_linux import host as hosts
    from mast_linux import status
    with hosts.connect(target, login.username, login.password,
                       login.identity) as host:
        host.timeout = min(host.timeout, timeout)
        release = status.os_release(host.run("os-release"))
        kernel = host.run("kernel").strip()
        up = status.uptime(host.run("uptime"))
        load = status.loadavg(host.run("loadavg")) or (None, None, None)
        meminfo = host.run("meminfo")
        total, available = status.meminfo(meminfo)
        swap_total, swap_free = status.swap(meminfo)
        cpus = status.nproc(host.run("nproc"))
        free = status.df_free_pct(host.run("df-root"))
    used = None if total is None or available is None else total - available
    swap_used = None if swap_total is None or swap_free is None \
        else swap_total - swap_free
    return Reading(
        values={
            "load_per_cpu": load[0] / cpus
            if load[0] is not None and cpus else None,
            "load_1m": load[0], "load_5m": load[1], "load_15m": load[2],
            "mem_used_pct": _pct(used, total),
            # No swap is not a problem
            "swap_used_pct": _pct(swap_used, swap_total) if swap_total
            else None,
            "root_free_pct": free},
        facts={"os": release.get("PRETTY_NAME") or release.get("NAME"),
               "kernel": kernel or None,
               "uptime_seconds": int(up) if up is not None else None,
               "cpus": cpus})
