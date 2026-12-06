# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.status.monitor`

The status of an appliance for the status monitoring of core
(`mast.plugins.Monitor`, see `mast.status`): it asks SOMA for its CPU,
memory, load, file systems, domains and the objects that are down, with
`mast_datapower.status.collector.poll`. Its metrics are in the manifest
(`mast_datapower.plugin.MONITOR`). What it reads is shown by the views
of the plugin (`mast_datapower.views`).
"""
import contextvars

__all__ = ["read", "REQUEST_DELAY", "OBJECT_STATUS_MINUTES",
           "CHECK_HOSTNAME"]

# The seconds between two requests to one appliance
REQUEST_DELAY = 0.1
# How often, in minutes, the domains other than default are asked for
# their objects; default is asked each time
OBJECT_STATUS_MINUTES = 15

# The values of a poll that are metrics, and those that are facts
METRICS = ("cpu_1m", "mem_used_pct", "load_pct", "fs_free_temporary_mb",
           "fs_used_temporary_pct", "domains_down", "objects_down")
FACTS = ("firmware", "delivery", "model", "serial", "uptime_seconds",
         "appliance_time")


def reading_of(values):
    """The `mast.status.Reading` of the values of `collector.poll`."""
    from mast.status import Reading
    total = values.get("fs_total_temporary_mb")
    free = values.get("fs_free_temporary_mb")
    values = dict(values)
    values["fs_used_temporary_pct"] = None if not total or free is None \
        else 100.0 - 100.0 * free / total
    detail = values.pop("detail", None) or {}
    if detail.get("statistics") == "disabled" and values.get("cpu_1m") is None:
        detail = dict(detail, unmeasured={
            "cpu_1m": "not measured: Statistics is disabled (Enable "
                      "statistics, on the IBM DataPower view)"})
    return Reading(values={k: values.get(k) for k in METRICS},
                   facts={k: values.get(k) for k in FACTS},
                   detail=detail)


# False while datapower.collect-status runs with --no-check-hostname:
# the reads of that poll do not check the certificates (its validator
# refuses the option with a stored credential)
CHECK_HOSTNAME = contextvars.ContextVar("mast_datapower_status_check_hostname",
                                        default=True)


def read(target, login, timeout, previous):
    """
    _function_: `mast_datapower.status.monitor.read(target, login,
    timeout, previous)`

    Read the status of the appliance `target` (a `mast.registry.Target`)
    with `login` (a `mast.status.Login`, a password), all its requests
    within `timeout` seconds, and return a `mast.status.Reading`. Each
    request gets what is left of the time. `previous` is the detail of
    the last poll. Raises what the appliance raises, or `TimeoutError`
    when the time is up.
    """
    import math
    import time
    from mast_datapower.datapower import DataPower
    from mast_datapower.status.collector import poll
    if login.password is None:
        raise ValueError("DataPower needs a user name and a password.")
    appliance = DataPower(target.name,
                          "{}:{}".format(login.username, login.password),
                          check_hostname=CHECK_HOSTNAME.get())
    deadline = time.monotonic() + timeout
    send = appliance.request.send

    def within(*args, **kwargs):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("no status in {} seconds".format(timeout))
        appliance.request.set_timeout(max(1, min(timeout, math.ceil(left))))
        return send(*args, **kwargs)

    appliance.request.send = within
    return reading_of(poll(appliance, previous=previous,
                           delay=REQUEST_DELAY,
                           object_status_minutes=OBJECT_STATUS_MINUTES))
