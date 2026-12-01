# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The container runtime of the integration tests (podman or docker,
`MAST_TEST_CONTAINER_RUNTIME`), for the containers of the plugins:
DataPower's (`mast_datapower.tests.integration.container`) and the
Linux host (`mast_linux.tests.integration.linux_container`).
"""
import os
import shutil

__all__ = ["ContainerUnavailable", "find_runtime"]


class ContainerUnavailable(Exception):
    """The integration tests cannot start a DataPower container."""


def find_runtime():
    """Return the path of the container runtime, or raise
    `ContainerUnavailable`."""
    names = [os.environ.get("MAST_TEST_CONTAINER_RUNTIME")]
    if not names[0]:
        names = ["podman", "docker"]
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    raise ContainerUnavailable(
        "No container runtime found (looked for {})".format(", ".join(names)))
