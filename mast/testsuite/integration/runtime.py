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
