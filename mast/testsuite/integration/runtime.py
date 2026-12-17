# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Set up optional infrastructure for integration tests.

`MAST_TEST_STRICT_INTEGRATION=1` requires the infrastructure. The
container tests use podman or docker, or the runtime named by
`MAST_TEST_CONTAINER_RUNTIME`.
"""
import os
import shutil
import unittest

__all__ = [
    "ContainerUnavailable", "find_runtime", "integration_unavailable",
    "strict_integration",
]


class ContainerUnavailable(Exception):
    """The integration tests cannot start a container."""


def strict_integration():
    """_function_: `mast.testsuite.integration.runtime.strict_integration()`

    Return whether the integration tests require their infrastructure.
    """
    return os.environ.get("MAST_TEST_STRICT_INTEGRATION") == "1"


def integration_unavailable(reason):
    """_function_: `mast.testsuite.integration.runtime.integration_unavailable(reason)`

    Fail if the infrastructure is required. Otherwise, skip the test.
    """
    if strict_integration():
        raise AssertionError(str(reason))
    raise unittest.SkipTest(str(reason))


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
