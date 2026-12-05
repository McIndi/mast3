# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The Alembic environment of the tables of the Linux plugin (see
mast.jobs.schemas). To make a migration after a change to its models,
add a file to `versions` whose `down_revision` is the newest revision,
and raise `head` in the manifest (mast_linux.plugin).
"""
from alembic import context

import mast_linux.models  # noqa: F401


try:
    context.config
except (AttributeError, NameError):
    pass
else:
    from mast.jobs import schemas
    schemas.run_env("linux")
