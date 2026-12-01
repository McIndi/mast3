# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The Alembic environment of the tables of the DataPower plugin (see
mast.jobs.schemas). To make a migration after a change to its models,
add a file to `versions` whose `down_revision` is the newest revision,
and raise `head` in the manifest (mast_datapower.plugin).
"""
from alembic import context

# The models of the plugin, so that autogenerate sees its tables
import mast_datapower.status.models  # noqa: F401
import mast_datapower.crypto.models  # noqa: F401


# Alembic executes this file to run the migrations. Anything else that
# imports it (a tool that walks the packages) must find nothing to do.
try:
    context.config
except (AttributeError, NameError):
    pass
else:
    from mast.jobs import schemas
    schemas.run_env("datapower")
