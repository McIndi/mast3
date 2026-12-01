# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The Alembic environment of the tables of core (see mast.jobs.schemas).
To make a migration after a change to the models of core, add a file to
`versions` whose `down_revision` is the newest revision, and raise
`mast.jobs.schemas.CORE_HEAD`.
"""
from alembic import context


# Alembic executes this file to run the migrations. Anything else that
# imports it (a tool that walks the packages) must find nothing to do.
try:
    context.config
except (AttributeError, NameError):
    pass
else:
    from mast.jobs import schemas
    schemas.run_env(schemas.CORE)
