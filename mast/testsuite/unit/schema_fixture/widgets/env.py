# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The Alembic environment of the plugin widgets of the tests."""
from alembic import context

try:
    context.config
except (AttributeError, NameError):
    pass
else:
    from mast.jobs import schemas
    schemas.run_env("widgets")
