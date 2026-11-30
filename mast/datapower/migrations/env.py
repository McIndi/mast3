# -*- coding: utf-8 -*-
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
The Alembic environment of the tables of the DataPower plugin (see
mast.jobs.schemas). To make a migration after a change to its models,
add a file to `versions` whose `down_revision` is the newest revision,
and raise `head` in the manifest (mast.datapower.plugin).
"""
from alembic import context

# The models of the plugin, so that autogenerate sees its tables
import mast.datapower.status.models  # noqa: F401
import mast.datapower.crypto.models  # noqa: F401


# Alembic executes this file to run the migrations. Anything else that
# imports it (a tool that walks the packages) must find nothing to do.
try:
    context.config
except (AttributeError, NameError):
    pass
else:
    from mast.jobs import schemas
    schemas.run_env("datapower")
