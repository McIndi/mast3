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
_module_: `mast_linux`

The Linux reference plugin of MAST 4.0 (step 10 of
docs/design/mast-4.0.md): the status of Linux hosts and the test of a
credential, over SSH, with fixed operations only. A command never runs
a command line that a user gives, and never uses sudo.

* `mast linux get-status`: the identity of the OS (`/etc/os-release`,
read as data), the kernel, the uptime, the load averages and the memory.
* `mast linux check-credentials`: whether a credential logs in; `mast
credentials test` runs it for a stored credential on a Linux host.

A host takes a password or an SSH key (`Kind.credential_types`). A
stored key reaches the command only in memory (`mast.cli.results
.current_identity`), never in the parameters of its job. The host key
is checked as core says (`mast.trust`): with a stored credential, only
a pinned one.

The crypto collector (`mast linux collect-crypto`) comes with the
collector interface of step 8.
"""
