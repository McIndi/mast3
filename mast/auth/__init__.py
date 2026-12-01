# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.auth`

The local users of MAST, their passwords and tokens, and who the command
line acts for. What a user may do is in `mast.permissions`.

* `mast.auth.passwords`: Hash a password and check it (scrypt).
* `mast.auth.users`: Add, change and remove users and service accounts,
and check a login.
* `mast.auth.tokens`: The tokens of the command line and of the API.
* `mast.auth.identity`: Who the command line acts for.

The users are kept in the job database (the table `users`), so that
every process of a MAST home sees the same users. `mast users`
manages them on the command line.
"""
