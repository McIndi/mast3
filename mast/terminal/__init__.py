# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.terminal`

The Terminal page of the web UI: an SSH shell on several targets at
once, one line to all of them, their answers side by side.

Core has the page (`page`), the sessions (`sessions`: each session is a
job, passwords are kept out of it) and the base of a shell (`shell`).
A plugin gives the shell of each of its kinds of target
(`mast.plugins.Kind.terminal`): how it logs in, and how it knows that
an answer is complete.
"""
