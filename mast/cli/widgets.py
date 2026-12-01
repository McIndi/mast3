# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.cli.widgets`

The widgets of core: the `widget` of a `mast.cli.Option` says how the
web UI shows it (`mast.web.widgets`); the command line ignores it. A
plugin may have widgets of its own (DataPower's, in
`mast_datapower.plugin_utils.params`).
"""

__all__ = ["APPLIANCES", "CREDENTIALS", "STORED_CREDENTIAL", "UPLOAD",
           "OUT_DIR", "OUT_FILE"]

# The targets and credentials that are selected at the top of the web
# GUI. The form does not ask for them again.
APPLIANCES = "appliances"
CREDENTIALS = "credentials"
# The name of a stored credential (see mast.credentials). The worker
# puts its user name and password in the credentials just before the
# command runs.
STORED_CREDENTIAL = "stored_credential"
# A file that the user uploads. The command receives the path of the
# uploaded file on the MAST host.
UPLOAD = "upload"
# A directory or file that the command writes. The web GUI chooses the
# path and gives the user a download link when the command finishes.
OUT_DIR = "out_dir"
OUT_FILE = "out_file"
