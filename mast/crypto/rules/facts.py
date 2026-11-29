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
_module_: `mast.crypto.rules.facts`

`core.facts-missing`: what the rules could not judge. A fact that is not
known is never judged as bad; instead, this rule says once for each
asset which of its facts are missing, and why, of the facts that the
rules that are on need (`needs`). A fact that is
`not collected` on purpose (the contents of a key file of a Linux host,
which is not read) is left out: it shows only in the snapshot. Its
findings are `info`, which never counts against the posture.
"""
from . import Finding, rule, snapshot_rules

_WHY = {"unsupported": "the target does not give it",
        "unavailable": "it could not be read"}


@rule("core.facts-missing", "info", "Facts not known")
def facts_missing(view):
    """An asset some of whose facts could not be collected (unsupported
    or unavailable), so the rules could not judge them. Facts that are
    not collected on purpose are left out."""
    needed = set()
    for item in snapshot_rules(view.settings, view.kind):
        needed.update(item.needs)
    for asset in view.active():
        missing = {fact: why for fact, why in (asset.facts_missing or {})
                   .items() if why in _WHY and fact in needed}
        if not missing:
            continue
        yield Finding(
            asset=asset,
            message="Not known for {}: {}.".format(
                view.label(asset), "; ".join(
                    "{} ({})".format(fact.replace("_", " "), _WHY[why])
                    for fact, why in sorted(missing.items()))),
            remediation="Nothing to correct: the rules that need these facts "
                        "could not judge them. Read the target again if they "
                        "could not be read.")
