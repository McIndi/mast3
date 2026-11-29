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
_module_: `mast._daemon.eventlog`

The messages of the Windows service to the event log of Windows, which
help to see how far a start got. They are best effort: a message that
cannot be written goes to the log of mastd, and the service goes on.

Right after the service is installed, Windows can refuse the first
start the event source (`RegisterEventSource`: "Access is denied"). The
message of `MASTd.__init__` then failed before the service was made,
and that start failed with "Incorrect function".
"""
__all__ = ["note"]


def note(write, *args):
    """
    _function_: `mast._daemon.eventlog.note(write, *args)`

    Call `write(*args)` (`servicemanager.LogInfoMsg` or `LogMsg`). If it
    fails, log why to `mast.daemon` and return False; else True.
    """
    try:
        write(*args)
    except Exception as exc:
        # pywintypes.error, which needs pywin32 to name
        from mast.logging import make_logger
        make_logger("mast.daemon").warning(
            "Could not write to the event log of Windows: {}: {}".format(
                args[0] if args else "", exc))
        return False
    return True
