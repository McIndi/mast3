# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Prepare a MAST_HOME for pytest runs from a source checkout.

MAST reads MAST_HOME when `mast.config` is imported, and it runs with
its home as the current directory. An installed MAST sets both in its
launchers. For pytest, this file makes a private home with `mast setup
install` (`mast.setup.install`: the files of core and of each installed
plugin) and enters it before any test module is imported. It keeps test
runs from writing into the repository.

A MAST_HOME that is already set (after `source set-env`, for example)
is replaced as well: the tests submit jobs, register appliances and
write to the database, and in a home that is in use they would reach
its appliances through its workers. `mast selftest` runs the same tests
in a copy of its home for the same reason.
"""
import atexit
import os
import shutil
import tempfile

pytest_plugins = ("mast.testsuite.tiers",)

_HERE = os.path.dirname(os.path.abspath(__file__))

# The tests of core use the conformance plugin of their own
# (mast.testsuite.conformance), and not a real plugin, so that they run
# with no plugin installed. The processes that they start see it too.
os.environ["MAST_TEST_CONFORMANCE"] = "1"

# The integration tests can run the launchers of a home (see
# test_cli_container.py). A relative path is relative to where pytest
# was started, not to the test home below.
if os.environ.get("MAST_TEST_HOME"):
    os.environ["MAST_TEST_HOME"] = os.path.abspath(os.environ["MAST_TEST_HOME"])

_tmp = tempfile.mkdtemp(prefix="mast-test-home-")
_home = os.path.join(_tmp, "mast_home")
# mast.setup reads no home: it can make one before mast.config is imported
from mast import setup  # noqa: E402
setup.install(_home, record=False)
for _name in ("etc/local", "tmp", "var/log"):
    os.makedirs(os.path.join(_home, *_name.split("/")), exist_ok=True)
# MAST reads its home from MAST_HOME when mast.config is imported, below
os.environ["MAST_HOME"] = _home
# mast.testing (the harness of the plugins) uses this home, and makes
# none of its own
os.environ["MAST_TESTING_HOME"] = _home
atexit.register(shutil.rmtree, _tmp, ignore_errors=True)


_ALLOWED_INTEGRATION_SKIPS = {
    ("plugins/mast-datapower/mast_datapower/tests/integration/"
     "test_cli_container.py::TestSystemCLI::"
     "test_commands_run_through_the_launchers"): "MAST_TEST_HOME is not set",
}


class StrictIntegrationSkips:
    def __init__(self):
        self.unexpected = set()

    def pytest_runtest_logreport(self, report):
        if report.skipped:
            self.record_skip(report)

    def pytest_collectreport(self, report):
        if report.skipped:
            self.record_skip(report)

    def record_skip(self, report):
        detail = report.longrepr
        if isinstance(detail, tuple):
            reason = detail[2].removeprefix("Skipped: ")
        else:
            reason = str(detail)
        if _ALLOWED_INTEGRATION_SKIPS.get(report.nodeid) != reason:
            self.unexpected.add((report.nodeid, reason))

    def pytest_sessionfinish(self, session, exitstatus):
        from pytest import ExitCode
        if self.unexpected and exitstatus == ExitCode.OK:
            session.exitstatus = ExitCode.TESTS_FAILED

    def pytest_terminal_summary(self, terminalreporter):
        if self.unexpected:
            terminalreporter.write_sep("=", "Unexpected strict integration skips")
            for nodeid, reason in sorted(self.unexpected):
                terminalreporter.write_line("{}: {}".format(nodeid, reason))


def pytest_configure(config):
    """MAST runs with its home as the current directory, as the launchers
    do. pytest finds its testpaths (pyproject.toml) from the current
    directory first, so the home is entered only now, before any test
    module is imported."""
    from mast import home
    from mast.testsuite.integration.runtime import strict_integration

    home.enter(_home)
    if strict_integration():
        config.pluginmanager.register(StrictIntegrationSkips())

# The tests act for their own users, never for the token of the person
# who runs them (mast login, mast --as, MAST_TOKEN): see
# mast.auth.identity
os.environ["XDG_CONFIG_HOME"] = os.environ["APPDATA"] = os.path.join(
    _tmp, "config")
os.environ.pop("MAST_TOKEN", None)
os.environ.pop("MAST_TOKEN_FILE", None)

# The unit tests call the commands of core without a token: they act as
# MAST itself. The tests of identities and enforcement set it back.
from mast.auth import identity  # noqa: E402
from mast.jobs.auth import SYSTEM  # noqa: E402
identity.WITHOUT_TOKEN = SYSTEM
