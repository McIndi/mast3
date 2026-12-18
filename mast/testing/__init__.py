# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.testing`

The test harness of a plugin (B1 of docs/design/mast-4.1.md). It is part
of the public surface of MAST: a plugin made for 4.0 keeps its tests
working on every 4.x release.

    :::python
    from mast.testing import PluginCase

    class TestWidgets(PluginCase):
        def test_a_reader_lists_and_cannot_reset(self):
            self.register_target("w1", "widget", "192.0.2.10")
            reader = self.as_user("rita", roles=["viewer"],
                                  providers=["acme"])
            result, job = self.run_command("acme.list-ports", user=reader,
                                           appliances=["w1"])
            self.assertEqual(job.status, "succeeded")
            with self.assertRaises(self.Forbidden):
                self.run_command("acme.reset", user=reader,
                                 appliances=["w1"])
            self.assert_audited("core.job.submit")

* `PluginCase`: a `unittest.TestCase` with a database of its own for
each test (SQLite, in a temporary folder), with the tables of core and
of every installed plugin at their newest revision.
* `PostgresMixin`: the same on PostgreSQL, at the URL in
`MAST_TEST_JOBS_DB_URL` (its tables are dropped first). The test is
skipped if it is not set: `class TestPg(PostgresMixin, TestWidgets)`.
* `register_target`, `register_fleet`, `as_user`, `run_command`,
`assert_audited`: methods of `PluginCase`.
* `check_fixtures(folder)`: the fixtures of the tests hold no password,
key or token.
* `ssh_key()`: a new SSH private key.

Each test has its own database, its own folder (`self.tmp`) and its own
key for the stored credentials.

**The MAST home.** MAST reads its home when `mast.config` is imported.
If nothing imported it yet, importing `mast.testing` makes a private
home in a temporary folder (`mast setup install`, with the files of
core and of each installed plugin), and enters it. Import it first, in
the `conftest.py` of the plugin (`mast plugins new` writes one). The
tests never write to a home that is in use.
"""
import atexit
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest


def _private_home():
    """Make and enter a private MAST home, unless MAST already has its
    home (in the tests of core, or `mast selftest`)."""
    if "mast.config" in sys.modules or os.environ.get("MAST_TESTING_HOME") \
            or os.environ.get("MAST_SELFTEST_ISOLATED"):
        return
    folder = tempfile.mkdtemp(prefix="mast-testing-")
    home = os.path.join(folder, "mast_home")
    from mast import setup
    setup.install(home, record=False)
    for name in ("etc/local", "tmp", "var/log"):
        os.makedirs(os.path.join(home, *name.split("/")), exist_ok=True)
    os.environ["MAST_HOME"] = os.environ["MAST_TESTING_HOME"] = home
    # The tests act for their own users, never for the token of the
    # person who runs them
    os.environ["XDG_CONFIG_HOME"] = os.environ["APPDATA"] = os.path.join(
        folder, "config")
    os.environ.pop("MAST_TOKEN", None)
    os.environ.pop("MAST_TOKEN_FILE", None)
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    from mast import home as _home
    # Enter it, but stay in the current folder: pytest finds the tests
    # of `testpaths` and the tests open their files from there
    here = os.getcwd()
    _home.enter(home)
    os.chdir(here)


_private_home()

from unittest import mock  # noqa: E402

from mast import audit, registry  # noqa: E402
from mast.jobs import db, queue, runner  # noqa: E402
from mast.jobs.auth import (  # noqa: E402
    SYSTEM, Denied, Forbidden, Principal)

__all__ = ["PluginCase", "PostgresMixin", "check_fixtures", "ssh_key",
           "Forbidden", "Denied", "Principal", "SYSTEM"]

POSTGRES_URL_VARIABLE = "MAST_TEST_JOBS_DB_URL"


def check_fixtures(folder, allowed=()):
    """
    _function_: `mast.testing.check_fixtures(folder, allowed=())`

    Raise `AssertionError` if a file of `folder` (and its folders), but
    Python, holds what looks like a real password, private key or
    token. `allowed` are values that are known to be fake. Fixtures
    copied from a real system are the usual way that a secret leaks
    into a repository.
    """
    from mast.testsuite import fixtures
    found = fixtures.scan(folder, allowed)
    if found:
        raise AssertionError(
            "The fixtures hold what looks like a secret: {}. Replace it "
            "with a fake value, or allow a known fake one.".format(
                "; ".join("{}:{}: {} ({})".format(f.path, f.line, f.what,
                                                  f.value[:20])
                          for f in found[:10])))


def ssh_key(passphrase=None):
    """
    _function_: `mast.testing.ssh_key(passphrase=None)`

    A new Ed25519 private key, as the text of an OpenSSH key file, for a
    stored credential of the type `ssh-key` or an SSH server of a test.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    encryption = serialization.BestAvailableEncryption(
        passphrase.encode()) if passphrase else serialization.NoEncryption()
    return ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        encryption).decode()


class PluginCase(unittest.TestCase):
    """
    _class_: `mast.testing.PluginCase`

    A test case with a database of its own for each test, and a
    temporary folder (`self.tmp`). The first use of the database (any
    function of MAST that needs it) makes the tables of core and of the
    installed plugins at their head; a test of a migration can make
    older tables first, at `self.url`.
    """

    Forbidden = Forbidden

    def make_url(self):
        """The URL of the database of a test."""
        return "sqlite:///" + os.path.join(
            tempfile.mkdtemp(dir=self.tmp), "jobs.db")

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp(prefix="mast-testing-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.url = self.make_url()
        db.configure(self.url)
        self.addCleanup(db.configure, None)
        self._cheap = False
        # The stored credentials of a test are encrypted with a key of
        # its own
        self.credentials_key_file = os.path.join(self.tmp,
                                                 "credentials.key")
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=self.credentials_key_file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _cheap_hashes(self):
        """Hash passwords cheaply: a test adds many users."""
        if self._cheap:
            return
        self._cheap = True
        from mast.auth import passwords, users
        for name, value in (("N", 2 ** 10), ("R", 8), ("P", 1)):
            patcher = mock.patch.object(passwords, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(users, "_dummy_hash", None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def register_target(self, name, kind, address=None, **attributes):
        """
        _method_: `mast.testing.PluginCase.register_target(self, name,
        kind, address=None, **attributes)`

        Register a target of `kind` (with the values of its attributes),
        unless there is one of that name, and return its
        `mast.registry.Target`. The address is one that is reserved for
        documentation (192.0.2.1 unless given), so that nothing reaches a
        real host.
        """
        found = registry.by_name(name)
        if found is not None:
            return found
        return registry.add(name, kind, address or "192.0.2.1",
                            attributes=attributes or None)

    def register_fleet(self, name, kind, members=(), production=False):
        """
        _method_: `mast.testing.PluginCase.register_fleet(self, name,
        kind, members=(), production=False)`

        Register a fleet of `kind` with these members, and return its
        `mast.registry.Fleet`.
        """
        return registry.fleet_add(name, kind, members=list(members),
                                  production=production)

    def as_user(self, name, groups=(), roles=(), providers=None,
                scope=None):
        """
        _method_: `mast.testing.PluginCase.as_user(self, name, groups=(),
        roles=(), providers=None, scope=None)`

        Add the user `name` (if it is not there) in `groups`, and with
        the `roles` of MAST (`viewer`, `operator`, `privileged`,
        `auditor`, `admin`), and return its `Principal`, for
        `run_command`. `providers` (a list of the names of plugins, `[]`
        for core alone; the default is every plugin) and `scope`
        (`{"fleets": [...]}` or `{"targets": [...]}`; the default is
        every target) are what the user has of the roles `viewer`,
        `operator` and `privileged`: `as_user("rita", roles=["operator"],
        providers=["acme"])` may run the commands of acme that change
        its targets, and read.
        """
        import secrets
        from mast import permissions
        from mast.auth import users
        self._cheap_hashes()
        permissions.sync_roles()
        for role in roles:
            groups = list(groups) + [self._role_group(
                role, providers, scope)]
        try:
            users.get(name)
        except users.UserNotFound:
            users.add(name, secrets.token_urlsafe(24), list(groups),
                      temporary=False)
        return Principal(users.normalize(name))

    def _role_group(self, role, providers, scope):
        """The group that has `role` for these plugins and this scope,
        made when it is first needed."""
        from mast import permissions
        from mast.permissions import roles
        if role not in roles.GROUPS.values():
            raise ValueError("{!r} is not a role of MAST: {}".format(
                role, ", ".join(roles.GROUPS.values())))
        full = roles.PREFIX + role
        if providers is None and scope is None:
            return role
        # A name from the providers and the scope would be too long, or
        # not lower case, or the same for two lists: a short hash of
        # them is none of these
        key = json.dumps(
            [None if providers is None else sorted(providers),
             scope and {k: sorted(v) for k, v in scope.items()}],
            sort_keys=True, default=lambda v: sorted(v) if isinstance(
                v, (set, frozenset)) else str(v))
        name = "{}-{}".format(
            role, hashlib.sha256(key.encode()).hexdigest()[:12])
        try:
            permissions.get_group(name)
        except permissions.UnknownName:
            permissions.add_group(name, "{} for a test: {}".format(role, key))
            permissions.grant(name, full, scope=scope, providers=providers)
        return name

    def run_command(self, command, user=None, **params):
        """
        _method_: `mast.testing.PluginCase.run_command(self, command,
        user=None, **params)`

        Run the command `command` (`acme.list-ports`) as a job, as a
        worker runs it: the permissions of `user` (a `Principal` from
        `as_user`, or MAST itself), the stored credential, the worker and
        the result. Return `(result, job)`: the `ResultInfo` (`text`,
        `data`...) and the `JobInfo` (`status`, `error`...). Raises
        `Forbidden` if the user may not run it.
        """
        who = user if user is not None else SYSTEM
        if isinstance(who, str):
            who = Principal(who)
        job_id = queue.submit(command, params, principal=who)
        worker = runner.new_worker_id()
        for _ in range(1000):
            info = queue.get(job_id)
            if info.status not in ("queued", "running"):
                break
            if runner.run_next(worker) is None:
                break
        info = queue.get(job_id)
        return queue.result(job_id), info

    def assert_audited(self, action, object=None, outcome=None, **detail):
        """
        _method_: `mast.testing.PluginCase.assert_audited(self, action,
        object=None, outcome=None, **detail)`

        Fail unless the audit trail has an event of `action` (with this
        object, outcome and values of its detail, if given). Return the
        newest such `mast.audit.Event`.
        """
        for event in audit.find(action=action, object=object,
                                outcome=outcome, limit=1000):
            if all(event.detail.get(key) == value
                   for key, value in detail.items()):
                return event
        recent = ["{} {} {}".format(e.action, e.object, e.outcome)
                  for e in audit.find(limit=10)]
        raise AssertionError(
            "The audit trail has no event {} {}{}. The newest: {}".format(
                action, object or "", " " + outcome if outcome else "",
                "; ".join(recent) or "none"))


class PostgresMixin(object):
    """
    _class_: `mast.testing.PostgresMixin`

    Put it first: `class TestPg(PostgresMixin, TestWidgets)`. The tests
    run on the PostgreSQL database at `MAST_TEST_JOBS_DB_URL`, whose
    tables are dropped first, and are skipped if it is not set.
    """

    def make_url(self):
        url = os.environ.get(POSTGRES_URL_VARIABLE)
        if not url:
            self.skipTest("{} is not set".format(POSTGRES_URL_VARIABLE))
        _erase(url)
        return url


def _erase(url):
    """Drop every table of the database at `url`."""
    from sqlalchemy import MetaData
    db.configure(None)
    engine = db._create_engine(url)
    with engine.begin() as connection:
        found = MetaData()
        found.reflect(connection)
        found.drop_all(connection)
    engine.dispose()
