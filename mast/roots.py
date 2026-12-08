# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.roots`

The roots of the `mast` command that core owns. A plugin cannot use
one of these names as its provider.

A root is one of two kinds:

* a `Cli` root (`mast targets add ...`): its commands belong to the
  provider `core`, and each one has a canonical name (`core.add-target`).
* a program root (`mast web`): it starts a part of MAST, and has no
  commands of its own.

Nothing here is imported until it is used, so `mast --help` and the
check of a plugin's name stay fast.
"""
from dataclasses import dataclass, field

__all__ = ["Root", "ROOTS", "RESERVED", "CORE", "load"]

# The provider of the commands of core
CORE = "core"


@dataclass(frozen=True)
class Root(object):
    """
    _class_: `mast.roots.Root(target, summary, program=False, local={})`

    * `target`: `module:attribute`. For a `Cli` root, the attribute is
    the `mast.cli.Cli`. For a program, it is a function that takes the
    list of arguments after the root.
    * `summary`: One line for `mast --help`.
    * `program`: True for a program root.
    * `local`: The commands of a `Cli` root that run with no MAST home
    and no identity, as programs: `{"check": "module:function"}`. The
    tools to write a plugin run in the CI of a plugin, which has no
    home (`mast plugins check`).
    """
    target: str
    summary: str
    program: bool = False
    local: dict = field(default_factory=dict)


ROOTS = {
    "crypto": Root(
        "mast.crypto.commands:cli",
        "The crypto inventory: collect, assess, export, probe."),
    "monitoring": Root(
        "mast.status.commands:monitoring",
        "How each fleet is polled for its status."),
    "status": Root(
        "mast.status.commands:cli",
        "The status of the targets: poll it, read it, its history."),
    "targets": Root(
        "mast.registry.cli:targets",
        "The registered targets, and their TLS and SSH pins."),
    "fleets": Root(
        "mast.registry.cli:fleets",
        "Named groups of targets."),
    "credentials": Root(
        "mast.credentials.cli:cli",
        "The stored credentials."),
    "jobs": Root(
        "mast.jobs.cli:jobs_cli",
        "The job queue and its workers."),
    "schedules": Root(
        "mast.jobs.cli:schedules_cli",
        "Jobs that run at set times."),
    "users": Root(
        "mast.auth.cli:cli",
        "The users of MAST."),
    "sso": Root(
        "mast.auth.sso_cli:cli",
        "Single sign-on: log in to the web UI with an identity provider."),
    "permissions": Root(
        "mast.permissions.cli:permissions_cli",
        "Permission sets: rules over the paths of commands and resources."),
    "groups": Root(
        "mast.permissions.cli:groups_cli",
        "Groups of users, and their permission sets."),
    "audit": Root(
        "mast.audit.cli:cli",
        "The audit trail: who changed what, from where. Read, export, "
        "verify."),
    "config": Root(
        "mast.config.cli:cli",
        "The configuration: etc/default, etc/local and the database."),
    "remote": Root(
        "mast.remote:program",
        "Run a command on a MAST server, from a pipeline (needs no home).",
        program=True),
    "support": Root(
        "mast.support.cli:program",
        "Make a support bundle: versions, configuration, health and logs.",
        program=True),
    "plugins": Root(
        "mast.plugins_cli:cli",
        "The installed plugins; make, check and package one (no home).",
        local={"new": "mast.plugin_dev:new_program",
               "check": "mast.plugin_dev:check_program",
               "package": "mast.plugin_package:package_program"}),
    "setup": Root(
        "mast.setup.cli:main",
        "Make a MAST home, or bring one up to date (needs no home).",
        program=True),
    "login": Root(
        "mast.auth.session:login",
        "Log in on the command line, as a user of MAST.", program=True),
    "logout": Root(
        "mast.auth.session:logout",
        "Log out on the command line.", program=True),
    "whoami": Root(
        "mast.auth.session:whoami",
        "Show who the command line acts for.", program=True),
    "web": Root(
        "mast.web.server:program",
        "Start the web server.", program=True),
    "worker": Root(
        "mast.jobs.worker:program",
        "Start a worker of the job queue.", program=True),
    "daemon": Root(
        "mast._daemon:program",
        "Start, stop or install mastd (web, workers and crontab).",
        program=True),
    "version": Root(
        "mast._version:program",
        "Show the version of MAST and of each plugin.", program=True),
    "selftest": Root(
        "mast.testsuite:program",
        "Run the tests of this installation.", program=True),
}

# Names that no plugin may take as its provider: the roots, the
# provider of core, and the roots that later releases of core use
RESERVED = frozenset(ROOTS) | {CORE, "setup",
                               "mast", "help"}


def load(target):
    """
    _function_: `mast.roots.load(target)`

    Import `module:attribute` and return the attribute.
    """
    import importlib
    module, _, attribute = target.partition(":")
    value = importlib.import_module(module)
    for part in attribute.split("."):
        value = getattr(value, part)
    return value
