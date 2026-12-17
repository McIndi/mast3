# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Write the permission reference of MAST, or the permission matrix.

    python tools/permref.py > docs/permissions.md
    python tools/permref.py --matrix > mast/testsuite/data/permission_matrix.json

The reference is made from the home that MAST_HOME names (the sets and
the groups in its database), the commands of the installed plugins and
`mast.permissions.CORE_ACTIONS`. The matrix is made in a database of its
own, in a temporary folder, and never reads or writes a home: for each
profile it says which commands the profile may run (`x`) and change
(`w`), which actions of core it has and which pages it opens. The test
`test_mast_permission_matrix` compares it with the file in
`mast/testsuite/data`: when it fails, the permissions changed, and the
file is regenerated on purpose, with the change.
"""
import json
import os
import sys
import tempfile
from unittest import mock

PROVIDERS = ("core", "datapower", "linux")
# The pages of core and of the plugins that the matrix covers (the tests
# add others of their own)
PAGES = ("overview", "targets", "fleets", "crypto", "datapower",
         "linux-index", "jobs", "terminal", "admin")
# The roles of MAST, each as a group that has only it, for every plugin and
# every target
BUILT_IN = ("viewer", "operator", "privileged", "auditor", "admin")
# The one fake target of a decision, with no fleet
WHERE = (0, ())


def _first(text):
    text = (text or "").strip()
    line = text.split("\n\n")[0].replace("\n", " ").strip()
    return line.replace("|", "\\|")


def _command_path(command):
    return command.path


def _commands():
    from mast.jobs import registry
    return [command for provider in PROVIDERS
            for command in registry.commands(provider)]


def _where(command):
    """None for a command that acts on no target, else the fake target:
    a rule with no scope grants no target."""
    return WHERE if command.targets or command.needs else None


def _action_capability(doc):
    return "r" if "(r" in doc else "w" if "(w" in doc else "x"


def profiles():
    """The profiles of the matrix: name -> the groups of one user. Each
    is the role of that name (mast-NAME) given to a group of its own,
    with no scope and every plugin, since the groups that MAST makes
    have been given what they are given."""
    from mast import permissions
    found = {}
    for name in BUILT_IN:
        group = "matrix-" + name
        permissions.add_group(group, "The role mast-" + name)
        permissions.grant(group, "mast-" + name)
        found[name] = [group]
    return found


def matrix():
    """The matrix, as JSON types, made in a database of its own."""
    from mast import permissions
    from mast.auth import passwords, users
    from mast.jobs import auth, db
    from mast.web.page import load_pages
    folder = tempfile.mkdtemp(prefix="mast-matrix-")
    db.configure("sqlite:///" + os.path.join(folder, "jobs.db"))
    try:
        # The hash of a password is not what is measured here
        with mock.patch.object(passwords, "N", 2 ** 10), \
                mock.patch.object(passwords, "R", 8), \
                mock.patch.object(passwords, "P", 1):
            found = profiles()
            for name, groups in found.items():
                users.add("u-" + name, "Matrix-Password-2026x", groups,
                          temporary=False)
        commands = _commands()
        pages = load_pages()
        result = {}
        for name in found:
            user = "u-" + name
            rules = permissions.rules_of(user)
            entry = {"x": [], "w": []}
            for command in commands:
                for capability in ("x", "w"):
                    if permissions.decide_at(
                            user, capability, command.path, _where(command),
                            rules).allowed:
                        entry[capability].append(command.path)
            entry["actions"] = sorted(
                "{} {}".format(cap, "mast/core/" + action)
                for action, doc in permissions.CORE_ACTIONS.items()
                for cap in [_action_capability(doc)]
                if permissions.decide_at(user, cap, "mast/core/" + action,
                                         None, rules).allowed)
            entry["pages"] = sorted(
                page.name for page in pages
                if page.name in PAGES and page.visible_to(auth.Principal(user)))
            for key in ("x", "w"):
                entry[key].sort()
            result[name] = entry
        return {"commands": len(commands), "profiles": result}
    finally:
        db.configure(None)


def _sets_and_groups():
    from mast import permissions
    sets = [permissions.get_set(s.name) for s in permissions.list_sets()]
    return sets, permissions.list_groups()


def reference():
    """The reference, as markdown."""
    from mast import permissions as P
    from mast.jobs import registry
    sets, groups = _sets_and_groups()

    def grants(path, need):
        out = []
        for found in sets:
            caps, denied = set(), set()
            for rule in found.rules:
                if P.path_matches(rule.path, path):
                    caps |= set(rule.allow)
                    denied |= set(rule.deny)
            if all(c in caps and c not in denied for c in need):
                out.append(found.name)
        return out

    def where(command):
        if command.internal:
            return "internal"
        if command.interactive:
            return "terminal"
        if not command.queued:
            return "CLI/admin page"
        return "job"

    lines = []
    w = lines.append
    w("# MAST permission reference\n")
    w("Generated by `tools/permref.py`: the commands come from "
      "`mast.jobs.registry.commands()`, the core actions from "
      "`mast.permissions.CORE_ACTIONS`, and the sets and groups from the "
      "database of a home. Paths are `mast/PROVIDER/NAME`. Running a "
      "command needs `x` on its path, and `w` too when its effect is "
      "`change`. `r` reads its jobs and results. A rule that concerns "
      "targets also needs a scope.\n")
    w("## Groups and their permission sets\n")
    w("| Group | Sets | Rules | What it gives |\n|---|---|---|---|")
    by_name = {found.name: found for found in sets}
    for group in groups:
        count = sum(len(by_name[s].rules) for s in group.sets
                    if s in by_name)
        w("| `{}` | {} | {} | {} |".format(
            group.name, ", ".join(group.sets), count,
            _first(group.description)))
    w("")
    w("## Rules of each permission set\n")
    for found in sets:
        w("### `{}`\n".format(found.name))
        w("| # | Path | Allow | Deny | Scope |\n|---|---|---|---|---|")
        for index, rule in enumerate(found.rules, 1):
            scope = rule.scope
            text = "" if not scope else (
                "all targets" if scope.get("all") else str(scope))
            w("| {} | `{}` | {} | {} | {} |".format(
                index, rule.path, "".join(rule.allow), "".join(rule.deny),
                text))
        w("")
    lines.extend(_pages(sets))
    w("## Core actions that are not commands\n")
    w("| Path | What | Granted by |\n|---|---|---|")
    for name, doc in sorted(P.CORE_ACTIONS.items()):
        path = "mast/core/" + name
        cap = _action_capability(doc)
        w("| `{}` | {} | {} |".format(
            path, _first(doc),
            ", ".join(grants(path, cap)) or "admin only via `mast/core/*`"))
    w("")
    w("## Resource paths\n")
    w("| Path | r | w | x |\n|---|---|---|---|")
    w("| `mast/credentials/NAME` | read it | change it | use it |")
    w("| `mast/targets/NAME` | no effect | change it (with the command) | "
      "no effect |")
    w("| `mast/fleets/NAME` | no effect | change it (with the command) | "
      "no effect |")
    w("| `mast/users/NAME` | | | schedule work that runs as NAME |")
    w("")
    for provider in PROVIDERS:
        commands = registry.commands(provider)
        w("## `{}` commands ({})\n".format(provider, len(commands)))
        w("| Path | Effect | Where | Granted by | What it does |\n"
          "|---|---|---|---|---|")
        for command in commands:
            need = "xw" if command.effect == "change" else "x"
            w("| `{}` | {} | {} | {} | {} |".format(
                command.path, command.effect or "", where(command),
                ", ".join(grants(command.path, need)) or "none",
                _first(command.doc)))
        w("")
    return "\n".join(lines) + "\n"


def _pages(sets):
    from mast import permissions as P
    from mast.web.page import load_pages

    def opens(path):
        return [found.name for found in sets if any(
            P.path_matches(rule.path, path) and "x" in rule.allow
            for rule in found.rules)]

    out = ["## Web pages\n",
           "A page is in the menu, and opens, when the user may run at "
           "least one of the actions it requires "
           "(`mast.web.page.Page.visible_to`). Links to a page (the Linux "
           "tab of a target, for example) follow the same rule.\n",
           "| Page | Title | Requires one of | Sets that open it |",
           "|---|---|---|---|"]
    for page in load_pages():
        paths = ["mast/" + a.replace(".", "/", 1) for a in page.actions]
        names = sorted({n for path in paths for n in opens(path)})
        out.append("| `{}` | {} | {} | {} |".format(
            page.path, page.title,
            ", ".join("`{}`".format(a) for a in page.actions),
            ", ".join(names) or "none"))
    out.append("")
    return out


def _temporary_home():
    """Make a home in a temporary folder and use it: the matrix needs the
    files of a home (its configuration), and no more."""
    import atexit
    import shutil
    folder = tempfile.mkdtemp(prefix="mast-permref-")
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    from mast import setup
    home = os.path.join(folder, "mast_home")
    setup.install(home, record=False)
    os.environ["MAST_HOME"] = home
    os.chdir(home)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--matrix" in argv:
        if "MAST_HOME" not in os.environ and "mast.config" not in sys.modules:
            _temporary_home()
        sys.stdout.write(json.dumps(matrix(), indent=1, sort_keys=True) + "\n")
    else:
        sys.stdout.write(reference())
    return 0


if __name__ == "__main__":
    sys.exit(main())
