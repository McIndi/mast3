# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.index_page`

The host index in the web UI: the Linux index page (`/linux-index`),
which searches the index of every Linux host that the user may see, and
the panel of a host on its Targets page (`panel`, the `Monitor.panel` of
the plugin), with its newest snapshot and the findings of the rules.
Both read the index only (`mast_linux.index`) and log in to no host.
"""
import flask
from markupsafe import Markup

from mast.web.page import Page

__all__ = ["page", "panel", "SEARCHES"]

blueprint = flask.Blueprint("linux_index", __name__,
                            template_folder="templates")

# Each search of the page: its title, the command that it runs, the
# field of its query and the help of the field
SEARCHES = {
    "packages": ("Packages", "find_package", "query",
                 "A package, and a version test if you like: "
                 "openssl<3.0.13. A glob works: lib*."),
    "users": ("Users", "find_user", "name", "A user name or a glob."),
    "groups": ("Groups", "find_group", "name", "A group name or a glob."),
    "services": ("Services", "find_service", "name",
                 "A service name or a glob."),
    "ports": ("Ports", "find_port", "port", "A TCP port: 443."),
    "findings": ("Findings", "check_index", None, ""),
    "changes": ("Changes", "index_changes", "since",
                "Since a date (2026-11-30). Empty: the last change."),
}

_COMMANDS = tuple("linux.{}".format(name.replace("_", "-"))
                  for _, name, _, _ in SEARCHES.values())


def _who():
    from mast.web.auth import principal
    return principal()


def _may(command, targets=()):
    from mast.jobs import auth
    who = _who()
    return who is not None and auth.may(who, command, targets=list(targets))


def _params(record, query, targets, extra):
    from mast_linux import index
    kinds = {"packages": index.FindPackage, "users": index.FindUser,
             "groups": index.FindGroup, "services": index.FindService,
             "ports": index.FindPort, "findings": index.IndexParams,
             "changes": index.IndexChanges}
    values = {"targets": targets}
    field = SEARCHES[record][2]
    if field == "port":
        try:
            values["port"] = int(query)
        except ValueError:
            raise ValueError("Give a port number.") from None
    elif field == "query":
        if not query:
            raise ValueError("Give a package.")
        values["query"] = query
    elif field and query:
        values[field] = query
    values.update({k: v for k, v in extra.items() if v})
    return kinds[record](**values)


@blueprint.get("/linux-index")
def index_page():
    """
    _function_: `mast_linux.index_page.index_page()`

    The Linux index page: a search of the index (`?record=packages&q=
    openssl<3.0.13`, and `targets`), with a row for each host and match.

    Exposed at: `/linux-index` via GET
    """
    from mast_linux import index
    args = flask.request.args
    record = args.get("record", "findings")
    if record not in SEARCHES:
        record = "findings"
    query = args.get("q", "").strip()
    targets = [t for t in args.getlist("targets") if t]
    extra = {}
    if record == "users":
        extra = {"admin": args.get("admin") == "on",
                 "password": args.get("password") or None}
    elif record == "services":
        extra = {"state": args.get("state") or None}
    command = "linux.{}".format(SEARCHES[record][1].replace("_", "-"))
    header, rows, error = (), [], None
    if not _may(command, targets):
        error = "You may not run {}.".format(command)
    elif record == "findings" or query or args.get("search"):
        try:
            found = getattr(index, SEARCHES[record][1])(
                _params(record, query, targets, extra))
            header, rows = found.header, found.rows
        except ValueError as exc:
            error = str(exc)
    return flask.render_template(
        "linux_index.html", searches=SEARCHES, record=record, query=query,
        targets=" ".join(targets), args=args, header=header, rows=rows,
        error=error, command=command, hosts=sorted({r[0] for r in rows}))


def _summary(snapshot):
    from mast_linux.index import _age
    failed = [s.name for s in snapshot.services if s.state == "failed"]
    admins = [u.name for u in snapshot.users if u.admin]
    wall = snapshot.firewall
    if wall is None:
        firewall = "not read"
    else:
        firewall = "{} {}".format(wall.get("backend", "none"),
                                  "on" if wall.get("active") else "off")
    facts = [("Snapshot", "{} old{}".format(
                _age(snapshot), " (partial)" if snapshot.partial else "")),
             ("Users", "{}, {} can become root".format(
                 len(snapshot.users), len(admins))),
             ("Packages", str(len(snapshot.packages))),
             ("Services", "{}, {} failed".format(len(snapshot.services),
                                                 len(failed))),
             ("Firewall", firewall)]
    return facts


def panel(target, detail):
    """
    _function_: `mast_linux.index_page.panel(target, detail)`

    The part of the Targets page of a Linux host that shows its index:
    the newest snapshot in short and the findings of its rules, for a
    user who may run `linux.check-index` on the host. `detail` (the
    status poll) is not used.
    """
    from mast.jobs import db
    from mast_linux import index
    if not _may("linux.check-index", [target.name]):
        return Markup("")
    with db.session(write=False) as session:
        snapshot = index.newest(session, [target.id]).get(target.id)
        if snapshot is None:
            return Markup(
                '<h2 class="h6">Index</h2><p class="small text-body-secondary">'
                'No index yet: run linux.collect-index on this host, or '
                'schedule it.</p>')
        findings = index.findings(target, snapshot)
        facts = _summary(snapshot)
    items = Markup("").join(
        Markup('<dt class="col-sm-3">{}</dt><dd class="col-sm-9">{}</dd>')
        .format(label, value) for label, value in facts)
    rows = Markup("").join(
        Markup('<tr><td>{}</td><td>{}</td><td>{}</td></tr>').format(
            severity, rule, message) for rule, severity, message in findings)
    link = Markup('<a class="small" href="/linux-index?record=findings&amp;'
                  'targets={}">Search the index</a>').format(target.name)
    out = Markup('<h2 class="h6">Index</h2><dl class="row small mb-2">{}</dl>'
                 ).format(items)
    if findings:
        out += Markup(
            '<table class="table table-sm small"><thead><tr><th>Severity'
            '</th><th>Rule</th><th>Finding</th></tr></thead><tbody>{}'
            '</tbody></table>').format(rows)
    else:
        out += Markup('<p class="small">No findings of the rules of the '
                      'index.</p>')
    return out + link


page = Page(name="linux-index", title="Linux index", order=22,
            requires=_COMMANDS, blueprint=blueprint)
