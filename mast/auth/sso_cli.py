# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.auth.sso_cli`

`mast sso`: single sign-on (`mast.auth.sso`).

* `show`: The settings, the redirect URI to register at the identity
provider, and which of its groups gives which group of MAST.
* `set-secret`: Keep the client secret of the provider.
* `map` and `unmap`: Which group of the provider gives which group of
MAST.
* `link` and `cancel-link`: Let a local user move to single sign-on.
* `check`: Try the settings, the provider and the client secret.
"""
import getpass
import sys

from mast import permissions
from mast.auth import sso, users
from mast.cli import Cli, Option, Params, Table, Text
from mast.roots import CORE

__all__ = ["cli"]

cli = Cli(description="Log in to the web UI with an identity provider.",
          provider=CORE, prog="mast sso", queued=False)


def _fail(message):
    print("mast sso: {}".format(message), file=sys.stderr)
    sys.exit(1)


@cli.command("show", effect="read", id="show-sso")
def show(params: Params):
    """Show the settings of single sign-on, the redirect URI to register at
    the identity provider, and which group of the provider gives which
    group of MAST."""
    lines = ["Single sign-on is {}.".format(
        "on" if sso.enabled() else "off (enabled in sso.conf)")]
    try:
        conf = sso.settings()
    except sso.SsoError as exc:
        lines.append(str(exc))
    else:
        lines += ["Issuer:        " + conf.issuer,
                  "Client id:     " + conf.client_id,
                  "Redirect URI:  " + conf.redirect_uri]
    found = sso.mappings()
    lines += ["", "Groups of the provider and of MAST:" if found else
              "No group is mapped, so nobody can log in with it: mast sso "
              "map"]
    lines += ["  {}: {} gives {}".format(m.id, m.provider_group, m.group)
              for m in found]
    return Text("\n".join(lines))


class SetSecret(Params):
    stdin: bool = Option(False, help="Read the secret from the first line of "
                                     "standard input, for scripts.")


@cli.command("set-secret", effect="change", id="set-sso-secret")
def set_secret(params: SetSecret):
    """Keep the client secret that the identity provider gave MAST, in
    etc/local/sso-client.secret, which only the owner of the home can
    read. mast sso asks for it."""
    value = sys.stdin.readline() if params.stdin else getpass.getpass(
        "Client secret: ")
    try:
        sso.set_secret(value)
    except sso.SsoError as exc:
        _fail(exc)
    return Text("Wrote the client secret to {}.".format(sso.secret_path()))


class Map(Params):
    provider_group: str = Option(
        short="p", help="The group, exactly as the identity provider sends "
                        "it: a name, a path (/mast/admins), or an id (Entra "
                        "ID).")
    group: str = Option(complete="group", short="g",
                        help="The group of MAST (mast groups list).")


@cli.command("map", effect="change", id="map-sso-group")
def map_group(params: Map):
    """Give the people of a group of the identity provider a group of
    MAST. Those who have an account get it now, the others at their first
    login. Map a group to several, or several to one, with one command
    each."""
    try:
        found = sso.add_mapping(params.provider_group, params.group)
    except permissions.PermissionError as exc:
        _fail(exc)
    return Text("{} at the identity provider now gives the group {}.".format(
        found.provider_group, found.group))


class Unmap(Params):
    id: int = Option(short="i", help="The id of the mapping (mast sso show).")


@cli.command("unmap", effect="change", id="unmap-sso-group")
def unmap_group(params: Unmap):
    """Remove a mapping. Who had the group of MAST only by it loses it
    now."""
    try:
        found = sso.remove_mapping(params.id)
    except permissions.PermissionError as exc:
        _fail(exc)
    return Text("{} at the identity provider no longer gives the group {}."
                .format(found.provider_group, found.group))


class UserParams(Params):
    user: str = Option(complete="user", short="u",
                       help="The name of the local user.")


class Link(UserParams):
    provider_name: str | None = Option(
        None, short="p", help="The name of the person at the identity "
                              "provider, if it is not the name of the user: "
                              "alice@example.com.")


def _link(change, *args):
    try:
        return change(*args)
    except users.UserNotFound as exc:
        _fail("There is no user {}.".format(exc))
    except (sso.LinkError, users.InvalidName) as exc:
        _fail(exc)


@cli.command("link", effect="change", id="link-sso-user")
def link(params: Link):
    """Let a local user move to single sign-on: the next login of that
    person at the identity provider, within 7 days, takes the account. It
    keeps its tokens, schedules and jobs. From then on its password does
    not work, and its groups are those that the provider gives (mast sso
    map). Until then, nothing changes."""
    found = _link(sso.allow_link, params.user, params.provider_name)
    return Text("The next login of {} with single sign-on, until {}, takes "
                "the account {}. Its groups are then those that the identity "
                "provider gives. Keep a local admin for when the provider "
                "cannot be reached.".format(
                    found.sso_link_name, found.sso_link_until.astimezone()
                    .strftime("%Y-%m-%d %H:%M"), found.name))


@cli.command("cancel-link", effect="change", id="cancel-sso-link")
def cancel_link(params: UserParams):
    """Undo link, before the person logged in with single sign-on."""
    found = _link(sso.cancel_link, params.user)
    return Text("{} stays a local user.".format(found.name))


@cli.command("check", effect="read", id="check-sso")
def check(params: Params):
    """Try the settings, the identity provider, its keys, and whether it
    accepts the client id and the secret of MAST. Only a login tries the
    rest: the redirect URI and the groups."""
    return Table(("What", "Result", "Detail"), [
        (what, {True: "ok", False: "FAILED", None: "unknown"}[good], detail)
        for what, good, detail in sso.check()])
