# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.accounts`

The users, groups and SSH keys of Linux hosts (LX4 of
docs/design/mast-4.x-linux.md). The lists read the host now; the host
index (`mast_linux.index`) reads across hosts. The changes go through
the root helper.

The helper does not grant access to a privileged account: uid 0, the
user of MAST, a member of a privileged group (root, wheel, sudo, admin,
adm, shadow, disk, docker, lxd, libvirt, kvm, a group that sudoers
names, or a `privileged_group` of /etc/mast-helper.conf), or a user that
sudo lets run commands. So change-password, unlock-user,
add-authorized-key, set-shell and add-group-member refuse it, as do
set-user-groups and add-user with a privileged group. Root on the host
allows it with the line `allow_privileged_accounts yes` in
/etc/mast-helper.conf; MAST cannot set it. The commands that remove
access (lock-user, del-user, force-change-password, del-authorized-key,
del-group-member, set-user-groups leaving a group) work on any account
but uid 0 and the user of MAST, which they always refuse. A user with
uid 0 or in a group with gid 0 is never added.

The SSH keys of a user are changed as that user, in its own home,
unless root alone can change the way to them.
"""
from mast.cli import Option
from mast_linux import inventory, privileged
from mast_linux.actions import for_each_host
from mast_linux.commands import LinuxParams, cli

__all__ = ["list_users", "list_groups", "add_user", "del_user", "lock_user",
           "unlock_user", "change_password", "force_change_password",
           "set_shell", "list_authorized_keys", "add_authorized_key",
           "del_authorized_key", "add_group", "del_group",
           "add_group_member", "del_group_member", "set_user_groups"]

accounts = cli.section("accounts")

USERS = ("users",)
GROUPS = ("users", "groups")


def _yes(value):
    return "y" if value else "n"


@accounts.command("list-users", effect="read", exclusive=False,
                  group="users")
def list_users(params: LinuxParams):
    """The users of each host: uid, groups, shell, home, and the state of
its password (set, locked, none) with the days since it changed. The
state of the passwords needs the root helper; without it, it is
unknown."""
    def read(host, target, login):
        users, _ = inventory.read_users(host, target)
        return [[u["name"], u["uid"], ",".join(u["groups"]), u["shell"],
                 u["home"], u["password"],
                 "" if u["changed_days"] is None else u["changed_days"]]
                for u in users]
    return for_each_host(params, "Reading the users of", read,
                         ("user", "uid", "groups", "shell", "home",
                          "password", "changed (day)"))


@accounts.command("list-groups", effect="read", exclusive=False,
                  group="groups")
def list_groups(params: LinuxParams):
    """The groups of each host, with their members."""
    def read(host, target, login):
        return [[g["name"], g["gid"], ",".join(g["members"])]
                for g in inventory.read_groups(host, target)]
    return for_each_host(params, "Reading the groups of", read,
                         ("group", "gid", "members"))


class User(LinuxParams):
    user: str = Option(complete="linux.user", short="u", help="The name of the user.")


class AddUser(User):
    uid: str = Option("", help="Its uid. The default is the next free one.")
    primary_group: str = Option(
        "", complete="linux.group", short="g", help="Its primary group, which must exist. The "
                            "default is a new group of its name.")
    shell: str = Option("", short="s", help="Its shell (/bin/bash).")
    home: str = Option("", help="Its home. The default is /home/USER.")
    comment: str = Option("", help="Its full name, or a comment.")
    no_home: bool = Option(False, help="Do not make its home directory.")


@accounts.command("add-user", effect="change", group="users")
def add_user(params: AddUser):
    """Add a user to each host, with no password: set one with
change-password, or give it an SSH key with add-authorized-key."""
    def add(host, target, login):
        line = privileged.call(host, target, "user-add", params.user,
                               params.uid, params.primary_group,
                               params.shell, params.home, params.comment,
                               _yes(not params.no_home)).strip()
        return [params.user, line]
    return for_each_host(params, "Adding {} to".format(params.user), add,
                         ("user", "passwd entry"), change=True,
                         refresh=GROUPS)


class DelUser(User):
    remove_home: bool = Option(False, help="Remove its home directory "
                                           "too.")


@accounts.command("del-user", effect="change", group="users")
def del_user(params: DelUser):
    """Remove a user from each host. Root (uid 0) and the user of MAST
are refused."""
    def remove(host, target, login):
        privileged.call(host, target, "user-del", params.user,
                        _yes(params.remove_home))
        return [params.user, "removed"]
    return for_each_host(params, "Removing {} from".format(params.user),
                         remove, ("user", "done"), change=True,
                         refresh=GROUPS)


@accounts.command("lock-user", effect="change", group="users")
def lock_user(params: User):
    """Lock the password of a user on each host: it can no longer log in
with it (an SSH key still works: remove its keys too). Root and the
user of MAST are refused."""
    def lock(host, target, login):
        privileged.call(host, target, "user-lock", params.user)
        return [params.user, "locked"]
    return for_each_host(params, "Locking {} on".format(params.user), lock,
                         ("user", "done"), change=True, refresh=USERS)


@accounts.command("unlock-user", effect="change", group="users")
def unlock_user(params: User):
    """Unlock the password of a user on each host. A privileged account
is refused unless the host allows it (allow_privileged_accounts yes in
/etc/mast-helper.conf)."""
    def unlock(host, target, login):
        privileged.call(host, target, "user-unlock", params.user)
        return [params.user, "unlocked"]
    return for_each_host(params, "Unlocking {} on".format(params.user),
                         unlock, ("user", "done"), change=True,
                         refresh=USERS)


class ChangePassword(User):
    password: str = Option(
        short="P", secret=True,
        help="The new password. It reaches the host on the input of "
             "chpasswd, never on a command line.")


@accounts.command("change-password", effect="change", group="users")
def change_password(params: ChangePassword):
    """Set the password of a user on each host. A privileged account (uid
0, the user of MAST, a member of a privileged group, a user with sudo
rights) is refused unless the host allows it (allow_privileged_accounts
yes in /etc/mast-helper.conf)."""
    if not params.password or "\n" in params.password:
        raise ValueError("Give a password of one line.")

    def change(host, target, login):
        privileged.call(host, target, "user-password", params.user,
                        data=params.password + "\n")
        return [params.user, "changed"]
    return for_each_host(params, "Changing the password of {} on".format(
        params.user), change, ("user", "done"), change=True, refresh=USERS)


@accounts.command("force-change-password", effect="change", group="users")
def force_change_password(params: User):
    """Make a user change its password at its next login, on each
host."""
    def expire(host, target, login):
        privileged.call(host, target, "user-expire", params.user)
        return [params.user, "must change it"]
    return for_each_host(params, "Expiring the password of {} on".format(
        params.user), expire, ("user", "done"), change=True, refresh=USERS)


class SetShell(User):
    shell: str = Option(short="s", help="The absolute path of the shell.")


@accounts.command("set-shell", effect="change", group="users")
def set_shell(params: SetShell):
    """Change the shell of a user on each host (/sbin/nologin keeps it
from logging in)."""
    def change(host, target, login):
        privileged.call(host, target, "user-shell", params.user,
                        params.shell)
        return [params.user, params.shell]
    return for_each_host(params, "Changing the shell of {} on".format(
        params.user), change, ("user", "shell"), change=True, refresh=USERS)


@accounts.command("list-authorized-keys", effect="read", exclusive=False,
                  group="users")
def list_authorized_keys(params: User):
    """The SSH keys that may log in as a user, on each host: line,
type, fingerprint and comment."""
    def read(host, target, login):
        return [[params.user, k["line"], k["type"], k["fingerprint"],
                 k["comment"]]
                for k in inventory.read_keys(host, target, params.user)]
    return for_each_host(params, "Reading the keys of {} on".format(
        params.user), read, ("user", "line", "type", "fingerprint",
                             "comment"))


class AddKey(User):
    key: str = Option(short="k",
                      help="The public key: one line of authorized_keys "
                           "(ssh-ed25519 AAAA... comment).")


@accounts.command("add-authorized-key", effect="change", group="users")
def add_authorized_key(params: AddKey):
    """Let an SSH key log in as a user, on each host (it is added to
~/.ssh/authorized_keys once)."""
    key = params.key.strip()
    if "\n" in key or not key.startswith(("ssh-", "ecdsa-", "sk-")):
        raise ValueError("Give one OpenSSH public key (ssh-ed25519 ...).")

    def add(host, target, login):
        privileged.call(host, target, "keys-add", params.user,
                        data=key + "\n")
        return [params.user, " ".join(key.split()[:1] + key.split()[2:])]
    return for_each_host(params, "Adding a key of {} on".format(params.user),
                         add, ("user", "key"), change=True, refresh=USERS)


class DelKey(User):
    key: str = Option(
        short="k", help="The fingerprint of the key (SHA256:...), or its "
                        "line in authorized_keys (list-authorized-keys).")


@accounts.command("del-authorized-key", effect="change", group="users")
def del_authorized_key(params: DelKey):
    """Remove an SSH key of a user, on each host, root too. The keys of
the user of MAST are refused."""
    def remove(host, target, login):
        # Removing a key is offboarding: the file_deny of the target (by
        # default /root) is for the file operations. The helper's own
        # list and the deny lines of /etc/mast-helper.conf still apply
        privileged.call(host, target, "keys-del", params.user, params.key,
                        deny=False)
        return [params.user, params.key]
    return for_each_host(params, "Removing a key of {} on".format(
        params.user), remove, ("user", "key"), change=True, refresh=USERS)


class Group(LinuxParams):
    group: str = Option(complete="linux.group", short="g", help="The name of the group.")


class AddGroup(Group):
    gid: str = Option("", help="Its gid. The default is the next free one.")


@accounts.command("add-group", effect="change", group="groups")
def add_group(params: AddGroup):
    """Add a group to each host."""
    def add(host, target, login):
        line = privileged.call(host, target, "group-add", params.group,
                               params.gid).strip()
        return [params.group, line]
    return for_each_host(params, "Adding {} to".format(params.group), add,
                         ("group", "group entry"), change=True,
                         refresh=GROUPS)


@accounts.command("del-group", effect="change", group="groups")
def del_group(params: Group):
    """Remove a group from each host. A group that is the primary group of
a user, or has gid 0, is refused."""
    def remove(host, target, login):
        privileged.call(host, target, "group-del", params.group)
        return [params.group, "removed"]
    return for_each_host(params, "Removing {} from".format(params.group),
                         remove, ("group", "done"), change=True,
                         refresh=GROUPS)


class Member(User):
    group: str = Option(complete="linux.group", short="g", help="The name of the group.")


@accounts.command("add-group-member", effect="change", group="groups")
def add_group_member(params: Member):
    """Add a user to a group, on each host."""
    def add(host, target, login):
        privileged.call(host, target, "group-member-add", params.user,
                        params.group)
        return [params.user, params.group]
    return for_each_host(params, "Adding {} to {} on".format(
        params.user, params.group), add, ("user", "group"), change=True,
        refresh=GROUPS)


@accounts.command("del-group-member", effect="change", group="groups")
def del_group_member(params: Member):
    """Take a user out of a group, on each host."""
    def remove(host, target, login):
        privileged.call(host, target, "group-member-del", params.user,
                        params.group)
        return [params.user, params.group]
    return for_each_host(params, "Taking {} out of {} on".format(
        params.user, params.group), remove, ("user", "group"), change=True,
        refresh=GROUPS)


class UserGroups(User):
    groups: list[str] = Option(complete="linux.group",
        default_factory=list, short="G",
        help="The groups (repeat it): the supplementary groups of the user "
             "become exactly these. None takes it out of all of them.")


@accounts.command("set-user-groups", effect="change", group="groups")
def set_user_groups(params: UserGroups):
    """Make the supplementary groups of a user exactly the ones given, on
each host: it joins those it is not in, and leaves the others (its
primary group stays)."""
    names = []
    for item in params.groups:
        names.extend(n.strip() for n in item.split(",") if n.strip())

    def change(host, target, login):
        privileged.call(host, target, "user-groups", params.user,
                        ",".join(names))
        return [params.user, ",".join(names)]
    return for_each_host(params, "Setting the groups of {} on".format(
        params.user), change, ("user", "groups"), change=True,
        refresh=GROUPS)
