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
but uid 0 and the user of MAST, which they always refuse (but a key
can come off root). A user with uid 0 or in a group with gid 0 is
never added.

The SSH keys of a user are changed as that user, in its own home,
unless root alone can change the way to them.

The keys of the user of MAST are not changed by the key commands.
`rotate-login-key` gives its stored credential a new key that MAST
makes, through the helper's `self-keys-add` and `self-keys-del`, which
never remove the key that MAST logs in with.
"""
from mast.cli import Option
from mast_linux import inventory, privileged
from mast_linux.actions import for_each_host
from mast_linux.commands import LinuxParams, cli

__all__ = ["list_users", "list_groups", "add_user", "del_user", "lock_user",
           "unlock_user", "change_password", "force_change_password",
           "set_shell", "list_authorized_keys", "add_authorized_key",
           "del_authorized_key", "add_group", "del_group",
           "add_group_member", "del_group_member", "set_user_groups",
           "rotate_login_key"]

accounts = cli.section("accounts")

USERS = ("users",)
GROUPS = ("users", "groups")


def _yes(value):
    return "y" if value else "n"


@accounts.command("list-users", effect="read", access="read", exclusive=False,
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


@accounts.command("list-groups", effect="read", access="read", exclusive=False,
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


@accounts.command("add-user", effect="change", access="change", group="users")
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


@accounts.command("del-user", effect="change", access="change", group="users")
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


@accounts.command("lock-user", effect="change", access="change", group="users")
def lock_user(params: User):
    """Lock the password of a user on each host: it can no longer log in
with it (an SSH key still works: remove its keys too). Root and the
user of MAST are refused."""
    def lock(host, target, login):
        privileged.call(host, target, "user-lock", params.user)
        return [params.user, "locked"]
    return for_each_host(params, "Locking {} on".format(params.user), lock,
                         ("user", "done"), change=True, refresh=USERS)


@accounts.command("unlock-user", effect="change", access="change", group="users")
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


@accounts.command("change-password", effect="change", access="change", group="users")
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


@accounts.command("force-change-password", effect="change", access="change", group="users")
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


@accounts.command("set-shell", effect="change", access="change", group="users")
def set_shell(params: SetShell):
    """Change the shell of a user on each host (/sbin/nologin keeps it
from logging in)."""
    def change(host, target, login):
        privileged.call(host, target, "user-shell", params.user,
                        params.shell)
        return [params.user, params.shell]
    return for_each_host(params, "Changing the shell of {} on".format(
        params.user), change, ("user", "shell"), change=True, refresh=USERS)


@accounts.command("list-authorized-keys", effect="read", access="read", exclusive=False,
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


@accounts.command("add-authorized-key", effect="change", access="change", group="users")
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


@accounts.command("del-authorized-key", effect="change", access="change", group="users")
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


@accounts.command("add-group", effect="change", access="change", group="groups")
def add_group(params: AddGroup):
    """Add a group to each host."""
    def add(host, target, login):
        line = privileged.call(host, target, "group-add", params.group,
                               params.gid).strip()
        return [params.group, line]
    return for_each_host(params, "Adding {} to".format(params.group), add,
                         ("group", "group entry"), change=True,
                         refresh=GROUPS)


@accounts.command("del-group", effect="change", access="change", group="groups")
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


@accounts.command("add-group-member", effect="change", access="change", group="groups")
def add_group_member(params: Member):
    """Add a user to a group, on each host."""
    def add(host, target, login):
        privileged.call(host, target, "group-member-add", params.user,
                        params.group)
        return [params.user, params.group]
    return for_each_host(params, "Adding {} to {} on".format(
        params.user, params.group), add, ("user", "group"), change=True,
        refresh=GROUPS)


@accounts.command("del-group-member", effect="change", access="change", group="groups")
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


@accounts.command("set-user-groups", effect="change", access="change", group="groups")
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


class RotateLoginKey(LinuxParams):
    keep_old_key: bool = Option(
        False, help="Do not remove the old key from the hosts (another "
                    "stored credential has the same key: rotate it next).")


def _fingerprint(blob):
    """The SHA256 fingerprint of an SSH public key (its bytes), as
    ssh-keygen gives it."""
    import base64
    import hashlib
    return "SHA256:" + base64.b64encode(
        hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def _new_key(name, username):
    """`(identity, public line, fingerprint)` of a new Ed25519 key for the
    stored credential `name` of `username`, made here, in memory."""
    import base64
    from datetime import datetime, timezone

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from mast.cli.results import SSHIdentity
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption()).decode("ascii")
    public = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH).decode("ascii")
    blob = base64.b64decode(public.split()[1])
    line = "{} {} {}".format(public, _COMMENT.format(name), datetime.now(
        timezone.utc).strftime("%Y-%m-%d"))
    return SSHIdentity(username, private), line, _fingerprint(blob)


# The comment of the keys that rotate-login-key adds: it removes the ones
# of an earlier run that it could not remove then
_COMMENT = "mast-login-key:{}"


@accounts.command("rotate-login-key", effect="change", access="privileged", group="users",
                  own_login=True)
def rotate_login_key(params: RotateLoginKey):
    """Give the stored SSH key credential of the job a new key, on every
host that it is bound to (give them all). MAST makes the key (Ed25519);
it never takes one from a person. On each host it adds the new key to
the user of MAST and logs in with it. If a host fails, the new key is
removed again from all of them and nothing changes. Else the credential
gets the new key, and the old key comes off each host (not with
--keep-old-key). The root helper never removes the key that MAST logs
in with. A host where the old key could not come off keeps it: run the
command again later."""
    from mast import cli
    from mast.cli.results import current_identity, stored_credential_name
    from mast.credentials import store
    from mast.status import current_principal
    from mast_linux import host as hosts
    from mast_linux.commands import _logins
    from mast_linux.actions import Rows, problem_of
    name = stored_credential_name()
    old = current_identity()
    if not name or old is None:
        raise ValueError(
            "Run rotate-login-key with a stored SSH key credential "
            "(--credential NAME): it gives that credential a new key.")
    logins = _logins(params)
    missing = sorted(set(store.bound_targets(name)) -
                     set(t.name for t, _, _, _ in logins))
    if missing:
        raise ValueError(
            "The credential {} is also bound to {}: give every host that "
            "it is bound to, or those would lose it.".format(
                name, ", ".join(missing)))
    principal = current_principal()
    store.check_replace(name, principal)
    old_fp = _fingerprint(hosts.load_key(old).asbytes())
    new, line, new_fp = _new_key(name, old.username)
    targets = [t for t, _, _, _ in logins]

    def connect(target, identity):
        return hosts.connect(target, identity.username, None, identity,
                             warn=cli.say)

    # 1. The new key on each host, and a login with it. A host counts as
    # added before the helper runs: an undo that finds no key is fine
    added, failed, replaced = [], None, False
    try:
        for target in targets:
            cli.say("Adding the new key on {}".format(target.name))
            try:
                added.append(target)
                with connect(target, old) as host:
                    privileged.call(host, target, "self-keys-add",
                                    data=line + "\n")
                with connect(target, new) as host:
                    privileged.call(host, target, "version")
            except Exception as exc:
                failed = (target.name, problem_of(exc))
                break
        # 2. The credential
        if failed is None:
            try:
                store.replace_secret(name, private_key=new.private_key,
                                     principal=principal)
                replaced = True
            except Exception as exc:
                failed = ("", "the credential was not changed: {}".format(
                    problem_of(exc)))
    except BaseException:
        # A cancel, a lost job, Ctrl-C: the new key, whose private half
        # is gone with this job, comes off the hosts first
        if not replaced:
            with cli.uninterrupted():
                _take_back(added, old, new_fp, old_fp, connect)
        raise
    if failed is not None:
        with cli.uninterrupted() as stopped:
            undone = _take_back(added, old, new_fp, old_fp, connect)
        if stopped:
            raise stopped[0]
        return Rows(("target", "new key", "old key", "problem"),
                    _failed_rows(targets, failed, undone, old_fp))

    # 3. The old key off each host. The credential has changed: a cancel
    # does not stop this step, or the hosts after it would keep the key
    rows = []
    with cli.uninterrupted() as stopped:
        for target in targets:
            cli.say("Removing the old key from {}".format(target.name))
            try:
                with connect(target, new) as host:
                    rows.append([target.name, new_fp] + _remove_old(
                        host, target, name, old_fp, new_fp,
                        params.keep_old_key) + [""])
            except Exception as exc:
                rows.append([target.name, new_fp, old_fp + " still there",
                             problem_of(exc)])
        if stopped:
            cli.say("The job was stopped after the credential changed "
                    "({}): the old keys came off first.".format(
                        type(stopped[0]).__name__))
    return Rows(("target", "new key", "old key", "problem"), rows)


def _remove_old(host, target, name, old_fp, new_fp, keep):
    """Remove the old key, and the keys of an earlier run of
    rotate-login-key for the credential `name`, from the user of MAST on
    `host`. Returns the cell of the old key."""
    from mast_linux import inventory
    gone = [old_fp] if not keep else []
    for key in inventory.read_keys(host, target, host.username):
        if key["comment"].split()[:1] == [_COMMENT.format(name)] and \
                key["fingerprint"] not in (new_fp, old_fp):
            gone.append(key["fingerprint"])
    cell = "kept" if keep else "removed"
    for fp in gone:
        try:
            privileged.call(host, target, "self-keys-del", fp, new_fp)
        except privileged.NotFound:
            if fp == old_fp:
                cell = "not in authorized_keys"
    return [cell]


def _take_back(added, old, new_fp, old_fp, connect):
    """Remove the new key from each host of `added`, logged in with the
    old key. Returns `{target name: problem}`, the problem empty where it
    came off (or was not there)."""
    from mast_linux.actions import problem_of
    undone = {}
    for target in added:
        try:
            with connect(target, old) as host:
                privileged.call(host, target, "self-keys-del", new_fp,
                                old_fp)
            undone[target.name] = ""
        except privileged.NotFound:
            undone[target.name] = ""
        except Exception as exc:
            undone[target.name] = "the new key {} is still there: " \
                "{}".format(new_fp, problem_of(exc))
    return undone


def _failed_rows(targets, failed, undone, old_fp):
    """The rows of a rotation that failed at `failed` (`(target,
    problem)`), after `_take_back`."""
    rows = []
    for target in targets:
        if target.name == failed[0]:
            problem = failed[1]
            if undone.get(target.name):
                problem += "; " + undone[target.name]
        elif target.name in undone:
            problem = undone[target.name] or \
                "undone: {} failed".format(failed[0] or "the credential")
        else:
            problem = "not attempted: {} failed".format(failed[0])
        rows.append([target.name, "", old_fp, problem])
    if not failed[0]:
        rows.append(["", "", old_fp, failed[1]])
    return rows
