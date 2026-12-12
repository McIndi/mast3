# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.privileged`

The root helper of a Linux host (docs/design/mast-4.x-linux.md, L1):
the script `mast_linux/helper/mast-helper`, installed as
`/usr/local/libexec/mast-helper`, which a sudoers rule lets the user of
MAST run as root, and nothing else.

`call(host, target, operation, *args)` runs one operation of the helper
with `sudo -n`, each argument quoted, with the deny list of the target
(`file_deny`, L3) given as `-d` patterns. Before its first call on a
connection it checks, with no sudo (sudo by a user that is not in
sudoers reports an incident), that the helper is there and names the
user that logged in. A change to the network or the firewall comes back
with a token: `confirm` sends it over a new connection, or the helper
undoes the change (L4).

`install(host, username, password)` puts the helper and its sudoers rule
on a host, as root or with the sudo password of the user that logged
in.

Two versions: `VERSION` is that of the helper that this MAST ships, and
`MIN_VERSION` the oldest installed helper that it will use. A host whose
helper is older than `MIN_VERSION` is refused (`HelperOutdated`), reads
too, until `mast linux install-helper` updates it; one older than
`VERSION` works, with a warning.
"""
import shlex
from importlib import resources

from mast.cli import say
from mast_linux.host import HostError

__all__ = ["HELPER", "VERSION", "MIN_VERSION", "DEFAULT_DENY", "HelperError",
           "Denied", "Unsupported", "NotFound", "HelperMissing",
           "HelperOutdated", "script", "version_of", "deny_patterns",
           "state", "helper_status", "call", "confirm", "install",
           "CONFIRM_SECONDS"]

HELPER = "/usr/local/libexec/mast-helper"
CONF = "/etc/mast-helper.conf"
SUDOERS = "/etc/sudoers.d/mast-helper"

# The default of the attribute file_deny: the secrets that a Linux host
# keeps in known places. The helper has its own built-in list too
# (sudoers, /etc/shadow, the host keys of SSH, ...), which no setting
# removes.
DEFAULT_DENY = (
    "/root",
    "/home/*/.ssh/id_*",
    "/etc/ssl/private",
    "/etc/pki/tls/private",
    "/etc/letsencrypt/archive",
    "/etc/letsencrypt/keys",
)

CONFIRM_SECONDS = 60

# The exit status of the helper, and what it means
BAD_ARGUMENT, DENIED, UNSUPPORTED, FAILED, NOT_FOUND, NOT_PENDING = (
    2, 3, 4, 5, 6, 7)


class HelperError(HostError):
    """The helper refused or failed an operation. `status` is its exit
    status."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Denied(HelperError):
    """The deny list, or a rule of the helper that keeps MAST in, refused
    it."""


class Unsupported(HelperError):
    """The host has nothing that does it (no systemd and no OpenRC, no
    firewall that MAST can change, ...)."""


class NotFound(HelperError):
    """What it names is not there."""


class HelperMissing(HelperError):
    """The helper is not installed on the host for the user that logged
    in."""


class HelperOutdated(HelperMissing):
    """The helper on the host is older than `MIN_VERSION`: MAST does not
    use it until `mast linux install-helper` updates it."""


_ERRORS = {DENIED: Denied, UNSUPPORTED: Unsupported, NOT_FOUND: NotFound}


def script():
    """The bytes of the helper, as the plugin ships it, with LF line
    endings (a checkout on Windows may have given it CRLF, which breaks
    a shell script)."""
    return resources.files("mast_linux").joinpath(
        "helper", "mast-helper").read_bytes().replace(b"\r\n", b"\n")


def version_of(text):
    """The `VERSION=` of a helper script (text), or None."""
    for line in text.splitlines():
        if line.startswith("VERSION="):
            try:
                return int(line.split("=", 1)[1])
            except ValueError:
                return None
    return None


VERSION = version_of(script().decode("utf-8"))

# The oldest installed helper that this MAST uses. Raise it only when old
# helpers are unsafe (a security fix) or incompatible (an operation
# changed its arguments or its output), and then say in the release
# notes that every host needs `mast linux install-helper` again. See
# "Changing the root helper" in the Contributor's Guide.
# 3: the trusted-path rule of the file operations, and the guard of
# privileged accounts.
MIN_VERSION = 3
assert MIN_VERSION <= VERSION, "MIN_VERSION is newer than the helper"


def deny_patterns(target):
    """The patterns of the attribute `file_deny` of `target` (one per
    line; # starts a comment). A pattern that is not an absolute path is
    an error of the target's configuration."""
    text = target.attr("file_deny", None)
    if text is None:
        return list(DEFAULT_DENY)
    found = []
    for line in str(text).splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if not line.startswith("/") or any(ord(c) < 32 for c in line):
            raise ValueError("file_deny of {}: {!r} is not an absolute "
                             "path".format(target.name, line))
        found.append(line)
    return found


def state(host):
    """What the host says of its helper, with no sudo: `{"version": int
    or None, "users": [...]}`."""
    if host.helper_state is None:
        text = host.run("helper")
        version, users, raw = None, [], None
        for line in text.splitlines():
            if line.startswith("version "):
                raw = line[len("version "):].strip()
                try:
                    version = int(raw)
                except ValueError:
                    version = None
            elif line.startswith("user "):
                users.extend(line.split()[1:2])
        host.helper_state = {"version": version, "users": users}
        if raw is not None and version is None:
            # A helper whose version is not a number: outdated
            host.helper_state["raw"] = raw
    return host.helper_state


def helper_status(version):
    """
    _function_: `mast_linux.privileged.helper_status(version)`

    What an installed helper of `version` (an int, or anything else read
    from a host) is to this MAST: "outdated" (older than `MIN_VERSION`,
    or not a number: refused), "update available" (older than
    `VERSION`), "newer" (than `VERSION`: used, with a warning) or
    "current".
    """
    if not isinstance(version, int) or isinstance(version, bool) or \
            version < MIN_VERSION:
        return "outdated"
    if version < VERSION:
        return "update available"
    if version > VERSION:
        return "newer"
    return "current"


def _check(host):
    found = state(host)
    if found["version"] is None and not found.get("raw"):
        raise HelperMissing(
            "{}: the root helper of MAST is not installed (mast linux "
            "install-helper)".format(host.name))
    if host.username not in found["users"]:
        raise HelperMissing(
            "{}: the root helper is not installed for {} (mast linux "
            "install-helper --user {})".format(
                host.name, host.username, host.username))
    version = found["version"]
    status = helper_status(version)
    if status == "outdated":
        raise HelperOutdated(
            "{}: the root helper is version {}, and this MAST needs "
            "version {} or later. Run mast linux install-helper -a {} "
            "again.".format(host.name, version if version is not None
                            else found.get("raw"), MIN_VERSION, host.name))
    if status != "current" and not found.get("warned"):
        found["warned"] = True
        say("{}: the root helper is version {}; version {} is {} (mast "
            "linux install-helper)".format(
                host.name, version, VERSION,
                "available" if status == "update available" else
                "the one that this MAST ships"))


def command(operation, args, deny=()):
    """The command line that runs `operation` of the helper with `args`
    and the deny patterns `deny`, each quoted."""
    parts = ["sudo", "-n", HELPER]
    for pattern in deny:
        parts += ["-d", pattern]
    parts.append(operation)
    parts.extend(str(a) for a in args)
    return " ".join(shlex.quote(p) for p in parts)


# What the history of a job keeps of an operation of the helper
# (mast.jobs.transcript): its input is kept only for these
_SHOWN_INPUT = frozenset(("keys-add", "self-keys-add"))
# What is on the input of the others, when they have one
_INPUT_IS = {"user-password": "the new password",
             "write-file": "the contents of the file",
             "restore": "the backup"}
# The operations whose output is the contents of files: only its size
_OUTPUT_IS = {name: "the contents of files" for name in (
    "read-file", "read-dir", "logs", "diag", "backup")}


def _history(operation):
    return {"data_is": _INPUT_IS.get(operation),
            "show_data": operation in _SHOWN_INPUT,
            "output_is": _OUTPUT_IS.get(operation)}


def call(host, target, operation, *args, data=None, binary=False,
         timeout=None, deny=True):
    """
    _function_: `mast_linux.privileged.call(host, target, operation,
    *args, data=None, binary=False, timeout=None, deny=True)`

    Run `operation` of the helper on `host` (a `mast_linux.host.Host` of
    `target`) with `args`, and `data` (bytes or text) on its input.
    Returns its output: text, or bytes with `binary`. Raises a
    `HelperError` (`Denied`, `Unsupported`, `NotFound`, `HelperMissing`,
    `HelperOutdated`) if it refuses or fails; its message is that of the
    helper. A helper older than `MIN_VERSION` is refused before it runs.
    """
    _check(host)
    patterns = deny_patterns(target) if deny else ()
    if isinstance(data, str):
        data = data.encode("utf-8")
    status, out, err = host.exchange(
        command(operation, args, patterns), data=data, timeout=timeout,
        **_history(operation))
    if status != 0:
        message = err.decode("utf-8", "replace").strip()
        lines = [line for line in message.splitlines()
                 if line.startswith("mast-helper: ")]
        if lines:
            message = lines[-1][len("mast-helper: "):]
        elif "sudo" in message:
            raise HelperMissing("{}: sudo refused the helper: {}".format(
                host.name, message.splitlines()[0][:200]), status)
        raise _ERRORS.get(status, HelperError)(
            "{}: {}".format(host.name, message[:300] or "{} failed with "
                            "status {}".format(operation, status)), status)
    if binary:
        return out
    return out.decode("utf-8", "replace")


def notes(host, target, operation, *args, data=None, timeout=None,
          out_file=None, out_limit=None):
    """`call`, and also what the helper wrote on its error output (the
    files that it left out): `(output, [lines])`. With `out_file`, the
    output goes to that binary file as it comes (`Host.exchange`), and
    `output` is `b""`; `out_limit` stops it past that many bytes
    (`mast_linux.host.OutputTooLarge`)."""
    _check(host)
    if isinstance(data, str):
        data = data.encode("utf-8")
    extra = {"out_file": out_file} if out_file is not None else {}
    if out_limit is not None:
        extra["out_limit"] = out_limit
    status, out, err = host.exchange(
        command(operation, args, deny_patterns(target)), data=data,
        timeout=timeout, **_history(operation), **extra)
    lines = err.decode("utf-8", "replace").splitlines()
    if status != 0:
        message = [line for line in lines if line.startswith("mast-helper: ")]
        raise _ERRORS.get(status, HelperError)("{}: {}".format(
            host.name, message[-1][13:] if message else
            "{} failed with status {}".format(operation, status)), status)
    return out, lines


def token_of(output):
    """The token and seconds of a change that waits to be confirmed, from
    the output of the helper, or `(None, None)`."""
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "token":
            return parts[1], int(parts[2])
    return None, None


def confirm(target, username, password, identity, output, warn=None):
    """
    _function_: `mast_linux.privileged.confirm(target, username,
    password, identity, output, warn=None)`

    Confirm the change whose helper output is `output`, over a new SSH
    connection: if MAST can still log in, the change stays. Returns
    "confirmed", or raises `HelperError` (the change is undone when its
    time is up).
    """
    from mast_linux import host as hosts
    token, seconds = token_of(output)
    if token is None:
        return "nothing to confirm"
    try:
        with hosts.connect(target, username, password, identity, warn=warn,
                           timeout=min(seconds, 30)) as again:
            return call(again, target, "confirm", token).strip()
    except HelperError:
        raise
    except Exception as exc:
        raise HelperError(
            "{}: MAST could not log in again after the change ({}): the "
            "helper undoes it {} seconds after it was made".format(
                target.name, exc, seconds)) from None


# Install
# =======

# Put the uploaded script in place, and the sudoers rule for the users of
# /etc/mast-helper.conf with the new one. $1 is the uploaded script, $2
# the user of MAST. It runs as root.
_INSTALL = r"""
set -eu
src=$1
user=$2
case $user in
    ''|-*|*[!a-z0-9._-]*) echo "mast-helper: not a user: $user" >&2; exit 2 ;;
esac
id "$user" >/dev/null 2>&1 || { echo "mast-helper: no such user: $user" >&2; exit 6; }
command -v sudo >/dev/null 2>&1 || { echo "mast-helper: sudo is not installed" >&2; rm -f "$src"; exit 4; }
mkdir -p /usr/local/libexec /var/lib/mast-helper /etc/sudoers.d
chmod 700 /var/lib/mast-helper
cp "$src" /usr/local/libexec/mast-helper.new
rm -f "$src"
chown root:root /usr/local/libexec/mast-helper.new
chmod 755 /usr/local/libexec/mast-helper.new
mv -f /usr/local/libexec/mast-helper.new /usr/local/libexec/mast-helper
conf=/etc/mast-helper.conf
if [ ! -f "$conf" ]; then
    cat >"$conf" <<'EOF'
# The configuration of mast-helper, the root helper of MAST. Only root
# can change it.
#
# deny PATTERN: a path that MAST never reads or writes, more than its
# own list (a shell pattern: * matches any text, / too). For example:
#     deny /srv/secrets
#
# user NAME: a user that may run the helper (mast linux install-helper
# adds it, and writes /etc/sudoers.d/mast-helper from these lines).
EOF
fi
chown root:root "$conf"
chmod 644 "$conf"
grep -qx "user $user" "$conf" || printf 'user %s\n' "$user" >>"$conf"
tmp=$(mktemp)
{
    echo "# Written by mast linux install-helper: the users of MAST may run"
    echo "# its root helper, and only it, as root. See $conf."
    for u in $(sed -n 's/^user \([a-z0-9._-]*\)$/\1/p' "$conf"); do
        echo "$u ALL=(root) NOPASSWD: /usr/local/libexec/mast-helper"
    done
    echo 'Defaults!/usr/local/libexec/mast-helper env_keep += "SSH_CONNECTION"'
    echo 'Defaults!/usr/local/libexec/mast-helper !requiretty'
} >"$tmp"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; echo "mast-helper: visudo refused the rule" >&2; exit 5; }
fi
chown root:root "$tmp"
chmod 440 "$tmp"
mv -f "$tmp" /etc/sudoers.d/mast-helper
if ! grep -Eq '^[#@]includedir[[:space:]]+/etc/sudoers\.d' /etc/sudoers 2>/dev/null; then
    echo "warning /etc/sudoers does not include /etc/sudoers.d: add @includedir /etc/sudoers.d"
fi
sed -n 's/^VERSION=/installed /p' /usr/local/libexec/mast-helper
"""

# Upload the script, as the user that logged in, to a file of its own
_UPLOAD = 'umask 077; t=$(mktemp) && cat >"$t" && echo "$t"'


def install(host, user, password=None):
    """
    _function_: `mast_linux.privileged.install(host, user,
    password=None)`

    Install the helper on `host` for the user `user` of MAST. The user
    that logged in is root, or gives `password` to sudo. Returns what the
    install said (lines).
    """
    status, out, err = host.exchange(_UPLOAD, data=script(),
                                     data_is="the root helper of MAST")
    if status != 0:
        raise HelperError("{}: could not upload the helper: {}".format(
            host.name, err.decode("utf-8", "replace").strip()[:200]), status)
    uploaded = out.decode("utf-8", "replace").strip()
    install_cmd = "sh -c {} sh {} {}".format(
        shlex.quote(_INSTALL), shlex.quote(uploaded), shlex.quote(user))
    data = None
    if host.username != "root":
        if not password:
            host.exchange("rm -f {}".format(shlex.quote(uploaded)))
            raise HelperError(
                "{}: log in as root, or as a user that sudo lets in with "
                "its password (a stored SSH key cannot be given to "
                "sudo)".format(host.name))
        install_cmd = "sudo -S -p '' " + install_cmd
        data = (password + "\n").encode("utf-8")
    status, out, err = host.exchange(install_cmd, data=data,
                                     data_is="the password for sudo")
    text = out.decode("utf-8", "replace")
    if status != 0:
        message = err.decode("utf-8", "replace").strip()
        host.exchange("rm -f {}".format(shlex.quote(uploaded)))
        lines = [line for line in message.splitlines()
                 if line.startswith("mast-helper: ")]
        raise HelperError("{}: the install failed: {}".format(
            host.name, (lines[-1][13:] if lines else message)[:300]), status)
    host.helper_state = None
    return text.splitlines()
