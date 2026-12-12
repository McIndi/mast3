# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.host`

A connection to a Linux host over SSH, and its fixed operations.

`connect` logs in with a password or a key (an `SSHIdentity`), and
checks the host key as core says (`mast.trust.host_key_policy`: a
pinned key must match, and with a stored credential an unpinned key is
refused). `Host.run` runs one of `OPERATIONS`, and `Host.run_on` one of
`PATH_OPERATIONS` on one path that `checked_path` accepts (absolute,
under a permitted root, quoted), and `Host.exchange` the operations of
the root helper (`mast_linux.privileged`), and nothing else: there is
no way to give it a command line. Before each connection and each
operation the request guard of the job is asked (`mast.cli.checkpoint`),
so that a job that was cancelled or revoked sends nothing more.
"""
import io
import os
import posixpath
import shlex

from mast.cli import checkpoint
from mast.jobs import transcript

__all__ = ["OPERATIONS", "PATH_OPERATIONS", "BATCH_OPERATIONS", "TESTS", "Host",
           "connect", "load_key",
           "HostError", "checked_path", "MISSING_TOOL"]

# The only things that the plugin runs on a host
OPERATIONS = {
    "os-release": "cat /etc/os-release",
    "kernel": "uname -r",
    "uptime": "cat /proc/uptime",
    "loadavg": "cat /proc/loadavg",
    "meminfo": "cat /proc/meminfo",
    "nproc": "nproc",
    "df-root": "df -kP /",
    "true": "true",
    # Who the user of MAST is, to the credential test: its uid, its
    # groups, and the system files that it can write. It runs no sudo:
    # sudo by a user that is not in sudoers reports an incident.
    "privileges": "id -u; id -Gn; for f in /etc/passwd /etc/shadow "
                  "/etc/sudoers /etc/sudoers.d; do test -w $f && "
                  "echo writable $f; done; true",
    # The users and groups (mast_linux.inventory): no privilege, and no
    # password (/etc/shadow is read by the root helper, as a summary)
    "passwd": "getent passwd",
    "group": "getent group",
    # The interfaces and /etc/hosts (mast_linux.netconf)
    "interfaces": "ip -o link show",
    "hosts": "cat /etc/hosts",
    # The root helper (mast_linux.privileged), with no sudo: its version
    # (the script is readable) and the users that its sudoers rule
    # names (/etc/mast-helper.conf)
    "helper": "test -x /usr/local/libexec/mast-helper && sed -n "
              "'s/^VERSION=/version /p' /usr/local/libexec/mast-helper; "
              "grep '^user ' /etc/mast-helper.conf 2>/dev/null; true",
    # The network (mast_linux.network): the machine (the byte order of
    # /proc/net), the addresses and the main routing tables if `ip` is
    # there (iproute2 and BusyBox print these alike), then the sockets.
    # It needs no privilege and changes nothing.
    "network": "echo '#arch'; uname -m; "
               "if command -v ip >/dev/null 2>&1; then "
               "echo '#addr'; ip -o addr show; "
               "echo '#route4'; ip -4 route show; "
               "echo '#route6'; ip -6 route show 2>/dev/null; "
               "else echo '#no-ip'; fi; "
               "for f in tcp tcp6 udp udp6; do echo \"#$f\"; "
               "cat /proc/net/$f 2>/dev/null; done; true",
}

# The operations on one path (`Host.run_on`). None of them sends the
# content of a file that can hold a key: `certs` and `der` print the
# certificates only (openssl reads no passphrase: it has no terminal
# and its input is empty), `has-key` and `readable` say only yes or no.
PATH_OPERATIONS = {
    # The files of a directory (or the file itself): path, owner, group,
    # mode and size, one per line
    "list": "find -L {path} -maxdepth 1 -type f "
            "-printf '%p\\t%u\\t%g\\t%m\\t%s\\n'",
    # The PEM certificates of a file
    "certs": "openssl crl2pkcs7 -nocrl -certfile {path} </dev/null "
             "2>/dev/null | openssl pkcs7 -print_certs",
    # A DER certificate, as PEM
    "der": "openssl x509 -inform DER -in {path} </dev/null",
    # 0 if the file holds a private key (PEM)
    "has-key": "grep -qs -e '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' {path}",
    # 0 if the file holds a PEM certificate
    "has-cert": "grep -qs -e '-----BEGIN CERTIFICATE-----' {path}",
    # 0 if the user of MAST can read the file
    "readable": "test -r {path}",
}

# The exit status of a shell whose command is not installed
MISSING_TOOL = 127

# The operations on many paths at once (`Host.run_on_many`): one SSH
# command for a directory, not three for each of its files (a review
# timed 600 files at 2 min 43 s). Each path is an argument of the
# script, quoted; the script is fixed.
BATCH_OPERATIONS = {
    # $1 a directory (or a file), then the permitted roots: a line
    # "\036ROOT\t<root>\t<its real path>" for each root, then for each
    # file of $1 "<path>\t<real path>\t<owner>\t<group>\t<mode>\t<size>".
    # Only GNU find (-printf) and a realpath (busybox has one) are needed;
    # the status is that of find.
    "scan": r"""
src=$1; shift
t=$(printf '\t')
for r do printf '\036ROOT\t%s\t%s\n' "$r" "$(realpath "$r" 2>/dev/null)"; done
{ find -L "$src" -maxdepth 1 -type f -printf '%p\t%u\t%g\t%m\t%s\n' 2>/dev/null
  printf '\036END %s\n' "$?"; } | while IFS= read -r line; do
  case "$line" in "$(printf '\036')END "*) exit "${line#* }";; esac
  f=${line%%"$t"*}
  printf '%s\t%s\t%s\n' "$f" "$(realpath "$f" 2>/dev/null)" "${line#*"$t"}"
done
""",
    # For each file: a line "\036<path>", a line of flags (R readable,
    # K a PEM private key, C a PEM certificate, O openssl is there, or
    # "-" if it cannot be read), then its certificates as PEM; a line
    # "\035" before those read as DER. No key leaves the host: openssl
    # prints the certificates only, and grep says yes or no.
    "inspect": r"""
o=; openssl version >/dev/null 2>&1 && o=1
for f do
  printf '\036%s\n' "$f"
  if ! test -r "$f"; then echo -; continue; fi
  fl=R
  grep -qs -e '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' "$f" && fl="${fl}K"
  grep -qs -e '-----BEGIN CERTIFICATE-----' "$f" && fl="${fl}C"
  test -n "$o" && fl="${fl}O"
  echo "$fl"
  test -n "$o" || continue
  openssl crl2pkcs7 -nocrl -certfile "$f" </dev/null 2>/dev/null \
    | openssl pkcs7 -print_certs 2>/dev/null
  case "$fl" in *C*) continue;; esac
  case "$f" in
    *.[dD][eE][rR]|*.[cC][eE][rR]|*.[cC][rR][tT])
      printf '\035\n'
      openssl x509 -inform DER -in "$f" </dev/null 2>/dev/null;;
  esac
done
""",
}


# The tests that a host makes of the network (`Host.run_test`), with no
# privilege: $1 the remote host (letters, digits, . - : _ only), $2 the
# port or the count, $3 the seconds
TESTS = {
    "tcp": r"""
h=$1; p=$2; t=$3
if command -v nc >/dev/null 2>&1; then
    nc -z -w "$t" "$h" "$p" && echo "open (nc)"
elif command -v bash >/dev/null 2>&1; then
    timeout "$t" bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$h" "$p" && echo "open (bash)"
else
    echo "no nc and no bash"; exit 4
fi
""",
    "ping": r"""
ping -c "$2" -W 2 "$1" 2>&1
""",
}


def checked_path(path, roots):
    """
    _function_: `mast_linux.host.checked_path(path, roots)`

    `path` if it is an absolute, normal path under one of the permitted
    `roots` (absolute paths), with no control character. Raises
    `ValueError` with the reason.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("{!r} is not an absolute path".format(path))
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ValueError("{!r} has a control character".format(path))
    if posixpath.normpath(path) != path.rstrip("/") or "//" in path:
        raise ValueError("{!r} is not a normal path".format(path))
    path = path.rstrip("/") or "/"
    for root in roots:
        root = root.rstrip("/") or "/"
        if path == root or path.startswith(root + "/") or root == "/":
            return path
    raise ValueError("{} is not under a permitted root ({})".format(
        path, ", ".join(roots) or "none"))


class HostError(RuntimeError):
    """An operation failed on the host: it exited with another status
    than 0, or did not end in time."""


class OutputTooLarge(HostError):
    """A command wrote more than the `out_limit` of `Host.exchange`: it
    was stopped."""


def load_key(identity):
    """
    _function_: `mast_linux.host.load_key(identity)`

    The paramiko key of an `SSHIdentity` (OpenSSH or PEM, encrypted or
    not), made in memory.
    """
    import paramiko
    from cryptography.hazmat.primitives import serialization
    data = identity.private_key.encode("utf-8")
    password = identity.passphrase.encode("utf-8") \
        if identity.passphrase else None
    key = None
    for load in (serialization.load_ssh_private_key,
                 serialization.load_pem_private_key):
        try:
            key = load(data, password=password)
            break
        except (ValueError, TypeError):
            continue
    if key is None:
        raise ValueError("The SSH key of the credential cannot be read.")
    text = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption()).decode("ascii")
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except paramiko.SSHException:
            continue
    raise ValueError("The SSH key of the credential is of a type that SSH "
                     "does not take.")


class Host(object):
    """
    _class_: `mast_linux.host.Host`

    A host that `connect` logged in to. Use it as a context manager, or
    call `close`.
    """

    def __init__(self, name, client, timeout, username=None):
        self.name = name
        self.client = client
        self.timeout = timeout
        # The user that logged in, and what the root helper said of it
        # (mast_linux.privileged)
        self.username = username
        self.helper_state = None

    def run(self, operation):
        """
        _method_: `mast_linux.host.Host.run(self, operation)`

        Run the operation `operation` (a key of `OPERATIONS`) and return
        its output. Raises `HostError` if it fails.
        """
        command = OPERATIONS[operation]
        checkpoint()
        _, stdout, stderr = self.client.exec_command(
            command, timeout=self.timeout)
        try:
            out = stdout.read().decode("utf-8", "replace")
            status = stdout.channel.recv_exit_status()
            err = stderr.read().decode("utf-8", "replace").strip()
        except OSError as exc:
            self.keep(command, None, None, str(exc), None)
            raise HostError("{}: {} did not end: {}".format(
                self.name, operation, exc)) from None
        self.keep(command, None, out, err, status)
        if status != 0:
            raise HostError("{}: {} failed with status {}{}".format(
                self.name, operation, status,
                ": " + err.splitlines()[0][:200] if err else ""))
        return out

    def run_on(self, operation, path, check=True):
        """
        _method_: `mast_linux.host.Host.run_on(self, operation, path,
        check=True)`

        Run the operation `operation` (a key of `PATH_OPERATIONS`) on
        `path`, which the caller has checked (`checked_path`). Returns
        `(status, output)`; with `check`, raises `HostError` if the
        status is not 0.
        """
        command = PATH_OPERATIONS[operation].format(path=shlex.quote(path))
        checkpoint()
        _, stdout, stderr = self.client.exec_command(
            command, timeout=self.timeout)
        try:
            out = stdout.read().decode("utf-8", "replace")
            status = stdout.channel.recv_exit_status()
            err = stderr.read().decode("utf-8", "replace").strip()
        except OSError as exc:
            self.keep(command, None, None, str(exc), None)
            raise HostError("{}: {} did not end: {}".format(
                self.name, operation, exc)) from None
        self.keep(command, None, out, err, status)
        if check and status != 0:
            raise HostError("{}: {} {} failed with status {}{}".format(
                self.name, operation, path, status,
                ": " + err.splitlines()[0][:200] if err else ""))
        return status, out

    def run_on_many(self, operation, paths):
        """
        _method_: `mast_linux.host.Host.run_on_many(self, operation,
        paths)`

        Run the operation `operation` (a key of `BATCH_OPERATIONS`) with
        `paths` as its arguments, in one SSH command. The caller has
        checked the paths. Returns `(status, output)`.
        """
        command = "sh -c {} sh {}".format(
            shlex.quote(BATCH_OPERATIONS[operation]),
            " ".join(shlex.quote(p) for p in paths))
        checkpoint()
        _, stdout, stderr = self.client.exec_command(command,
                                                     timeout=self.timeout)
        try:
            out = stdout.read().decode("utf-8", "replace")
            status = stdout.channel.recv_exit_status()
            err = stderr.read().decode("utf-8", "replace")
        except OSError as exc:
            self.keep(command, None, None, str(exc), None)
            raise HostError("{}: {} did not end: {}".format(
                self.name, operation, exc)) from None
        self.keep(command, None, out, err, status)
        return status, out

    def run_test(self, test, remote, number, seconds):
        """
        _method_: `mast_linux.host.Host.run_test(self, test, remote,
        number, seconds)`

        Run the network test `test` (a key of `TESTS`) towards `remote`
        (a host name or an address that the caller checked). Returns
        `(status, output)`.
        """
        command = "sh -c {} sh {} {} {}".format(
            shlex.quote(TESTS[test]), shlex.quote(str(remote)),
            shlex.quote(str(int(number))), shlex.quote(str(int(seconds))))
        status, out, err = self.exchange(command,
                                         timeout=max(30, int(seconds) + 20))
        return status, (out + err).decode("utf-8", "replace")

    def exchange(self, command, data=None, timeout=None, data_is=None,
                 show_data=False, output_is=None, out_file=None,
                 out_limit=None):
        """
        _method_: `mast_linux.host.Host.exchange(self, command,
        data=None, timeout=None, data_is=None, show_data=False,
        output_is=None, out_file=None, out_limit=None)`

        Run `command`, which a module of the plugin made from a fixed
        script and quoted arguments (`mast_linux.privileged`), with
        `data` (bytes) on its input. Returns `(status, stdout, stderr)`,
        all output as bytes. With `out_file` (a binary file), the output
        is written to it in parts as it comes, not kept in memory, and
        `stdout` is `b""`. `data` can be a binary file too: it is sent
        from its start, in parts.

        With `out_file`, `out_limit` is the most bytes that the command
        may write: past it, the command is stopped (its channel closed)
        and `OutputTooLarge` is raised. What it wrote stays in `out_file`.

        The history of the job keeps the command, its input, its output
        and its status (`mast.jobs.transcript`). The input can hold a
        password or the contents of a file: it is kept only with
        `show_data`, else only its size and what it is (`data_is`). With
        `output_is` (the contents of files), only the size of the output
        is kept.
        """
        checkpoint()
        stdin, stdout, stderr = self.client.exec_command(
            command, timeout=timeout or self.timeout)
        streamed = data is not None and hasattr(data, "read")
        if streamed:
            data.seek(0, os.SEEK_END)
            given = transcript.hidden(None, data_is or "the input of the "
                                      "command", size=data.tell())
            data.seek(0)
        else:
            given = None if data is None else data if show_data else \
                transcript.hidden(data, data_is or "the input of the "
                                  "command")
        try:
            if streamed:
                while True:
                    chunk = data.read(1 << 20)
                    if not chunk:
                        break
                    stdin.write(chunk)
            elif data is not None:
                stdin.write(data)
            stdin.channel.shutdown_write()
            size = 0
            if out_file is None:
                out = stdout.read()
                size = len(out)
            else:
                out = b""
                while True:
                    chunk = stdout.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    if out_limit is not None and size > out_limit:
                        # The host is not waited for: it would write on
                        stdout.channel.close()
                        self.keep(command, given, transcript.hidden(
                            None, output_is or "the output", size=size),
                            "stopped: more than {} bytes".format(out_limit),
                            None)
                        raise OutputTooLarge(
                            "{}: the command wrote more than {} bytes; it "
                            "was stopped".format(self.name, out_limit))
                    out_file.write(chunk)
            err = stderr.read()
            status = stdout.channel.recv_exit_status()
        except OSError as exc:
            self.keep(command, given, None, str(exc), None)
            raise HostError("{}: did not end: {}".format(
                self.name, exc)) from None
        if out_file is not None:
            kept_out = transcript.hidden(None, output_is or "the output",
                                         size=size)
        else:
            kept_out = transcript.hidden(out, output_is) if output_is else out
        self.keep(command, given, kept_out, err, status)
        return status, out, err

    def keep(self, command, stdin, stdout, stderr, status):
        """
        _method_: `mast_linux.host.Host.keep(self, command, stdin,
        stdout, stderr, status)`

        Keep a command that ran on the host in the history of the job
        (`mast.jobs.transcript`). `status` None: it did not end.
        """
        transcript.add(self.name, "SSH", command, [
            ("command", command), ("stdin", stdin), ("stdout", stdout),
            ("stderr", stderr),
            ("exit status", "did not end" if status is None else status)])

    def close(self):
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def connect(target, username, password=None, identity=None, warn=None,
            timeout=None):
    """
    _function_: `mast_linux.host.connect(target, username, password=None,
    identity=None, warn=None, timeout=None)`

    Log in to the registered target `target` (a `mast.registry.Target`)
    over SSH, with `password` or `identity` (an `SSHIdentity`), and
    return a `Host`. `warn` is called with a message when the host key
    is not checked. `timeout` (seconds) shortens the `connect_timeout`
    of the target.
    """
    import paramiko
    from mast import trust
    from mast.config import get_config
    checkpoint()
    found = target.trust_for("ssh")
    try:
        auto_add = get_config("ssh.conf").getboolean("ssh", "auto_add_keys")
    except Exception:
        auto_add = False
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(trust.host_key_policy(
        target.name,
        pinned=found.pin if found is not None else None,
        review=found.review if found is not None else None,
        registered=True, auto_add=auto_add, warn=warn))
    limit = timeout
    timeout = int(target.attr("connect_timeout", 15))
    if limit is not None:
        timeout = max(min(timeout, limit), 0.1)
    try:
        client.connect(
            target.address, port=int(target.attr("ssh_port", 22)),
            username=username, password=password,
            pkey=load_key(identity) if identity is not None else None,
            timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
            allow_agent=False, look_for_keys=False)
    except BaseException:
        client.close()
        raise
    return Host(target.name, client, int(target.attr("command_timeout", 30)),
                username=username)
