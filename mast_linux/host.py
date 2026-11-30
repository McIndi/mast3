# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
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
under a permitted root, quoted), and nothing else: there is no way to
give it a command line. Before each connection and each
operation the request guard of the job is asked (`mast.cli.checkpoint`),
so that a job that was cancelled or revoked sends nothing more.
"""
import io
import posixpath
import shlex

from mast.cli import checkpoint

__all__ = ["OPERATIONS", "PATH_OPERATIONS", "Host", "connect", "load_key",
           "HostError", "checked_path", "MISSING_TOOL"]

# The only things that the plugin runs on a host
OPERATIONS = {
    "os-release": "cat /etc/os-release",
    "kernel": "uname -r",
    "uptime": "cat /proc/uptime",
    "loadavg": "cat /proc/loadavg",
    "meminfo": "cat /proc/meminfo",
    "true": "true",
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

    def __init__(self, name, client, timeout):
        self.name = name
        self.client = client
        self.timeout = timeout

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
        except OSError as exc:
            raise HostError("{}: {} did not end: {}".format(
                self.name, operation, exc)) from None
        if status != 0:
            err = stderr.read().decode("utf-8", "replace").strip()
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
        except OSError as exc:
            raise HostError("{}: {} did not end: {}".format(
                self.name, operation, exc)) from None
        if check and status != 0:
            err = stderr.read().decode("utf-8", "replace").strip()
            raise HostError("{}: {} {} failed with status {}{}".format(
                self.name, operation, path, status,
                ": " + err.splitlines()[0][:200] if err else ""))
        return status, out

    def close(self):
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def connect(target, username, password=None, identity=None, warn=None):
    """
    _function_: `mast_linux.host.connect(target, username, password=None,
    identity=None, warn=None)`

    Log in to the registered target `target` (a `mast.registry.Target`)
    over SSH, with `password` or `identity` (an `SSHIdentity`), and
    return a `Host`. `warn` is called with a message when the host key
    is not checked.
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
    timeout = int(target.attr("connect_timeout", 15))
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
    return Host(target.name, client, int(target.attr("command_timeout", 30)))
