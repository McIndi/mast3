# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.trust`

How MAST checks that it talks to the right target before it sends a
credential: the TLS certificate or the SSH host key of each endpoint of
a target (see `mast.registry.Trust`).

A TLS endpoint has a mode:

* `ca`: The certificate must be signed by a trusted authority (the
`ca_bundle` of the endpoint, or the trust store of the system) and be
for the address of the target.
* `pin`: The SHA-256 of the certificate must be its pin, which
`mast targets pin` stored. This is for self-signed certificates.
* `none`: Nothing is checked. A stored credential is never sent this
way.

An SSH endpoint is checked by its pinned host key, see
`host_key_policy`. An endpoint that is marked for review (its address
or port changed since it was pinned) is not connected to at all.

An address that is not registered is checked as `ca`, or not at all
with `--no-check-hostname` (`tls="none"`).

The checks happen after the connection is made and before the request
is sent, so no credential leaves MAST for a certificate or a host key
that does not match.

A job that uses a stored credential runs inside `stored_credential()`
(of `mast.cli.results`). Then `none` and plain `http` are refused, and
so is SSH to an endpoint without a pinned host key.
"""
import base64
import hashlib
import hmac
import http.client
import io
import re
import socket
import time
import ssl
import urllib.error
import urllib.parse
from dataclasses import dataclass

from mast.cli.results import stored_credential, using_stored_credential

__all__ = [
    "DeadlineExceeded",
    "TLSError", "PinMismatch", "NotPinned", "Refused", "HostKeyMismatch",
    "Policy", "policy_for", "context_for", "check_peer", "post", "get",
    "stored_credential", "using_stored_credential", "fingerprint",
    "normalize_fingerprint", "fetch_certificate", "describe_certificate",
    "ssh_fingerprint", "normalize_ssh_pin", "fetch_host_key",
    "host_key_policy", "preview", "NeedsReview", "MODES", "port_of",
]

MODES = ("ca", "pin", "none")




def _pin_command(name, endpoint):
    """The end of the message of a mismatch: how to pin again."""
    if not endpoint:
        return "."
    return ": mast targets pin -n {} -e {}".format(name, endpoint)


class TLSError(ConnectionError):
    """A connection that MAST refuses, before any credential is sent."""


class PinMismatch(TLSError):
    """The certificate is not the one that was pinned."""

    def __init__(self, name, expected, got, endpoint=None):
        self.name = name
        self.expected = expected
        self.got = got
        self.endpoint = endpoint
        super().__init__(
            "The certificate of {} changed (expected {}, got {}). An admin "
            "must check it and pin again{}".format(
                name, expected, got, _pin_command(name, endpoint)))


class HostKeyMismatch(TLSError):
    """The SSH host key is not the one that was pinned."""

    def __init__(self, name, expected, got, endpoint=None):
        self.name = name
        self.expected = expected
        self.got = got
        self.endpoint = endpoint
        super().__init__(
            "The SSH host key of {} changed (expected {}, got {}). An admin "
            "must check it and pin again{}".format(
                name, expected, got, _pin_command(name, endpoint)))


class NotPinned(TLSError):
    """A pin is needed, and there is none."""


class Refused(TLSError):
    """A connection that would send a stored credential unchecked."""


class NeedsReview(TLSError):
    """The pin of the endpoint must be reviewed before MAST connects to
    it: the address or the port changed since it was pinned."""

    def __init__(self, name, endpoint, reason):
        self.name = name
        self.endpoint = endpoint
        super().__init__(
            "The pin of {} ({}) must be reviewed before MAST connects: {}. "
            "An admin must check it, then run mast targets pin -n {} -e {} "
            "(or mast targets review to keep the pin).".format(
                name, endpoint, reason, name, endpoint))


@dataclass(frozen=True)
class Policy:
    """
    _class_: `mast.trust.Policy`

    How to check one TLS endpoint: `mode` (one of `MODES`), the PEM
    `ca_bundle` for `ca` (None: the trust store of the system), the
    `pin_sha256` for `pin`, the `name` of the target and its `endpoint`
    for the messages, and `review`, why its pin must be reviewed first.
    `registered` is True for a target of the registry.
    """
    mode: str = "ca"
    name: str = ""
    ca_bundle: str | None = None
    pin_sha256: str | None = None
    registered: bool = False
    endpoint: str = ""
    scope: str = ""
    review: str | None = None


def policy_for(name, target=None, tls=None, endpoint=None, scope=""):
    """
    _function_: `mast.trust.policy_for(name, target=None, tls=None,
    endpoint=None, scope="")`

    Return the `Policy` for the TLS endpoint `endpoint` of the target
    `name`. `target` is its `mast.registry.Target`, or None if it is not
    registered. `tls` is what the caller asks for: None (what the
    registry says, or `ca` for an unregistered address), or one of
    `MODES`.

    `tls="none"` (`--no-check-hostname`) does not turn off a pin: a
    pinned certificate is always checked, as checking it works for a
    self-signed certificate too.
    """
    if tls is not None and tls not in MODES:
        raise ValueError("tls is one of {}".format(", ".join(MODES)))
    trust = None if target is None or endpoint is None \
        else target.trust_for(endpoint, scope)
    if trust is None:
        mode = tls or "ca"
        return Policy(mode=mode, name=name, endpoint=endpoint or "",
                      scope=scope, registered=target is not None)
    mode = trust.mode or "ca"
    if tls == "none" and mode != "pin":
        mode = "none"
    elif tls in ("ca", "pin"):
        mode = tls
    return Policy(mode=mode, name=name, ca_bundle=trust.ca_bundle,
                  pin_sha256=trust.pin, registered=True, endpoint=endpoint,
                  scope=scope, review=trust.review)


def _check_allowed(policy, scheme="https"):
    if policy.review:
        raise NeedsReview(policy.name, policy.endpoint, policy.review)
    if not using_stored_credential():
        return
    if scheme != "https":
        raise Refused(
            "A stored credential is never sent to {} without TLS ({}). "
            "Set the SOMA scheme to https.".format(policy.name, scheme))
    if policy.mode == "none":
        raise Refused(
            "A stored credential is never sent to {} without checking its "
            "certificate. Pin it (mast targets pin -n {}) or give it a "
            "certificate that MAST trusts.".format(policy.name, policy.name))


def context_for(policy):
    """
    _function_: `mast.trust.context_for(policy)`

    Return the `ssl.SSLContext` for `policy`. For `pin` and `none` the
    context checks nothing; `check_peer` checks the pin.
    """
    if policy.mode == "ca":
        if policy.ca_bundle:
            return ssl.create_default_context(cadata=policy.ca_bundle)
        return ssl.create_default_context()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def fingerprint(der):
    """The SHA-256 of a DER certificate, as 64 lowercase hex digits."""
    return hashlib.sha256(der).hexdigest()


_HEX = re.compile(r"^[0-9a-f]{64}$")


def normalize_fingerprint(text):
    """
    Return the SHA-256 fingerprint `text` (hex, with or without colons
    or spaces, in either case) as 64 lowercase hex digits. Raises
    ValueError for anything else.
    """
    value = re.sub(r"[\s:]", "", str(text or "")).lower()
    if value.startswith("sha256="):
        value = value[len("sha256="):]
    if not _HEX.match(value):
        raise ValueError(
            "A SHA-256 fingerprint is 64 hex digits (colons are allowed): "
            "{!r}".format(text))
    return value


def check_peer(sock, policy):
    """
    _function_: `mast.trust.check_peer(sock, policy)`

    For `pin`, raise `PinMismatch` unless the certificate of the TLS
    socket `sock` is the pinned one, and `NotPinned` if there is no pin.
    Call it after the handshake and before anything is sent.
    """
    if policy.mode != "pin":
        return
    if not policy.pin_sha256:
        raise NotPinned(
            "The TLS check of {} is pin, but no certificate is pinned. Pin "
            "it with mast targets pin -n {}.".format(policy.name, policy.name))
    der = sock.getpeercert(binary_form=True)
    got = fingerprint(der or b"")
    expected = normalize_fingerprint(policy.pin_sha256)
    if not hmac.compare_digest(got, expected):
        _flag_mismatch(policy, got)
        raise PinMismatch(policy.name, expected, got, policy.endpoint)


def _flag_mismatch(policy, got):
    """Remember the mismatch in the registry, for the web UI."""
    if not policy.registered or not policy.endpoint:
        return
    try:
        # Imported here: the registry uses the job database
        from mast import registry
        registry.flag_mismatch(policy.name, policy.endpoint, got,
                               policy.scope)
    except Exception:
        # The mismatch is reported to the caller anyway
        pass


def _split(url):
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return parts.scheme, parts.hostname, parts.port, path


class DeadlineExceeded(urllib.error.URLError):
    """
    _class_: `mast.trust.DeadlineExceeded`

    The answer took longer than the whole request may (`deadline`),
    although each read came within `timeout`: a server that sends a
    little at a time.
    """


def _read(connection, response, deadline_at, deadline):
    """The body of `response`, read in parts; `DeadlineExceeded` once
    `deadline_at` (a monotonic time) has passed."""
    if deadline_at is None:
        return response.read()
    parts = []
    while True:
        left = deadline_at - time.monotonic()
        if left <= 0:
            raise DeadlineExceeded(
                "the answer took more than {} seconds in all (the "
                "deadline of the request), although its parts kept "
                "coming".format(deadline))
        if connection.sock is not None:
            connection.sock.settimeout(min(left, connection.timeout or left))
        # read1: what has come, not 64 KB (which a drip would take
        # longer than any deadline to fill)
        part = response.read1(65536)
        if not part:
            return b"".join(parts)
        parts.append(part)


def _request(policy, method, url, body=None, headers=None, timeout=None,
             deadline=None):
    """Connect, check the certificate, then send. Return the answer as
    bytes; an HTTP error status raises `urllib.error.HTTPError`, as
    `urllib.request.urlopen` does. `timeout` is for each connect and
    read; `deadline`, if given, for the whole request
    (`DeadlineExceeded`)."""
    deadline_at = None if not deadline else time.monotonic() + deadline
    scheme, host, port, path = _split(url)
    _check_allowed(policy, scheme)
    if timeout is None:
        timeout = socket.getdefaulttimeout()
    if scheme == "https":
        connection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=context_for(policy))
    elif scheme == "http":
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    else:
        raise ValueError("The scheme is https or http: {!r}".format(url))
    try:
        try:
            connection.connect()
        except OSError as exc:
            raise urllib.error.URLError(exc)
        if scheme == "https":
            check_peer(connection.sock, policy)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            data = _read(connection, response, deadline_at, deadline)
        except DeadlineExceeded:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise urllib.error.URLError(exc)
        if response.status >= 400:
            raise urllib.error.HTTPError(
                url, response.status, response.reason, response.headers,
                io.BytesIO(data))
        return response.status, data
    finally:
        connection.close()


def post(policy, url, body, headers=None, timeout=None, deadline=None):
    """
    _function_: `mast.trust.post(policy, url, body, headers=None,
    timeout=None, deadline=None)`

    POST `body` to `url`, checked as `policy` says, and return the
    body of the answer. `timeout` is for each read, `deadline` for the
    whole request (`DeadlineExceeded`).
    """
    return _request(policy, "POST", url, body, headers, timeout,
                    deadline)[1]


def get(policy, url, headers=None, timeout=None):
    """
    _function_: `mast.trust.get(policy, url, headers=None, timeout=None)`

    GET `url`, checked as `policy` says. Return `(status, body)`.
    """
    return _request(policy, "GET", url, None, headers, timeout)


def fetch_certificate(host, port, timeout=30):
    """
    _function_: `mast.trust.fetch_certificate(host, port, timeout=30)`

    Connect to `host:port` without checking anything and return the
    DER certificate that it shows. Nothing is sent but the TLS
    handshake.
    """
    context = context_for(Policy(mode="none"))
    with socket.create_connection((host, int(port)), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as sock:
            return sock.getpeercert(binary_form=True)


def describe_certificate(der):
    """
    _function_: `mast.trust.describe_certificate(der)`

    Return the subject, issuer, validity and SHA-256 of a DER
    certificate as a dict of strings.
    """
    from cryptography import x509
    cert = x509.load_der_x509_certificate(der)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "self_signed": cert.subject == cert.issuer,
        "sha256": fingerprint(der),
    }


# SSH host keys
# =============


def ssh_fingerprint(key_type_and_base64):
    """
    Return the OpenSSH fingerprint (`SHA256:<base64 without padding>`)
    of a host key given as `"<type> <base64>"`.
    """
    parts = str(key_type_and_base64).split()
    if len(parts) < 2:
        raise ValueError("A host key is '<type> <base64>'")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise ValueError("The host key is not base64")
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


_SSH_FP = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def normalize_ssh_pin(text):
    """
    Return the pin of an SSH host key as it is stored: `"<type>
    <base64>"` for a key, or `SHA256:...` for an OpenSSH fingerprint.
    Raises ValueError for anything else.
    """
    value = str(text or "").strip()
    if value.startswith("SHA256:"):
        value = value.rstrip("=")
        if not _SSH_FP.match(value):
            raise ValueError(
                "An SSH fingerprint is SHA256: and 43 base64 characters, as "
                "ssh-keygen -l shows it: {!r}".format(text))
        return value
    parts = value.split()
    ssh_fingerprint(value)
    return "{} {}".format(parts[0], parts[1])


def _ssh_pin_fingerprint(pin):
    pin = normalize_ssh_pin(pin)
    return pin if pin.startswith("SHA256:") else ssh_fingerprint(pin)


def fetch_host_key(host, port, timeout=30):
    """
    _function_: `mast.trust.fetch_host_key(host, port, timeout=30)`

    Connect to the SSH server `host:port` and return its host key as
    `"<type> <base64>"`. Only the key exchange happens: there is no
    login.
    """
    import paramiko
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return "{} {}".format(key.get_name(), key.get_base64())
    finally:
        transport.close()
        sock.close()


def host_key_policy(name, pinned=None, registered=False, auto_add=True,
                    warn=None, endpoint="ssh", review=None, scope=""):
    """
    _function_: `mast.trust.host_key_policy(name, pinned=None,
    registered=False, auto_add=True, warn=None, endpoint="ssh",
    review=None, scope="")`

    Return the paramiko `MissingHostKeyPolicy` for the SSH endpoint
    `endpoint` of the target `name`. paramiko asks it after the key
    exchange and before the login, so a key that is refused never gets
    a password.

    * With `review` (the endpoint is marked for review), every key is
    refused (`NeedsReview`).
    * With `pinned` (the pin of the endpoint), only that key is
    accepted; another one raises `HostKeyMismatch`.
    * Without a pin and inside `stored_credential()`, the connection is
    refused (`NotPinned`).
    * Otherwise any key is accepted if `auto_add` (`auto_add_keys` of
    ssh.conf), and `warn` is called with a message; if not, the key is
    refused.
    """
    import paramiko

    class PinnedHostKeyPolicy(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            got = ssh_fingerprint("{} {}".format(key.get_name(), key.get_base64()))
            if review:
                raise NeedsReview(name, endpoint, review)
            if pinned:
                expected = _ssh_pin_fingerprint(pinned)
                if not hmac.compare_digest(got, expected):
                    _flag_mismatch(Policy(name=name, registered=registered,
                                          endpoint=endpoint, scope=scope),
                                   got)
                    raise HostKeyMismatch(name, expected, got, endpoint)
                return
            if using_stored_credential():
                raise NotPinned(
                    "A stored credential is never sent over SSH to {} before "
                    "its host key is pinned. Pin it with mast targets pin "
                    "-n {} -e {}.".format(name, name, endpoint))
            if not auto_add:
                raise paramiko.SSHException(
                    "The SSH host key of {} is not pinned ({}), and "
                    "auto_add_keys of ssh.conf is false.".format(name, got))
            if warn is not None:
                warn("The SSH host key of {} is not checked ({}). Pin it with "
                     "mast targets pin -n {} -e {}.".format(
                         name, got, name, endpoint))

    return PinnedHostKeyPolicy()


# Pinning
# =======


def preview(target, endpoints=None, timeout=15):
    """
    _function_: `mast.trust.preview(target, endpoints=None, timeout=15)`

    Connect to the endpoints of the target `target` (a
    `mast.registry.Target`; all of them, or the names in `endpoints`)
    and return, by name, what an admin must see before pinning each:

    * TLS: the subject, issuer, validity and `sha256` of its
    certificate (see `describe_certificate`);
    * SSH: the `type`, the `key` (`"<type> <base64>"`) and the OpenSSH
    `fingerprint` of its host key.

    Each also has its `protocol`, `scope` and `port`. One that cannot be
    read is `{"error": "..."}` instead. No credential is sent.
    """
    found = {}
    host = target.address.strip("[]")
    for trust in target.trust:
        label = trust.endpoint if not trust.scope else "{}/{}".format(
            trust.scope, trust.endpoint)
        if endpoints is not None and trust.endpoint not in endpoints \
                and label not in endpoints:
            continue
        port = port_of(target, trust)
        if port is None:
            found[label] = {"error": "The port of {} is not set ({}).".format(
                label, trust.port_attribute)}
            continue
        try:
            if trust.protocol == "ssh":
                key = fetch_host_key(host, port, timeout)
                found[label] = {"type": key.split()[0], "key": key,
                                "fingerprint": ssh_fingerprint(key)}
            else:
                found[label] = describe_certificate(
                    fetch_certificate(host, port, timeout))
        except Exception as exc:
            found[label] = {"error": "Could not read the {} of {}:{}: {}: "
                                     "{}".format(
                                         "SSH host key" if trust.protocol ==
                                         "ssh" else "certificate", host, port,
                                         type(exc).__name__, exc)}
            continue
        found[label].update(protocol=trust.protocol, scope=trust.scope,
                            endpoint=trust.endpoint, port=port)
    return found


def port_of(target, trust):
    """
    _function_: `mast.trust.port_of(target, trust)`

    The port of an endpoint of a `mast.registry.Target` (`trust`, one of
    `target.trust`): for an endpoint of an extension, the value of its
    entry, else the default of the extension's kind. None if it has
    none.
    """
    if not trust.port_attribute:
        return None
    if not trust.scope:
        value = target.attr(trust.port_attribute)
    else:
        kind, _, entry = trust.scope.partition(":")
        extension = target.extension(kind, entry)
        value = None if extension is None else \
            extension.attributes.get(trust.port_attribute)
        if value is None:
            # Imported here: mast.plugins needs nothing of a home
            from mast import plugins
            found = plugins.schema(kind).get(trust.port_attribute)
            value = None if found is None else found.default
    return None if value is None else int(value)
