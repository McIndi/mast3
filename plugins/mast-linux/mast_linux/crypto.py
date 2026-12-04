# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.crypto`

The crypto collector of the Linux plugin (`linux.files`):
`mast linux collect-crypto` reads the named certificate sources of a
host over SSH and keeps one snapshot with core's writer
(`mast.crypto.writer`). `mast crypto inventory` runs it for each Linux
host.

A source (the attribute `cert_sources`, one absolute path per line) is a
directory, whose files are read, or one file. It must be under a
permitted root (`cert_roots`), or it is a problem of the snapshot. For
each file, with the fixed operations of `mast_linux.host`:

* its certificates are extracted on the host (`openssl`), and only they
leave it: one is a `certificate`; several are a `trust-store` (a CA
bundle) that `contains` them. A DER file is read too.
* a file that looks like a certificate (a PEM header, or a name that
ends in `.crt`, `.cer` or `.der`) but has none that can be read is a
problem of the snapshot. A file in two sources (a directory and the
file itself) is read once, in the first.
* a file with a private key (`grep -q`, which says only yes or no) is a
`private-key`, known by its metadata only: path, owner, group, mode,
size, and whether the user of MAST can read it. A key file that MAST
cannot read is known by its name (`.key`). Its algorithm and size are
`not collected`, unless its file also holds its certificate.

Each certificate and key is `stored-in` the `file` asset of its source,
and its scope is the source. Nothing secret leaves the host: no key, no
content of a file that holds one.

The explicit TLS endpoints (`tls_endpoints`: `host:port` or a port,
then the SNI name) are read from MAST, as a client: each is a
`listener` that `uses` a `tls-server`, which `presents` its
certificate: one of the sources if the fingerprint is the same, else a
certificate seen on the wire. Its protocols, ciphers and groups are
`not collected`: one handshake says what was negotiated (kept in its
native record), not what the server allows; `mast crypto probe` sees
that, on the ports that `ports` gives it, with their SNI names. An
endpoint that cannot be reached is `down`, and a problem.
"""
import posixpath
import re
from datetime import datetime, timezone

from mast_linux import host as hosts

__all__ = ["COLLECTOR", "collect", "sources_of", "roots_of", "endpoints_of",
           "ports", "DEFAULT_ROOTS"]

COLLECTOR = "linux.files"

# The permitted roots when the host names none
DEFAULT_ROOTS = ("/etc/ssl", "/etc/pki", "/etc/letsencrypt", "/etc/nginx",
                 "/etc/httpd", "/etc/apache2",
                 "/usr/local/share/ca-certificates")

# A file that MAST cannot read is taken for a key by its name
_KEY_NAME = re.compile(r"(\.key|[-_.]key\.pem|privkey[^/]*\.pem)$", re.I)
# A file that may be a DER certificate: read as one only if its name says
_DER_NAME = re.compile(r"\.(der|cer|crt)$", re.I)
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----\s+(.+?)\s+"
                  r"-----END CERTIFICATE-----", re.S)


def _now():
    return datetime.now(timezone.utc)


def _lines(text):
    return [line.strip() for line in (text or "").splitlines()
            if line.strip() and not line.strip().startswith("#")]


def sources_of(target):
    """
    _function_: `mast_linux.crypto.sources_of(target)`

    The certificate sources of a host (`cert_sources`), in order and
    without repeats.
    """
    found = []
    for line in _lines(target.attr("cert_sources")):
        if line not in found:
            found.append(line)
    return found


def endpoints_of(target):
    """
    _function_: `mast_linux.crypto.endpoints_of(target)`

    The explicit TLS endpoints of a host (`tls_endpoints`), as `[(host,
    port, server_name)]`, in order and without repeats. A line is
    `host:port` (`[address]:port` for IPv6) or a port of the host's own
    address, then the SNI name, if any. Raises `ValueError` for a line
    that is not one.
    """
    found = []
    for line in _lines(target.attr("tls_endpoints")):
        parts = line.split()
        if len(parts) > 2:
            raise ValueError("{!r} is not host:port [server name]".format(
                line))
        where, name = parts[0], parts[1] if len(parts) == 2 else None
        if where.isdigit():
            host, port = target.address, where
        else:
            host, sep, port = where.rpartition(":")
            host = host.strip("[]")
            if not sep or not host:
                raise ValueError("{!r} is not host:port [server name]"
                                 .format(line))
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError("{!r} has no port from 1 to 65535".format(line))
        item = (host, int(port), name)
        if item not in found:
            found.append(item)
    return found


def _endpoint_label(host, port, name):
    where = "[{}]:{}".format(host, port) if ":" in host else \
        "{}:{}".format(host, port)
    return "{} ({})".format(where, name) if name else where


def ports(target, snapshot_id):
    """
    _function_: `mast_linux.crypto.ports(target, snapshot_id)`

    The TLS ports of a host for `mast crypto probe`
    (`mast.plugins.Collector.ports`): its explicit TLS endpoints, each
    with its SNI name. The snapshot is not needed: the endpoints are the
    host's attributes.
    """
    try:
        endpoints = endpoints_of(target)
    except ValueError:
        return []
    return [(host, port, {"kind": "listener", "domain": "",
                          "class": "tls-listener",
                          "name": _endpoint_label(host, port, name),
                          "server_name": name})
            for host, port, name in endpoints]


def roots_of(target):
    """
    _function_: `mast_linux.crypto.roots_of(target)`

    The permitted roots of a host (`cert_roots`), or `DEFAULT_ROOTS`.
    """
    return _lines(target.attr("cert_roots")) or list(DEFAULT_ROOTS)


# Where the links of a trust store point (/etc/ssl/certs/*.pem are
# links into /usr/share/ca-certificates): a file whose real path is in
# one of these, or under a permitted root, is read; a link to anywhere
# else is a problem of the snapshot, and is not read
TRUST_STORES = ("/usr/share/ca-certificates", "/usr/local/share/ca-certificates",
                "/etc/ssl", "/etc/pki", "/usr/share/pki",
                "/etc/ca-certificates")

# How many files one SSH command inspects
INSPECT_BATCH = 200


def _under(path, folders):
    return any(path == f or path.startswith(f.rstrip("/") + "/")
               for f in folders if f)


def _scan(text):
    """The output of the operation scan: `(roots, files, skipped)`:
    the real path of each root, `[(path, real path, owner, group,
    mode, size)]`, and how many lines could not be read (a name with a
    tab or a line break)."""
    roots, files, skipped = {}, [], 0
    # Not splitlines(): it also breaks a line at \036, the mark of a root
    for line in (text or "").split("\n"):
        line = line.rstrip("\r")
        if not line:
            continue
        if line.startswith("\036ROOT\t"):
            parts = line[1:].split("\t")
            if len(parts) == 3:
                roots[parts[1]] = parts[2]
            continue
        parts = line.split("\t")
        if len(parts) != 6 or not parts[4].isdigit():
            skipped += 1
            continue
        path, real, owner, group, mode, size = parts
        files.append((path, real or path, owner, group, mode.zfill(3)[-4:],
                      int(size) if size.isdigit() else None))
    return roots, sorted(files), skipped


def _inspected(text):
    """The output of the operation inspect, by path: `(flags, PEM
    text, DER text)`."""
    found, path, lines = {}, None, []

    def keep():
        if path is None:
            return
        flags = lines[0] if lines else "-"
        rest = "\n".join(lines[1:])
        pem, _, der = rest.partition("\035")
        found[path] = (flags, pem, der)
    for line in (text or "").split("\n"):
        if line.startswith("\036"):
            keep()
            path, lines = line[1:], []
        elif path is not None:
            lines.append(line)
    keep()
    return found


def _der_certificates(text):
    import base64
    return [base64.b64decode("".join(body.split()))
            for body in _PEM.findall(text or "")]


class _Collector(object):

    def __init__(self, host):
        self.host = host
        self.assets, self.certificates, self.keys = [], [], []
        self.tls, self.endpoints = [], []
        self.relations, self.problems = [], []
        self.der = False
        # The files already read, by path: a file in two sources (a
        # directory and the file itself) is read once, in the first
        self.seen = set()

    def problem(self, scope, reason, path=None):
        self.problems.append({"scope": scope, "object": path,
                              "reason": reason[:500]})

    def asset(self, key, role, scope, name, **values):
        self.assets.append(dict({"key": key, "role": role, "scope": scope,
                                 "name": name, "facts_missing": {}},
                                **values))
        return key

    def source(self, source, roots):
        try:
            source = hosts.checked_path(source, roots)
        except ValueError as exc:
            self.problem(source, "not read: {}".format(exc))
            return
        status, out = self.host.run_on_many("scan", [source] + list(roots))
        real_roots, files, skipped = _scan(out)
        if status == hosts.MISSING_TOOL:
            self.problem(source, "not read: find is not installed")
            return
        if status != 0 and not files:
            self.problem(source, "not read: it is missing, or the user of "
                                 "MAST cannot list it")
            return
        if status != 0:
            self.problem(source, "some files of it could not be listed")
        if skipped:
            self.problem(source, "{} file(s) not read: a name with a tab or "
                                 "a line break".format(skipped))
        home = self.asset("source:" + source, "file", source, source,
                          state="enabled", native_class="source",
                          native={"path": source, "files": len(files)})
        allowed = list(roots) + list(real_roots.values()) + list(TRUST_STORES)
        todo = []
        for path, real, owner, group, mode, size in files:
            if path in self.seen:
                continue
            self.seen.add(path)
            if not _under(real, allowed):
                # A link out of the roots (the roots are checked as the
                # paths say; a link can name any file of the host)
                self.problem(source, "not read: a link to {}, outside the "
                                     "permitted roots".format(real), path)
                continue
            todo.append((path, owner, group, mode, size))
        for start in range(0, len(todo), INSPECT_BATCH):
            batch = todo[start:start + INSPECT_BATCH]
            _, out = self.host.run_on_many(
                "inspect", [path for path, *_ in batch])
            found = _inspected(out)
            for path, owner, group, mode, size in batch:
                self.file(home, source, path, owner, group, mode, size,
                          found.get(path, ("-", "", "")))

    def file(self, home, source, path, owner, group, mode, size, found):
        """One file, with what the operation inspect found in it:
        `(flags, PEM text, DER text)`."""
        flags, pem, der_text = found
        readable = "R" in flags
        meta = {"path": path, "owner": owner, "group": group, "mode": mode,
                "size": size, "readable": readable}
        name = posixpath.basename(path) or path
        has_key = "K" in flags if readable else bool(_KEY_NAME.search(path))
        certs = []
        self.der = False
        if readable and "O" not in flags:
            self.problem(source, "certificates not read: openssl is not "
                                 "installed", path)
        elif readable:
            certs = _der_certificates(pem)
            if not certs and der_text:
                certs = _der_certificates(der_text)
                self.der = bool(certs)
        if not readable and not has_key:
            self.problem(source, "the user of MAST cannot read it", path)
            return
        if readable and not certs and "O" in flags and (
                _DER_NAME.search(path) or "C" in flags):
            # It looks like a certificate, but none could be read: the
            # snapshot must not look complete
            self.problem(source, "no certificate could be read from it "
                                 "(malformed?)", path)
        parsed = []
        for der in certs:
            from mast.crypto.certificates import parse
            try:
                parsed.append(parse(der))
            except Exception as exc:
                self.problem(source, "a certificate that cannot be read: "
                             "{}".format(str(exc)[:200]), path)
        cert_keys = []
        if len(parsed) > 1:
            bundle = self.asset("bundle:" + path, "trust-store", source, name,
                                state="enabled", native_class="pem-bundle",
                                native=dict(meta, certificates=len(parsed)))
            self.relations.append({"source": bundle, "target": home,
                                   "type": "stored-in"})
        for n, facts in enumerate(parsed):
            key = "cert:{}#{}".format(path, n)
            label = name if len(parsed) == 1 else "{} #{}".format(name, n + 1)
            self.asset(key, "certificate", source, label, state="enabled",
                       native_class="der-file" if self.der else "pem-file",
                       native=meta)
            self.certificates.append(dict(
                {k: facts.get(k) for k in (
                    "sha256", "subject", "issuer", "serial", "sig_alg",
                    "key_alg", "key_bits", "curve", "not_before",
                    "not_after", "sans", "self_signed")}, asset=key))
            if len(parsed) > 1:
                self.relations.append({"source": bundle, "target": key,
                                       "type": "contains"})
            else:
                self.relations.append({"source": key, "target": home,
                                       "type": "stored-in"})
            cert_keys.append((key, facts))
        if has_key:
            key = "key:" + path
            missing = {}
            values = {"location": "file", "path": path, "owner": owner,
                      "group": group, "mode": mode, "size": size}
            if len(cert_keys) == 1:
                # Its certificate is in the same file: its public key is
                # the certificate's
                certificate, facts = cert_keys[0]
                values.update(certificate=certificate,
                              algorithm=facts.get("key_alg"),
                              bits=facts.get("key_bits"),
                              curve=facts.get("curve"))
            else:
                missing = {"algorithm": "not collected",
                           "size": "not collected"}
            self.asset(key, "private-key", source, name, state="enabled",
                       facts_missing=missing, native_class="key-file",
                       native=meta)
            self.keys.append(dict(values, asset=key))
            self.relations.append({"source": key, "target": home,
                                   "type": "stored-in"})


def _endpoints(found, target, timeout):
    """Connect to each explicit TLS endpoint, as a client, and keep its
    listener, its TLS server and the certificate that it presents: one
    of the certificates of the sources if its fingerprint is one, else a
    certificate seen on the wire. One handshake says what was
    negotiated, not what the server allows: its protocols, ciphers and
    groups are `not collected` (the probe sees them)."""
    from mast.crypto.certificates import parse
    from mast.crypto.probe import handshake
    try:
        endpoints = endpoints_of(target)
    except ValueError as exc:
        found.problem("", "the TLS endpoints are not read: {}".format(exc))
        return
    # Each copy of a certificate in the sources, by its fingerprint
    by_sha = {}
    for item in found.certificates:
        by_sha.setdefault(item["sha256"], []).append(item["asset"])
    seen = {}
    for host, port, name in endpoints:
        label = _endpoint_label(host, port, name)
        where = "{}|{}|{}".format(host, port, name or "")
        native = {"host": host, "port": port, "server_name": name}
        listener = "listener:" + where
        try:
            answer = handshake(host, port, server_name=name,
                               timeout=timeout)
        except Exception as exc:
            reason = "{}: {}".format(type(exc).__name__, exc).splitlines()[0]
            found.asset(listener, "listener", "", label, state="down",
                        state_reason=reason[:300],
                        native_class="tls-listener", native=native)
            found.endpoints.append({"asset": listener, "address": host,
                                    "port": port})
            found.problem("", "not reached: {}".format(reason), label)
            continue
        server = "tls:" + where
        found.asset(listener, "listener", "", label, state="up",
                    native_class="tls-listener", native=native)
        found.asset(server, "tls-server", "", label, state="up",
                    facts_missing={"protocols": "not collected",
                                   "ciphers": "not collected",
                                   "groups": "not collected"},
                    native_class="tls-server", native=dict(
                        native, negotiated={
                            "protocol": answer.get("protocol"),
                            "cipher": answer.get("cipher"),
                            "group": answer.get("group")}))
        found.tls.append({"asset": server, "source": "observed"})
        found.endpoints.append({"asset": listener, "address": host,
                                "port": port, "tls": server})
        found.relations.append({"source": listener, "target": server,
                                "type": "uses"})
        chain = answer.get("chain") or []
        if not chain:
            continue
        try:
            facts = parse(chain[0])
        except Exception as exc:
            found.problem("", "its certificate cannot be read: {}".format(
                str(exc)[:200]), label)
            continue
        sha = facts["sha256"]
        certs = by_sha.get(sha) or ([seen[sha]] if sha in seen else [])
        if not certs:
            # Not in a source: the certificate seen on the wire
            cert = "seen:" + facts["sha256"]
            seen[facts["sha256"]] = cert
            found.asset(cert, "certificate", "", facts.get("subject") or
                        facts["sha256"][:16], state="enabled",
                        native_class="observed",
                        native={"seen_on": label})
            found.certificates.append(dict(
                {k: facts.get(k) for k in (
                    "sha256", "subject", "issuer", "serial", "sig_alg",
                    "key_alg", "key_bits", "curve", "not_before",
                    "not_after", "sans", "self_signed")}, asset=cert))
            certs = [cert]
        for cert in certs:
            found.relations.append({"source": server, "target": cert,
                                    "type": "presents"})


def collect(host, target, started_at=None):
    """
    _function_: `mast_linux.crypto.collect(host, target, started_at=None)`

    Read the certificate sources of the registered host `target` through
    `host` (a `mast_linux.host.Host` that is logged in), and return what
    was read as a `mast.crypto.records.Collected` dict.
    """
    from mast_linux.plugin import __version__
    from mast_linux import status
    found = _Collector(host)
    sources = sources_of(target)
    if not sources and not target.attr("tls_endpoints"):
        found.problem("", "no certificate source or TLS endpoint is named "
                          "(cert_sources, tls_endpoints)")
    roots = roots_of(target)
    for source in sources:
        found.source(source, roots)
    _endpoints(found, target, int(target.attr("connect_timeout", 15)))
    facts = {}
    try:
        release = status.os_release(host.run("os-release"))
        facts["os"] = release.get("PRETTY_NAME") or release.get("NAME")
        facts["firmware"] = facts["os"]
        facts["kernel"] = host.run("kernel").strip()
    except hosts.HostError as exc:
        found.problem("", "the OS could not be read: {}".format(exc))
    facts["method"] = "ssh"
    facts["sources"] = sources
    # Two files of one source can hold the same certificate: each is an
    # asset of its own; the fingerprints tell them apart
    return {
        "kind": "linux", "collector": COLLECTOR,
        "collector_version": __version__, "started_at": started_at,
        "collected_at": _now(), "facts": facts, "assets": found.assets,
        "certificates": found.certificates, "keys": found.keys,
        "tls": found.tls, "endpoints": found.endpoints,
        "relations": found.relations, "problems": found.problems}

