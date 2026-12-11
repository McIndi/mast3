# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.jobs.secrets`

Encryption of the secret parameters of a queued job.

A job waits in the database with its parameters. A parameter that is
declared with `Option(secret=True)` (the credentials, for example) is
stored encrypted, and is removed when the job finishes.

A command can repeat a secret parameter in what it reports: the
request that sets a password has the password in it. `redactor`
removes the secret values from the progress, the result and the
history of a job before they are stored.

The key is in the file that `jobs.conf` names (`etc/local/jobs.key`
by default). It is made the first time it is needed (see
`mast.keyfile`). Every process that submits or runs jobs must read the
same key file.
"""
import base64
import html
import json
import re
from urllib.parse import quote as _url_quote

from cryptography.fernet import Fernet, InvalidToken

from mast import keyfile
from mast.cli import params as cli_params
from mast.jobs import config

__all__ = ["seal", "unseal", "scrub", "scrub_text", "redactor", "redact_data", "Redactor",
           "SecretsError", "REDACTED", "CREDENTIALS_WIDGET"]

_MARK = "$secret"

# The widget of the credentials, see mast.cli.widgets.CREDENTIALS
CREDENTIALS_WIDGET = "credentials"

# What stands in the place of a secret value in the record of a job
REDACTED = "********"


class SecretsError(Exception):
    """A secret parameter cannot be decrypted."""


def _key():
    try:
        return keyfile.read_or_create(config.key_file())
    except keyfile.KeyFileError as e:
        raise SecretsError(str(e)) from None


def _secret_fields(model):
    return [spec.name for spec in cli_params.options(model) if spec.secret]


def seal(model, values):
    """
    _function_: `mast.jobs.secrets.seal(model, values)`

    Return a copy of `values` (the parameters of a job as JSON types)
    in which each secret parameter of `model` is encrypted.
    """
    fernet = Fernet(_key())
    sealed = dict(values)
    for name in _secret_fields(model):
        if name in sealed:
            token = fernet.encrypt(json.dumps(sealed[name]).encode())
            sealed[name] = {_MARK: token.decode()}
    return sealed


def unseal(values):
    """
    _function_: `mast.jobs.secrets.unseal(values)`

    Return a copy of `values` with each encrypted parameter decrypted.
    Raises `SecretsError` if a parameter was scrubbed or was encrypted
    with another key.
    """
    fernet = None
    opened = dict(values)
    for name, value in values.items():
        if not _is_sealed(value):
            continue
        if value[_MARK] is None:
            raise SecretsError(
                "the parameter {} was removed when the job "
                "finished".format(name))
        fernet = fernet or Fernet(_key())
        try:
            opened[name] = json.loads(fernet.decrypt(value[_MARK].encode()))
        except InvalidToken:
            raise SecretsError(
                "the parameter {} was encrypted with another key. Every "
                "process must use the same key file ({})".format(
                    name, config.key_file())) from None
    return opened


def scrub(values):
    """
    _function_: `mast.jobs.secrets.scrub(values)`

    Return a copy of `values` with each encrypted parameter removed.
    The name of the parameter stays, so that the record shows that a
    value was given.
    """
    return {
        name: {_MARK: None} if _is_sealed(value) else value
        for name, value in values.items()}


# What looks like a secret in any text that a target sent or was sent
# (scrub_text): (pattern, replacement)
_SECRET_WORDS = (r"(?:password|passwd|passphrase|secret|private[-_]?key|"
                 r"api[-_]?key|access[-_]?key|auth[-_]?token|"
                 r"access[-_]?token|refresh[-_]?token|session[-_]?token|"
                 r"credentials?[-_]?value)")
_TEXT_SECRETS = (
    # A private key in PEM
    (re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?"
                r"-----END \1-----", re.S),
     r"-----BEGIN \1----- (redacted) -----END \1-----"),
    # An XML element whose name says that it holds a secret (SOMA:
    # <Password>, <dp:old-password>, <SharedSecret>)
    (re.compile(r"<((?:[\w.-]+:)?[\w.-]*" + _SECRET_WORDS +
                r"[\w.-]*)(\s[^>]*)?>([^<]+)</\1>", re.S | re.I),
     r"<\1\2>(redacted)</\1>"),
    # An XML attribute of that kind
    (re.compile(r"(\s[\w.:-]*" + _SECRET_WORDS + r"[\w.-]*\s*=\s*)"
                r"(?:\"[^\"]*\"|'[^']*')", re.I),
     r'\1"(redacted)"'),
    # The contents of a file in SOMA (set-file, get-file, a backup, an
    # import): base64
    (re.compile(r"(<(?:[\w.-]+:)?(?:file|set-file|input-file)\b[^>]*>)"
                r"[^<]+(</(?:[\w.-]+:)?(?:file|set-file|input-file)>)"),
     r"\1(the contents of a file, not kept)\2"),
    # A JSON member of that kind ("apiKey": "...")
    (re.compile(r"(\"[\w.-]*" + _SECRET_WORDS + r"[\w.-]*\"\s*:\s*)"
                r"\"(?:[^\"\\]|\\.)*\"", re.I),
     r'\1"(redacted)"'),
    # An HTTP header that logs in (Authorization: Basic ..., Bearer ...)
    (re.compile(r"\b((?:proxy-)?authorization\s*:\s*)[^\r\n]+", re.I),
     r"\1(redacted)"),
    # A password hash of crypt (/etc/shadow)
    (re.compile(r"\$(?:1|2[abxy]|5|6|y|gy|7|sha1|md5)\$[./A-Za-z0-9$=+]{8,}"),
     "(a password hash)"),
    # password=..., secret: ... in a line
    (re.compile(r"\b(" + _SECRET_WORDS + r"|token)(\s*[=:]\s*)"
                r"(?!\(redacted\))[^\s<>\"',;]+", re.I),
     r"\1\2(redacted)"),
)


def scrub_text(text):
    """
    _function_: `mast.jobs.secrets.scrub_text(text)`

    Return `text` with what looks like a secret replaced: private keys
    in PEM, the values of XML elements and attributes whose name says
    password, passphrase, secret or private key, the contents of files
    in SOMA (base64), JSON members of that kind (and API keys, access
    and session tokens), Authorization headers, password hashes of
    crypt, and `password=VALUE`.
    The history of a job (`mast.jobs.transcript`) is scrubbed with it,
    besides the secrets of the job (`redactor`).
    """
    if not text:
        return text
    for pattern, replacement in _TEXT_SECRETS:
        text = pattern.sub(replacement, text)
    return text


def _is_sealed(value):
    return isinstance(value, dict) and set(value) == {_MARK}


def _escaped(values):
    return {html.escape(value, quote=quote)
            for value in values for quote in (False, True)}


def _forms(value):
    """The ways in which a secret value appears in text: as it is,
    base64 encoded, in XML or HTML, in XML that is shown as HTML
    (escaped twice), in a JSON string and percent-encoded (in a URL)."""
    once = _escaped({value})
    return {value, base64.b64encode(value.encode()).decode(),
            json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1],
            _url_quote(value, safe="")} | once | _escaped(once)


# The shortest password of typed credentials that is redacted alone,
# besides `user:password`: a shorter one would hide common words. 4 is a
# judgment; the rule that a secret must stand alone limits the damage
MIN_ALONE = 4


def _credential_forms(value):
    """The forms of `user:password`, and of its password alone when it is
    at least `MIN_ALONE` characters."""
    found = _forms(value)
    password = value.split(":", 1)[1] if ":" in value else ""
    if len(password) >= MIN_ALONE:
        found |= _forms(password)
    return found


_TAG = re.compile(r"(<[^>]*>)")


class Redactor(object):
    """
    _class_: `mast.jobs.secrets.Redactor`

    Removes the values of the secret parameters of a job from what
    the job reports. `redactor` makes one.

    * `redactor(text)`: Return `text` with each secret value replaced
    by `REDACTED`. For plain text and for XML that is only read.
    * `redactor.html(text)`: The same for HTML that a browser shows.
    Only the text between the tags is changed, so a secret that is
    also part of a tag (`a`, `table`, `class`) does not break the
    page. The results of the commands put what they show between
    tags, never in an attribute. A secret that the page shows with a
    tag in the middle of it (a line break, for example) is not found.

    A secret is replaced only where it stands alone: not where a
    letter, a digit or `_` comes just before it or just after it. A
    password such as `admin` so does not change `administrator` or
    `sysadmin`. A secret that is part of a longer word is not found
    there. Text that is the same as the secret (a user named `admin`
    whose password is `admin`) is replaced all the same.
    """
    def __init__(self, secrets):
        # The longest first: one secret can be the start of another.
        # The class of characters is ASCII, so that the rule is the
        # same for any text.
        alternatives = "|".join(
            re.escape(secret)
            for secret in sorted(secrets, key=len, reverse=True) if secret)
        self._pattern = re.compile(
            r"(?<![A-Za-z0-9_])(?:{})(?![A-Za-z0-9_])".format(alternatives)) \
            if alternatives else None

    def __call__(self, text):
        if not text or self._pattern is None:
            return text
        return self._pattern.sub(REDACTED, text)

    def _between_tags(self, text):
        """Redact text that is not markup. It is decoded first, so
        that a secret which is also the name of an entity (`amp`)
        does not break the entities."""
        plain = html.unescape(text)
        redacted = self(plain)
        if redacted == plain:
            return text
        return html.escape(redacted, quote=False)

    def html(self, text):
        if not text or self._pattern is None:
            return text
        parts = _TAG.split(text)
        for index, part in enumerate(parts):
            # Every second part is a tag
            if index % 2 == 0:
                parts[index] = self._between_tags(part)
        return "".join(parts)


def redact_data(redact, data):
    """
    _function_: `mast.jobs.secrets.redact_data(redact, data)`

    Return a copy of `data` (JSON types: dicts, lists, strings,
    numbers) with `redact` (a `Redactor`) applied to every string in
    it, keys included.
    """
    if isinstance(data, str):
        return redact(data)
    if isinstance(data, list):
        return [redact_data(redact, item) for item in data]
    if isinstance(data, dict):
        return {redact_data(redact, key): redact_data(redact, value)
                for key, value in data.items()}
    return data


def redactor(model, values, extra=()):
    """
    _function_: `mast.jobs.secrets.redactor(model, values, extra=())`

    Return a `Redactor` for the secret parameters of `model`. `values`
    has the parameters of the job, not encrypted. `extra` has more
    secrets to redact, in the same forms (the password of a stored
    credential, which is also found where it stands alone).

    A value is found as it was given, base64 encoded, and escaped for
    XML or HTML (once or twice).

    For credentials (`user:password`), the password is also found where
    it stands alone, if it has at least `MIN_ALONE` (4) characters.
    Credentials can be given xor encoded (the output of `mast datapower
    xor`), and the command decodes them before it uses them. Such a
    value is decoded here too, and the decoded `user:password` and its
    password are found in the same forms. It is decoded with the key in `xor.conf`
    of the host that runs the job. That must be the key of the host
    that gave the value, or the job could not use the credentials.
    """
    found = set()
    for item in extra:
        if isinstance(item, str) and item:
            found.update(_forms(item))
    for spec in cli_params.options(model):
        if not spec.secret:
            continue
        value = values.get(spec.name)
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str) or not item:
                continue
            if spec.widget != CREDENTIALS_WIDGET:
                found.update(_forms(item))
                continue
            found.update(_credential_forms(item))
            if ":" not in item:
                decoded = _xor_decoded(item)
                if decoded:
                    found.update(_credential_forms(decoded))
    return Redactor(found)


def _xor_decoded(value):
    """Return the credentials in `value`, which is xor encoded, or
    `None` if it is not."""
    # Imported here: mast.xor reads xor.conf
    from mast.xor import xordecode
    try:
        decoded = xordecode(value)
        if isinstance(decoded, bytes):
            decoded = decoded.decode("utf-8")
    except Exception:
        return None
    return decoded if ":" in decoded else None
