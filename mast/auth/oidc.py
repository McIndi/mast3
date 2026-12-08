# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.auth.oidc`

The part of OpenID Connect that MAST needs to log people in with an
identity provider: the authorization code flow with PKCE, for a client
that has a secret. `mast.auth.sso` has the settings and the accounts,
and `mast.web.auth` the two pages.

* `discover` reads what the provider says about itself, which must name
the issuer of the settings.
* `authorization_url` is where the browser goes.
* `exchange` gives the code that the browser brings back to the
provider, and returns its ID token.
* `verify` checks the ID token: the signature (only with a public key of
the provider, never with a shared secret), the issuer, the audience, the
times and the nonce.

MAST talks to the provider only over HTTPS (HTTP only to this host, for
a test), follows no redirect, and reads at most `MAX_BYTES`.
"""
import base64
import hashlib
import hmac
import json
import time
from urllib.parse import quote_plus, urlencode, urlsplit

__all__ = ["OidcError", "Unreachable", "check_url", "discover",
           "authorization_url", "exchange", "verify", "userinfo", "keys",
           "ALGORITHMS"]

# Only signatures that need the private key of the provider. With HS256,
# whoever knows the client secret could make an ID token; with none,
# anybody could
ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
              "ES256", "ES384", "ES512", "EdDSA")
MAX_BYTES = 1024 * 1024
# To connect, and to wait for an answer
TIMEOUT = (5, 10)
# The clock of the provider may differ by this many seconds
LEEWAY = 60
# How long the description of the provider is kept: for one login, and
# for many at once. Longer, and MAST would send people to a provider that
# is down, in place of saying so
KEEP_SECONDS = 30

_LOOPBACK = ("127.0.0.1", "localhost", "::1")
_discovered = {}


class OidcError(Exception):
    """The provider answered something that MAST cannot accept. The
    message says what, without a code, a token or the secret."""


class Unreachable(OidcError):
    """The provider did not answer."""


def check_url(url, what):
    """
    _function_: `mast.auth.oidc.check_url(url, what)`

    Return `url` if it is `https://` (or `http://` to this host). Raises
    `OidcError`, which calls it `what`.
    """
    try:
        parts = urlsplit(url if isinstance(url, str) else "")
        good = bool(parts.hostname) and not parts.username and (
            parts.scheme == "https" or parts.scheme == "http"
            and parts.hostname in _LOOPBACK)
    except ValueError:
        good = False
    if not good:
        raise OidcError("{} must be an https:// URL (http:// only to this "
                        "host), not {!r}.".format(what, url))
    return url


def _request(method, url, what, settings, **kwargs):
    """`(status, JSON object)` of a request to the provider."""
    import requests
    check_url(url, what)
    headers = dict({"Accept": "application/json"},
                   **kwargs.pop("headers", {}))
    try:
        with requests.request(
                method, url, timeout=TIMEOUT, allow_redirects=False,
                verify=settings.ca_file or True, stream=True,
                headers=headers, **kwargs) as response:
            body = b""
            for part in response.iter_content(65536):
                body += part
                if len(body) > MAX_BYTES:
                    raise OidcError("{} is too large.".format(what))
            status = response.status_code
    except (requests.RequestException, OSError) as exc:
        # The kind of the error only: its text can have the request
        raise Unreachable("{} ({}) cannot be reached: {}.".format(
            what, urlsplit(url).netloc, type(exc).__name__)) from None
    try:
        found = json.loads(body)
    except ValueError:
        found = None
    if not isinstance(found, dict):
        raise OidcError("{} answered {} without a JSON object.".format(
            what, status))
    return status, found


def _get(url, what, settings, **kwargs):
    status, found = _request("GET", url, what, settings, **kwargs)
    if status != 200:
        raise OidcError("{} answered {}.".format(what, status))
    return found


def discover(settings, fresh=False):
    """
    _function_: `mast.auth.oidc.discover(settings, fresh=False)`

    What the provider of `settings` (`mast.auth.sso.Settings`) says
    about itself, kept for `KEEP_SECONDS` unless `fresh`.
    """
    key = (settings.issuer, settings.ca_file)
    kept = _discovered.get(key)
    if kept and not fresh and time.monotonic() - kept[0] < KEEP_SECONDS:
        return kept[1]
    found = _get(settings.issuer.rstrip("/") +
                 "/.well-known/openid-configuration",
                 "The description of the identity provider", settings)
    if found.get("issuer") != settings.issuer:
        raise OidcError(
            "The identity provider calls itself {!r}, and issuer in sso.conf "
            "is {!r}: they must be the same, also the / at the end.".format(
                found.get("issuer"), settings.issuer))
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        check_url(found.get(name), "The {} of the identity provider".format(
            name))
    _discovered[key] = (time.monotonic(), found)
    return found


def authorization_url(settings, state, nonce, verifier):
    """
    _function_: `mast.auth.oidc.authorization_url(settings, state, nonce,
    verifier)`

    Where the browser goes to log in.
    """
    endpoint = discover(settings)["authorization_endpoint"]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(
        verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return endpoint + ("&" if "?" in endpoint else "?") + urlencode({
        "response_type": "code", "client_id": settings.client_id,
        "redirect_uri": settings.redirect_uri, "scope": settings.scopes,
        "state": state, "nonce": nonce, "code_challenge": challenge,
        "code_challenge_method": "S256"})


def token_request(settings, secret, code, verifier):
    """`(status, answer)` of the token endpoint for `code`."""
    provider = discover(settings)
    data = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": settings.redirect_uri, "code_verifier": verifier}
    headers = {}
    # client_secret_basic is what a provider that names none supports
    methods = provider.get("token_endpoint_auth_methods_supported") or []
    if methods and "client_secret_basic" not in methods:
        data.update(client_id=settings.client_id, client_secret=secret)
    else:
        # Encoded as a form first (RFC 6749, 2.3.1)
        pair = "{}:{}".format(quote_plus(settings.client_id),
                              quote_plus(secret))
        headers["Authorization"] = "Basic " + base64.b64encode(
            pair.encode("ascii")).decode("ascii")
    return _request("POST", provider["token_endpoint"],
                    "The token endpoint of the identity provider", settings,
                    data=data, headers=headers)


def exchange(settings, secret, code, verifier):
    """
    _function_: `mast.auth.oidc.exchange(settings, secret, code,
    verifier)`

    Return the answer of the provider for the `code` of a login, with
    `id_token` and mostly `access_token`.
    """
    status, found = token_request(settings, secret, code, verifier)
    if status != 200:
        raise OidcError("The identity provider refused the login: {} {}."
                        .format(status, _error_name(found)))
    if not isinstance(found.get("id_token"), str):
        raise OidcError("The identity provider gave no ID token: scopes in "
                        "sso.conf must have openid.")
    return found


def _error_name(found):
    """The `error` of an answer, if it looks like one of the standard."""
    name = found.get("error")
    return name if isinstance(name, str) and len(name) <= 64 and \
        name.replace("_", "").isalnum() else "(no reason)"


def keys(settings):
    """
    _function_: `mast.auth.oidc.keys(settings)`

    The public keys with which the provider signs now, as `[(kid, key)]`.
    They are read at each login, so a new key works at once.
    """
    import jwt
    found = _get(discover(settings)["jwks_uri"],
                 "The keys of the identity provider", settings)
    usable = []
    for entry in found.get("keys") or ():
        if not isinstance(entry, dict) or entry.get("use", "sig") != "sig" \
                or entry.get("kty") == "oct":
            continue
        try:
            usable.append((entry.get("kid"), jwt.PyJWK.from_dict(entry)))
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            # Of a kind that MAST does not know: another may be usable
            continue
    if not usable:
        raise OidcError("The identity provider has no key that MAST can use "
                        "to check a signature.")
    return usable


def verify(settings, id_token, nonce):
    """
    _function_: `mast.auth.oidc.verify(settings, id_token, nonce)`

    Return the claims of `id_token`, after every check. Raises
    `OidcError`.
    """
    import jwt
    try:
        header = jwt.get_unverified_header(id_token)
        algorithm = header.get("alg")
        if algorithm not in ALGORITHMS:
            raise OidcError("The ID token is signed with {!r}, which MAST "
                            "does not accept.".format(algorithm))
        found = keys(settings)
        if header.get("kid") is not None:
            found = [k for k in found if k[0] == header["kid"]]
        if len(found) != 1:
            raise OidcError("The ID token does not say which key of the "
                            "identity provider signed it, or that key is "
                            "not published.")
        key = found[0][1]
        claims = jwt.decode(
            id_token, key.key, algorithms=[algorithm],
            audience=settings.client_id, issuer=settings.issuer,
            leeway=LEEWAY,
            options={"require": ["iss", "sub", "aud", "exp", "iat"]})
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise OidcError("The ID token is not valid: {}.".format(
            type(exc).__name__)) from None
    audience = claims["aud"]
    if claims.get("azp", settings.client_id) != settings.client_id or (
            isinstance(audience, list) and len(audience) > 1
            and "azp" not in claims):
        raise OidcError("The ID token is for another client.")
    sent = claims.get("nonce")
    if not isinstance(sent, str) or not hmac.compare_digest(
            sent.encode("utf-8"), nonce.encode("utf-8")):
        raise OidcError("The ID token is not of this login (nonce).")
    return claims


def userinfo(settings, access_token, subject):
    """
    _function_: `mast.auth.oidc.userinfo(settings, access_token,
    subject)`

    The claims of the userinfo endpoint, for a provider that leaves some
    out of the ID token, or `{}` without one. They must be of `subject`.
    """
    endpoint = discover(settings).get("userinfo_endpoint")
    if not endpoint or not isinstance(access_token, str):
        return {}
    found = _get(endpoint, "The userinfo endpoint of the identity provider",
                 settings, headers={"Authorization": "Bearer " +
                                    access_token})
    if found.get("sub") != subject:
        raise OidcError("The userinfo endpoint answered for another user.")
    return found
