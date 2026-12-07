# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.remote`

`mast remote run`: run a command on a MAST server through its API
(`mast.web.api`), from a pipeline or any other host:

    :::bash
    export MAST_URL=https://mast.example.com MAST_TOKEN=mast_...
    mast remote run --ref "$GITHUB_SHA" linux deploy \\
        -a web --credential web-ops -f bundle.tgz --all

It needs no MAST home, no database and no plugin: the server says which
options a command has (`GET /api/v1/commands/<id>`). It sends the files
of the `upload` options, shows the progress and the result of the job,
and its exit status says how the job ended, as that of a local command:

* 0: the job succeeded.
* 1: the job did not succeed (also on only some of its targets), or the
server could not be asked how it ended.
* 2: no job was queued: an option is wrong, or the server refused it.
* 130: the job was cancelled.

A request that queues a job is never sent twice: if its answer is lost,
nobody knows whether the job was queued, and it could be a deployment.
Only the questions about a job are asked again.
"""
import argparse
import os
import sys
import tempfile
import time
from urllib.parse import quote, urlsplit

import requests

# Nothing that reads the configuration: there is no MAST home
from mast._options import OptionSpec, add_options

__all__ = ["program", "Server", "RemoteError"]

PROG = "mast remote run"
INTERRUPTED = 130
# The seconds to connect, and to wait for the next bytes of an answer
TIMEOUT = (10, 120)
POLL_SECONDS = 2
# How long the questions about a job are asked again while the server
# does not answer (a restart, a proxy)
RETRY_SECONDS = 120
_AGAIN = (429, 502, 503, 504)
_LOOPBACK = ("localhost", "127.0.0.1", "::1")
_TYPES = {"str": str, "int": int, "float": float, "bool": bool}
# The server chooses where a job writes: --download gets the files
_OUTPUT = ("out_dir", "out_file")


def _out(message):
    print(message, flush=True)


def _note(message):
    print(message, file=sys.stderr, flush=True)


class RemoteError(Exception):
    """The server refused a request, or did not answer. `status` is the
    HTTP status, or None without an answer; `fields` is what is wrong
    with each parameter."""

    def __init__(self, message, status=None, fields=None):
        super().__init__(message)
        self.status = status
        self.fields = fields or {}


class _Token(requests.auth.AuthBase):
    """The token of the API. As an `auth`, not a header: requests would
    replace a header with a login of ~/.netrc for the same host."""

    def __init__(self, token):
        self.token = token

    def __call__(self, request):
        request.headers["Authorization"] = "Bearer " + self.token
        return request


class Server(object):
    """
    _class_: `mast.remote.Server(url, token, ca_file=None)`

    The API of a MAST server. `ca_file` is a PEM file with the
    certificate authority of the server (or its own self-signed
    certificate); the default is the authorities that Python trusts.
    Raises `ValueError` for a URL that would send the token in clear.
    """

    def __init__(self, url, token, ca_file=None):
        parts = urlsplit(url)
        if not parts.hostname or parts.query or parts.fragment \
                or parts.username is not None:
            raise ValueError("The URL must be like https://mast.example.com")
        if parts.scheme != "https" and not (
                parts.scheme == "http" and parts.hostname in _LOOPBACK):
            raise ValueError("The URL must start with https:// (http:// "
                             "only for this host): the token would be sent "
                             "in clear.")
        self.url = url.rstrip("/")
        self.verify = ca_file or True
        self.session = requests.Session()
        self.session.auth = _Token(token)
        self.session.headers["User-Agent"] = "MAST remote"

    def request(self, method, path, **kwargs):
        """Send one request and return the answer. Raises
        `RemoteError`."""
        try:
            # verify is given here: in the session, REQUESTS_CA_BUNDLE
            # would win over it. A redirect is an error: it would turn a
            # POST into a GET.
            answer = self.session.request(
                method, self.url + "/api/v1" + path, timeout=TIMEOUT,
                verify=self.verify, allow_redirects=False, **kwargs)
        except requests.exceptions.SSLError as exc:
            raise RemoteError(
                "The certificate of {} was not accepted: {}. Give the "
                "certificate authority with --ca-file.".format(
                    self.url, exc)) from None
        except (requests.RequestException, OSError) as exc:
            raise RemoteError("No answer from {}: {}".format(
                self.url, exc)) from None
        if 200 <= answer.status_code < 300:
            return answer
        with answer:
            if 300 <= answer.status_code < 400:
                raise RemoteError("{} redirects to {}: give the final "
                                  "URL.".format(self.url, answer.headers.get(
                                      "Location", "?")), answer.status_code)
            try:
                body = answer.json()
                message, fields = body["error"], body.get("fields")
            except (requests.RequestException, ValueError, KeyError,
                    TypeError, AttributeError):
                message, fields = "{} answered {} {}".format(
                    self.url, answer.status_code, answer.reason), None
        raise RemoteError(str(message), answer.status_code,
                          fields if isinstance(fields, dict) else None)

    def json(self, method, path, **kwargs):
        """Send one request and return the JSON object of its answer."""
        answer = self.request(method, path, **kwargs)
        try:
            body = answer.json()
        except (requests.RequestException, ValueError):
            body = None
        if not isinstance(body, dict):
            raise RemoteError("{} did not answer as the API of MAST "
                              "does.".format(self.url), answer.status_code)
        return body

    def ask(self, path):
        """GET `path`, again for `RETRY_SECONDS` while the server does
        not answer."""
        until = time.monotonic() + RETRY_SECONDS
        told = False
        while True:
            try:
                return self.json("GET", path)
            except RemoteError as exc:
                if (exc.status is not None and exc.status not in _AGAIN) \
                        or time.monotonic() >= until:
                    raise
                if not told:
                    told = True
                    _note("{} Trying again.".format(exc))
                time.sleep(POLL_SECONDS)

    def command(self, provider, name):
        """The command `mast PROVIDER NAME`, as JSON. It is asked only
        once: a wrong URL or certificate fails at once, and no job is
        queued yet."""
        try:
            return self.json("GET", "/commands/" + quote(
                "{}.{}".format(provider, name), safe=""))
        except RemoteError as exc:
            if exc.status != 404:
                raise
        # The id of a command of core is not its command line (mast
        # crypto ... is core....)
        wanted = "mast {} {}".format(provider, name)
        for command in self.json("GET", "/commands")["commands"]:
            if command.get("invocation") == wanted:
                return command
        raise RemoteError("{} has no command `{}` that runs through the "
                          "API.".format(self.url, wanted), 404)

    def upload(self, path):
        """Send a file for an `upload` option. Return its token."""
        with open(path, "rb") as handle:
            return self.json("POST", "/uploads", files={
                "file": (os.path.basename(path), handle)})["token"]


def _specs(command):
    """The `OptionSpec` of each option that can be given."""
    specs = []
    for option in command["options"]:
        if option.get("widget") in _OUTPUT:
            continue
        values = {name: option.get(name) for name in (
            "name", "kind", "default", "help", "short", "widget",
            "complete")}
        choices = option.get("choices")
        specs.append(OptionSpec(
            type=_TYPES[option["type"]], required=bool(option["required"]),
            choices=None if choices is None else tuple(choices),
            secret=bool(option.get("secret")),
            target=bool(option.get("target")), **values))
    return specs


def _command_parser(command, specs, words):
    # The doc of a command ends with its parameters
    # (mast.cli.params.describe), which argparse lists itself
    doc = (command.get("doc") or "").rpartition("Parameters:\n")
    parser = argparse.ArgumentParser(
        prog="{} {}".format(PROG, " ".join(words)), allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(doc[0] or doc[2]).strip())
    add_options(parser, specs)
    return parser


def run_parser():
    """The options of `mast remote run`."""
    parser = argparse.ArgumentParser(
        prog=PROG, allow_abbrev=False,
        usage="{} [OPTIONS] ROOT COMMAND [OPTIONS OF THE COMMAND]".format(
            PROG),
        description="Run a command on a MAST server, show its progress and "
                    "its result, and exit with 0 if it succeeded. The token "
                    "is in MAST_TOKEN, or in the file MAST_TOKEN_FILE.",
        epilog="`{} ROOT COMMAND --help` asks the server for the options of "
               "a command.".format(PROG))
    parser.add_argument(
        "--url", default=os.environ.get("MAST_URL"),
        help="The server, such as https://mast.example.com (default: "
             "MAST_URL).")
    parser.add_argument(
        "--ca-file", default=os.environ.get("MAST_CA_FILE"),
        help="A PEM file with the certificate authority of the server, or "
             "its self-signed certificate (default: MAST_CA_FILE, else the "
             "authorities that Python trusts).")
    parser.add_argument(
        "--ref", help="What the job is for, such as the commit that is "
                      "deployed. The job and the audit trail keep it.")
    parser.add_argument(
        "--download", metavar="DIR",
        help="Save the files that the job wrote (backups, reports) in this "
             "folder.")
    parser.add_argument(
        "--detach", action="store_true",
        help="Print the id of the job, and do not wait for it.")
    parser.add_argument("root", metavar="ROOT",
                        help="As in `mast ROOT COMMAND`: linux, datapower.")
    parser.add_argument("command", metavar="COMMAND")
    parser.add_argument("arguments", nargs=argparse.REMAINDER,
                        help=argparse.SUPPRESS)
    return parser


def _token():
    """The token of the environment, or None. Never the one of `mast
    login`, which is for the home of this host. Raises `ValueError` for
    a file that cannot be read."""
    token = os.environ.get("MAST_TOKEN", "").strip()
    path = os.environ.get("MAST_TOKEN_FILE")
    if not token and path:
        try:
            with open(path, encoding="ascii") as handle:
                token = handle.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError("cannot read the token file {}: {}".format(
                path, exc)) from None
    if not token.isascii() or not token.isprintable():
        raise ValueError("the token is not one line of ASCII")
    return token or None


def _refusal(exc, specs):
    """The message of a `RemoteError`, with what is wrong with each
    option."""
    flags = {spec.name: spec.long for spec in specs}
    lines = [str(exc)]
    for name, message in exc.fields.items():
        if str(message) not in lines[0]:
            lines.append("  {}: {}".format(
                flags.get(name, "--" + str(name)), message))
    return "\n".join(lines)


def _send_files(server, specs, values):
    """Replace the path in each `upload` option with the token of its
    upload."""
    for spec in specs:
        if spec.widget != "upload" or not values.get(spec.name):
            continue
        value = values[spec.name]
        if isinstance(value, list):
            values[spec.name] = [server.upload(path) for path in value]
        else:
            values[spec.name] = server.upload(value)


def _follow(server, job_id):
    """Show the progress of a job until it ends. Return the job, or None
    if the user stopped waiting for it (a second Ctrl-C)."""
    path = "/jobs/" + quote(job_id, safe="")
    last_event = 0
    asked = False
    while True:
        try:
            # The job first: the events of a finished job are complete
            job = server.ask(path)
            answer = server.ask("{}/events?after={}".format(
                path, last_event))
            for event in answer["events"]:
                if event["kind"] == "say":
                    _out(event["message"])
            last_event = answer["last_event"]
            if job["finished"]:
                return job
            time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            if asked:
                return None
            asked = True
            try:
                server.json("POST", path + "/cancel")
                _note("Asked to cancel the job. It stops at its next step. "
                      "Press Ctrl-C again to stop waiting for it.")
            except RemoteError as exc:
                _note("The job was not cancelled: {} Press Ctrl-C again to "
                      "stop waiting for it.".format(exc))


def _show_end(server, job):
    """Print the result of a finished job. Return the exit status."""
    try:
        result = server.ask("/jobs/{}/result".format(
            quote(job["id"], safe="")))
        if result.get("text"):
            _out(result["text"])
    except RemoteError as exc:
        # A job that was cancelled in the queue has none
        if exc.status != 404:
            raise
    if job["status"] == "succeeded":
        return 0
    _note("The job {} {}{}".format(
        job["id"], job["status"],
        ": " + job["error"] if job.get("error") else "."))
    return INTERRUPTED if job["status"] == "cancelled" else 1


def _download(server, job, folder):
    """Save the files of a finished job in `folder`."""
    files = job.get("files") or []
    if not files:
        _note("The job wrote no files to download.")
        return
    os.makedirs(folder, exist_ok=True)
    for item in files:
        name = item["name"]
        if name in ("", ".", "..") or "/" in name or "\\" in name:
            raise RemoteError("The server gave a file a name that is not "
                              "safe: {!r}".format(name))
        path = os.path.join(folder, name)
        # A download that stops half way leaves no file with that name
        fd, partial = tempfile.mkstemp(dir=folder, prefix=".mast-")
        try:
            with os.fdopen(fd, "wb") as handle, server.request(
                    "GET", "/jobs/{}/files/{}".format(
                        quote(job["id"], safe=""), quote(name, safe="")),
                    stream=True) as answer:
                for chunk in answer.iter_content(1024 * 1024):
                    handle.write(chunk)
            os.replace(partial, path)
        except BaseException:
            os.unlink(partial)
            raise
        _note("Saved {}".format(path))


def _run(argv):
    parser = run_parser()
    args = parser.parse_args(argv)
    if not args.url:
        parser.error("give the server with --url or MAST_URL")
    try:
        token = _token()
    except ValueError as exc:
        parser.error(str(exc))
    if token is None:
        parser.error("give a token in MAST_TOKEN or MAST_TOKEN_FILE (mast "
                     "users add-service --print-token makes one, on the "
                     "server)")
    if args.detach and args.download:
        parser.error("--download waits for the job: leave out --detach")
    if args.ca_file and not os.path.isfile(args.ca_file):
        parser.error("there is no file {}".format(args.ca_file))
    try:
        server = Server(args.url, token, args.ca_file)
    except ValueError as exc:
        parser.error(str(exc))

    specs = []
    sending = False
    try:
        command = server.command(args.root, args.command)
        specs = _specs(command)
        options = _command_parser(command, specs, (args.root, args.command))
        values = vars(options.parse_args(args.arguments))
        for spec in specs:
            if spec.widget == "upload" and values.get(spec.name):
                paths = values[spec.name]
                for path in paths if isinstance(paths, list) else [paths]:
                    if not os.path.isfile(path):
                        options.error("{}: there is no file {}".format(
                            spec.long, path))
        _send_files(server, specs, values)
        body = {"command": command["id"], "params": values}
        if args.ref:
            body["ref"] = args.ref
        sending = True
        answer = server.json("POST", "/jobs", json=body)
    except RemoteError as exc:
        _note("{}: error: {}".format(PROG, _refusal(exc, specs)))
        if sending and (exc.status is None or exc.status < 300
                        or exc.status >= 500):
            _note("It is not known whether the job was queued. Look at the "
                  "jobs of the server before you run it again.")
            return 1
        return 2
    if "job_id" not in answer:
        # A command that never runs as a job: this is its result
        text = (answer.get("result") or {}).get("text")
        if text:
            _out(text)
        return 0

    job_id = answer["job_id"]
    if args.detach:
        _out(job_id)
        return 0
    _note("Job {}: {}/jobs/{}".format(job_id, server.url, job_id))
    try:
        job = _follow(server, job_id)
        if job is None:
            _note("The job {} may still run on the server.".format(job_id))
            return INTERRUPTED
        if args.ref and not job.get("ref"):
            _note("This server does not record --ref: it is older than "
                  "this client.")
        status = _show_end(server, job)
        if args.download:
            _download(server, job, args.download)
        return status
    except (RemoteError, requests.RequestException, OSError) as exc:
        _note("{}: error: {}\nThe job {} was queued: look at it on the "
              "server.".format(PROG, exc, job_id))
        return 1


def program(argv):
    """
    _function_: `mast.remote.program(argv)`

    `mast remote run ...`. Return the exit status.
    """
    if argv[:1] == ["run"]:
        return _run(argv[1:])
    parser = argparse.ArgumentParser(
        prog="mast remote",
        description="Use a MAST server from another host, through its API. "
                    "It needs no MAST home.")
    commands = parser.add_subparsers(metavar="COMMAND", required=True)
    commands.add_parser("run", help="Run a command on the server, and wait "
                                    "for its result.")
    parser.parse_args(argv)
    return 2
