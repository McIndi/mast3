# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.docs`

The documentation of this installation: the guides (the Markdown files
of `_home/contrib/templates`, in the package) and the references that
are made from the code, so that they have exactly the commands, the
plugins and the routes that are installed.

`mast web` and `mastd` serve it at `/docs/` (`mast.web.docs`), and
`contrib/gendocs.py` writes it to a folder as HTML and Markdown
(`write`). Both use the names `NAME.html`, so the links between the
documents work in both.
"""
import argparse
import importlib
import inspect
import os
import re
import textwrap
from dataclasses import dataclass, field
from importlib import resources

import markdown
from markdown.extensions.codehilite import CodeHiliteExtension
from markdown.extensions.toc import TocExtension

from mast import __version__

__all__ = ["DOCUMENTS", "PARSERS", "Document", "UnknownDocument", "groups",
           "source", "render", "write"]


@dataclass(frozen=True)
class _Entry(object):
    title: str
    group: str
    about: str
    # The function of this module that makes it; None for a guide
    make: str | None = None


_USE, _REFERENCE, _MORE = "Use MAST", "References", "About MAST"

# Every document but the index, in the order of the navigation
DOCUMENTS = {
    "getting-started": _Entry(
        "Getting Started Guide", _USE, "The first targets and commands."),
    "installation": _Entry(
        "Installation Guide", _USE, "Install MAST, with the installer, pip "
        "or containers, and the steps of a first run."),
    "operations": _Entry(
        "Operator's Guide", _USE, "Run MAST for a team: the configuration, "
        "jobs, targets, users, permissions, pipelines, the audit trail, "
        "backups and troubleshooting."),
    "plugins": _Entry(
        "Plugin Author's Guide", _USE, "Write a plugin for a new kind of "
        "target."),
    "CLIReference": _Entry(
        "CLI Reference", _REFERENCE, "Every command of this installation, "
        "with its options.", "cli_reference"),
    "HTTPAPI": _Entry(
        "HTTP API Reference", _REFERENCE, "Every request of /api/v1.",
        "http_reference"),
    "APIReference": _Entry(
        "Python API Reference", _REFERENCE, "The modules that a plugin or a "
        "script may import.", "python_reference"),
    "CLIMigration": _Entry(
        "CLI Migration Map", _REFERENCE, "The 4.x command of each command "
        "of MAST 3.x.", "cli_migration"),
    "releasenotes": _Entry(
        "Release Notes", _MORE, "What changed, and what needs your "
        "attention before an upgrade."),
    "roadmap": _Entry(
        "Road Map", _MORE, "The next steps, and the known issues."),
    "product-sheet": _Entry("Product Sheet", _MORE, "What MAST does."),
    "licensing": _Entry(
        "Licensing", _MORE, "The terms of MAST and of its packages."),
    "contributing": _Entry(
        "Contributor's Guide", _MORE, "How MAST is put together, and how to "
        "change it."),
}

# The parser of each program: the roots of `mast` that are not a
# `mast.cli.Cli`, and the local commands of a root (`mast.roots.Root`)
PARSERS = {
    "mast plugins new": "mast.plugin_dev:new_parser",
    "mast plugins check": "mast.plugin_dev:check_parser",
    "mast plugins package": "mast.plugin_package:package_parser",
    "mast remote run": "mast.remote:run_parser",
    "mast support": "mast.support.cli:_parser",
    "mast setup": "mast.setup.cli:_parser",
    "mast login": "mast.auth.session:login_parser",
    "mast logout": "mast.auth.session:logout_parser",
    "mast whoami": "mast.auth.session:whoami_parser",
    "mast web": "mast.web.server:web_parser",
    "mast worker": "mast.jobs.worker:worker_parser",
    "mast version": "mast._version:version_parser",
    "mast selftest": "mast.testsuite.selftest:selftest_parser",
}

# mast daemon has no parser: on Windows, pywin32 reads its arguments
_DAEMON = """\
usage: mast daemon {start | stop | restart | status}

Start or stop mastd, which hosts the web server, a worker and the
crontab, or show whether it runs. On Windows, mastd is a service.
Use mast.bat daemon --help for its actions and options.
Use mast.bat daemon status to see whether it is installed and running."""

# The modules of DataPower that scripts import, after the public ones
_DATAPOWER_MODULES = (
    "datapower", "plugin_utils", "accounts", "backups", "crypto",
    "deployment", "developer", "network", "ssh", "status", "system")


class UnknownDocument(LookupError):
    """There is no document with that name."""


@dataclass(frozen=True)
class Document(object):
    """
    _class_: `mast.docs.Document`

    One document, as HTML: `name`, `title`, `html` (the body, with no
    title and no table of contents; its first headings are `h2`) and
    `toc`, its headings as `{"id", "name", "children"}`.
    """
    name: str
    title: str
    html: str
    toc: list = field(default_factory=list)


def groups():
    """
    _function_: `mast.docs.groups()`

    The documents by group, as `[(group, [(name, entry), ...]), ...]`.
    An entry has a `title` and `about`, what it is for.
    """
    found = {}
    for name, entry in DOCUMENTS.items():
        found.setdefault(entry.group, []).append((name, entry))
    return list(found.items())


def _title(name):
    return "Documentation" if name == "index" else DOCUMENTS[name].title


def source(name, app=None):
    """
    _function_: `mast.docs.source(name, app=None)`

    The Markdown of a document, with no title. `app` is the Flask
    application whose routes the HTTP API Reference lists; the default
    is a new one. Raises `UnknownDocument`.
    """
    if name != "index" and name not in DOCUMENTS:
        raise UnknownDocument(name)
    make = None if name == "index" else DOCUMENTS[name].make
    if make is not None:
        return http_reference(app) if make == "http_reference" \
            else globals()[make]()
    path = resources.files("mast") / "_home" / "contrib" / "templates" / (
        name + ".md")
    # Only the placeholder of the version: a guide has JSON and Python,
    # with their braces, as they are
    text = path.read_text(encoding="utf-8").replace("{0}", __version__)
    # The head of a guide: the link to the index, its titles, [TOC]
    return re.sub(r"\A(\[Back to index\].*\n|<h[12]>.*\n|\s|\[TOC\])*", "",
                  text)


def render(name, app=None):
    """
    _function_: `mast.docs.render(name, app=None)`

    A document as a `Document` (see `source`).
    """
    parser = markdown.Markdown(extensions=[
        TocExtension(baselevel=2), CodeHiliteExtension(guess_lang=False),
        "tables"])
    html = parser.convert(source(name, app))
    return Document(name, _title(name), html, parser.toc_tokens)


# -- The references --------------------------------------------------------


def _block(text):
    """`text` as a block of code, as it is: a <NAME> in a help text is
    not a tag."""
    # argparse colours its help when the program has a terminal
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return textwrap.indent(":::text\n" + textwrap.dedent(text).strip("\n"),
                           "    ") + "\n"


def _program(invocation, parser):
    """The sections of a program, and of each of its subcommands."""
    parts = ["## {}\n".format(invocation), _block(parser.format_help())]
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, command in action.choices.items():
                parts += ["## {} {}\n".format(invocation, name),
                          _block(command.format_help())]
    return parts


def _summary(command):
    """The first sentence of the help of a command, for a table."""
    text = " ".join((command.fn.__doc__ or "").split())
    return re.split(r"(?<=[.:])\s", text)[0].rstrip(":").replace("|", "\\|")


def cli_reference():
    """
    _function_: `mast.docs.cli_reference()`

    The help of each root of `mast` and of each of its commands, from
    the parsers of the command line. Each root starts with a table of
    its commands.
    """
    from mast import roots
    from mast.jobs import registry
    found = [(name, root) for name, root in roots.ROOTS.items()]
    found += [(provider, None) for provider in registry.providers()
              if provider != roots.CORE]
    parts = ["`mast ROOT COMMAND --help` shows the same text. In this "
             "page, the id of a command is what schedules, the job queue "
             "and the HTTP API use, and its path is what the rules of the "
             "permission sets use.\n"]
    for name, root in found:
        invocation = "mast " + name
        parts.append("# {}\n".format(invocation))
        if root is not None:
            parts.append(root.summary + "\n")
        if name == "daemon":
            parts.append(_block(_DAEMON))
            continue
        programs = {key: target for key, target in PARSERS.items()
                    if key == invocation or key.startswith(invocation + " ")}
        if root is None or not root.program:
            cli = registry.cli_for(name) if root is None \
                else roots.load(root.target)
            commands = list(cli.commands.values())
            parts.append("\n".join(
                ["| Command | What it does | Group |", "|---|---|---|"] +
                ["| `{}` | {} | {} |".format(c.name, _summary(c),
                                             c.group or c.category or "")
                 for c in commands]) + "\n")
            for command in commands:
                parts += [
                    "## {}\n".format(command.invocation),
                    "Id: `{}`, path: `{}`, effect: {}\n".format(
                        command.id, command.path, command.effect),
                    _block(command.parser.format_help())]
        for key, target in programs.items():
            parts += _program(key, roots.load(target)())
    return "\n".join(parts)


def http_reference(app=None):
    """
    _function_: `mast.docs.http_reference(app=None)`

    Each request of `/api/v1`, with the documentation of its function.
    """
    if app is None:
        from mast.web.app import create_app
        app = create_app()
    routes = {}
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith("/api/v1/"):
            path = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"<\1>", rule.rule)
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                routes[path, method] = app.view_functions[rule.endpoint]
    parts = ["Send a token in `Authorization: Bearer TOKEN`. \"Pipelines and "
             "the API\" in the [Operator's Guide](./operations.html"
             "#pipelines-and-the-api) explains the tokens and how to run a "
             "command. The answers are JSON. An error is `{\"error\": "
             "\"...\"}`, with `fields` if a parameter is wrong.\n\n"
             "The web UI uses the same requests. Some of them serve only one "
             "of its pages, and may change with it. `mast remote run` uses "
             "those of `commands`, `uploads` and `jobs`.\n"]
    area = None
    for (path, method), view in sorted(routes.items()):
        first = path.split("/")[3]
        if first != area:
            area = first
            parts.append("# {}\n".format(area))
        parts += ["## {} {}\n".format(method, path.replace("<", "&lt;")
                                      .replace("_", "\\_")),
                  _route_doc(view) + "\n"]
    return "\n".join(parts)


def _route_doc(view):
    text = inspect.cleandoc(view.__doc__ or "")
    text = re.sub(r"\A_function_:\s*`[^`]*`\s*", "", text)
    return re.sub(r"\s*Exposed at:.*\Z", "", text, flags=re.S).strip()


def _modules():
    """The modules of the Python API Reference."""
    from mast.plugin_dev import PUBLIC
    for name in sorted(PUBLIC - {"mast"}):
        yield importlib.import_module(name)
    for name in _DATAPOWER_MODULES:
        try:
            yield importlib.import_module("mast_datapower." + name)
        except ModuleNotFoundError as exc:
            # Only a home without the DataPower plugin
            if exc.name != "mast_datapower":
                raise


def _escape(name):
    return name.replace("_", "\\_")


def _doc(thing):
    """The docstring. A heading in it would be one of the page."""
    return re.sub(r"(?m)^#+ +", "", inspect.cleandoc(
        thing.__doc__ or "")) + "\n"


def python_reference():
    """
    _function_: `mast.docs.python_reference()`

    The public modules of MAST (`mast plugins check --public`) and the
    modules of the DataPower plugin, with their functions and classes.
    """
    from mast.cli import params, params_model
    parts = ["The modules of `mast` here are its public modules: they stay "
             "compatible in every 4.x release. \"Plugin API 1\" in the "
             "[Contributor's Guide](./contributing.html#plugin-api-1) has "
             "the details.\n"]
    for module in _modules():
        parts += ["# {}\n".format(_escape(module.__name__)), _doc(module)]

        def own(kind):
            return [(name, thing) for name, thing in inspect.getmembers(
                module, kind) if not name.startswith("_")
                and (thing.__module__ or "").startswith(module.__name__)]
        for name, function in own(inspect.isfunction):
            parts.append("## {}\n".format(_escape(name)))
            try:
                model = params_model(function)
            except Exception:
                model = None
            parts.append(_doc(function))
            if model is not None:
                # A command: its parameters are in its model
                parts.append("Parameters:\n")
                parts.append("\n".join("* `{}`: {}".format(
                    spec.name, spec.help)
                    for spec in params.options(model)) + "\n")
        for name, cls in own(inspect.isclass):
            # The parameters of a command are with the command, and a
            # class without a docstring has nothing to say here
            if not cls.__doc__ or (issubclass(cls, params.Params)
                                   and cls is not params.Params):
                continue
            parts += ["## {}\n".format(_escape(name)), _doc(cls)]
            for key, member in vars(cls).items():
                if isinstance(member, (staticmethod, classmethod)):
                    member = member.__func__
                if key.startswith("_") or not member.__doc__ or not (
                        inspect.isfunction(member)
                        or isinstance(member, property)):
                    continue
                parts += ["### {}.{}\n".format(_escape(name), _escape(key)),
                          _doc(member)]
    return "\n".join(parts)


def cli_migration():
    """
    _function_: `mast.docs.cli_migration()`

    The command lines of MAST 3.x and those that replace them
    (`mast.v3`).
    """
    from mast import v3
    from mast.jobs import registry

    def now(command_id):
        try:
            return "`{}`".format(registry.resolve(command_id).parser.prog)
        except Exception:
            provider = command_id.partition(".")[0]
            return "`{}` (needs the {} plugin)".format(command_id, provider)

    lines = [
        "# Commands",
        "",
        "Each command of MAST 3.x, and the command of MAST 4.0 that "
        "replaces it. The id is what schedules, the job queue and the "
        "permission sets use: the 4.0 id `PROVIDER.NAME` has the "
        "permission path `mast/PROVIDER/NAME`. `mast setup import-v3` "
        "maps the schedules of 3.x with this table.",
        "",
        "| MAST 3.x | MAST 4.0 | 4.0 id |",
        "|---|---|---|"]
    for old, new in sorted(v3.COMMANDS.items()):
        namespace, _, name = old.partition(".")
        lines.append("| `mast-{} {}` | {} | `{}` |".format(
            namespace, name, now(new), new))
    lines += ["", "# Removed commands", "",
              "| MAST 3.x | Why |", "|---|---|"]
    for old, why in sorted(v3.REMOVED.items()):
        namespace, _, name = old.partition(".")
        lines.append("| `mast-{} {}` | {} |".format(namespace, name, why))
    lines += ["", "# Renamed parameters", "",
              "| MAST 3.x command | 3.x parameter | 4.0 parameter |",
              "|---|---|---|"]
    for old, renamed in sorted(v3.PARAMETERS.items()):
        namespace, _, name = old.partition(".")
        for before, after in sorted(renamed.items()):
            lines.append("| `mast-{} {}` | `{}` | `{}` |".format(
                namespace, name, before, after))
    lines += ["", "# Launchers", "",
              "Each program of MAST 3.x, and the root of `mast` that has "
              "its commands now.", "",
              "| MAST 3.x | MAST 4.0 |", "|---|---|"]
    for old, new in sorted(v3.LAUNCHERS.items()):
        lines.append("| `{}` | {} |".format(old, new))
    return "\n".join(lines) + "\n"


# -- Files -----------------------------------------------------------------

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - MAST {version}</title>
<style>
body {{ font-family: sans-serif; line-height: 1.5; max-width: 60rem;
        margin: 2rem auto; padding: 0 1rem; }}
pre {{ overflow: auto; padding: 0.75rem; background: #f4f4f4; }}
table {{ border-collapse: collapse; }}
th, td {{ border: 1px solid #ccc; padding: 0.25rem 0.5rem; text-align: left;
          vertical-align: top; }}
</style>
</head>
<body>
{back}<h1>{title}</h1>
<p>MAST {version}</p>
{toc}{html}
</body>
</html>
"""


def _toc(tokens, depth=2):
    if not tokens or not depth:
        return ""
    return "<ul>\n{}</ul>\n".format("".join(
        '<li><a href="#{}">{}</a>{}</li>\n'.format(
            token["id"], token["name"], _toc(token["children"], depth - 1))
        for token in tokens))


def write(out_dir):
    """
    _function_: `mast.docs.write(out_dir)`

    Write every document to `out_dir`, as `NAME.html` and `NAME.md`.
    Return the paths.
    """
    from mast.web.app import create_app
    os.makedirs(out_dir, exist_ok=True)
    app = create_app()
    paths = []
    for name in ["index"] + list(DOCUMENTS):
        document = render(name, app)
        listed = "".join(
            "<h2>{}</h2>\n<ul>\n{}</ul>\n".format(group, "".join(
                '<li><a href="./{}.html">{}</a>: {}</li>\n'.format(
                    key, entry.title, entry.about)
                for key, entry in entries))
            for group, entries in groups()) if name == "index" else ""
        texts = {
            ".html": _PAGE.format(
                title=document.title, version=__version__,
                back="" if name == "index" else
                '<p><a href="./index.html">Back to index</a></p>\n',
                toc=listed or _toc(document.toc), html=document.html),
            ".md": "# {}\n\nMAST {}\n\n{}".format(
                document.title, __version__, source(name, app))}
        for extension, text in texts.items():
            path = os.path.join(out_dir, name + extension)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            paths.append(path)
    return paths
