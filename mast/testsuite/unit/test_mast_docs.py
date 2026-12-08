# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The CLI Migration Map that `contrib/gendocs.py` writes (step 14 of
docs/design/mast-4.0.md): every command of MAST 3.x, and what replaces
it in 4.0, from `mast.v3`.
"""
import argparse
import contextlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import tempfile
import types
import unittest
from unittest import mock

from mast import __version__, docs, permissions, roots, v3
from mast.jobs import registry
from mast.auth import users
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase, server_conf
from mast.web.app import create_app


def _gendocs():
    path = os.path.join(os.environ["MAST_HOME"], "contrib", "gendocs.py")
    spec = importlib.util.spec_from_file_location("mast_gendocs", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestGendocs(unittest.TestCase):

    def test_it_writes_every_guide(self):
        out = tempfile.mkdtemp(prefix="mast-docs-")
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        with mock.patch.dict(os.environ), \
                contextlib.redirect_stdout(io.StringIO()):
            gendocs = _gendocs()
            gendocs.main(types.SimpleNamespace(out_dir=out))
        templates = os.path.join(os.environ["MAST_HOME"], "contrib",
                                 "templates")
        for name in os.listdir(templates):
            if name.endswith(".md"):
                with self.subTest(guide=name):
                    with open(os.path.join(out, name)) as fp:
                        text = fp.read()
                    self.assertNotIn("{0}", text)
                    self.assertTrue(os.path.exists(os.path.join(
                        out, name.replace(".md", ".html"))))
        for name in ("CLIReference", "HTTPAPI", "APIReference",
                     "CLIMigration"):
            self.assertTrue(os.path.exists(os.path.join(out,
                                                        name + ".html")))
        with open(os.path.join(out, "index.md")) as fp:
            self.assertIn("MAST {}".format(__version__), fp.read())


# The plugins that the guides have examples of
PLUGINS = ("datapower", "linux")


def _examples(text):
    """The command lines of `mast` in the blocks of code of a guide."""
    text = re.sub(r"\\\n\s+", " ", text)
    for line in re.findall(
            r"(?m)^ {4,}(?:\$ )?(?:\./|/\S+/)?mast (\S.*)$", text):
        # A comment, a redirection, and what stands for more options
        line = re.split(r"\s+#|\s[|>&]|\s\.\.\.", line)[0].strip()
        if line and not re.match(r"[A-Z]+\b", line):
            yield line


def _problem(line):
    """What is wrong with the options of a command line of `mast`, or
    None. Only whether they exist: an example may leave some out."""
    words = shlex.split(line.replace("<", "").replace(">", ""))
    while words and words[0] in ("--as", "--home"):
        words = words[2:]
    if not words or words[0] == "daemon":
        return None
    if words[:2] == ["remote", "run"]:
        # The options of the command are those of the server
        start = next((i for i, word in enumerate(words)
                      if word in registry.providers() or word in PLUGINS),
                     None)
        if start is not None:
            problem = _problem(shlex.join(words[start:]))
            if problem:
                return problem
            words = words[:start]
    root = words.pop(0)
    found = roots.ROOTS.get(root)
    target = docs.PARSERS.get("mast " + root)
    if words and "mast {} {}".format(root, words[0]) in docs.PARSERS:
        parser = roots.load(docs.PARSERS["mast {} {}".format(
            root, words.pop(0))])()
    elif target is not None:
        parser = roots.load(target)()
    elif found is not None or root in registry.providers():
        cli = roots.load(found.target) if found is not None \
            else registry.cli_for(root)
        if not words or words[0].startswith("-"):
            return None
        command = cli.commands.get(words.pop(0))
        if command is None:
            return "there is no such command"
        parser = command.parser
    elif root in PLUGINS:
        # A bundle without that plugin
        return None
    else:
        return "there is no root {}".format(root)
    known = set(parser._option_string_actions)
    for action in parser._actions:
        for command in (action.choices or {}).values() if isinstance(
                action, argparse._SubParsersAction) else ():
            known.update(command._option_string_actions)
    if root == "schedules" and "-c" in words:
        scheduled = words[words.index("-c") + 1]
        provider = scheduled.split(".")[0]
        # A bundle without that plugin does not know its commands
        if provider in registry.providers() or provider not in PLUGINS:
            try:
                registry.resolve(scheduled)
            except registry.UnknownCommand as error:
                return str(error)
    for word in words:
        if re.match(r"-{1,2}[A-Za-z]", word) \
                and word.split("=")[0] not in known:
            return "{} is not an option".format(word)
    return None


class TestDocuments(unittest.TestCase):
    """What keeps the documentation complete."""

    @classmethod
    def setUpClass(cls):
        app = create_app(server_conf())
        cls.names = ["index"] + list(docs.DOCUMENTS)
        cls.sources = {name: docs.source(name, app) for name in cls.names}
        cls.documents = {name: docs.render(name, app) for name in cls.names}

    def test_every_guide_is_listed(self):
        folder = os.path.join(os.path.dirname(docs.__file__), "_home",
                              "contrib", "templates")
        guides = {name[:-3] for name in os.listdir(folder)}
        self.assertEqual(guides - {"index"}, {
            name for name, entry in docs.DOCUMENTS.items()
            if entry.make is None})

    def test_every_program_is_in_the_cli_reference(self):
        text = self.sources["CLIReference"]
        for name, root in roots.ROOTS.items():
            self.assertIn("\n# mast {}\n".format(name), text)
            if root.program and name != "daemon":
                self.assertTrue(
                    [key for key in docs.PARSERS
                     if (key + " ").startswith("mast {} ".format(name))],
                    "{} has no parser in mast.docs.PARSERS".format(name))
            for command in root.local:
                self.assertIn("mast {} {}".format(name, command),
                              docs.PARSERS)
        for expected in ("## mast remote run\n", "--download",
                         "## mast setup import-v3\n"):
            self.assertIn(expected, text)
        self.assertNotIn("\x1b", text)

    def test_every_route_of_the_api_says_what_it_does(self):
        text = self.sources["HTTPAPI"]
        self.assertIn("## POST /api/v1/jobs\n", text)
        self.assertEqual(re.findall(r"(?m)^## (.*)\n\n\n", text + "\n"), [])

    def test_the_links_lead_somewhere(self):
        ids = {name: set(re.findall(r'id="([^"]+)"', document.html))
               for name, document in self.documents.items()}
        missing = {"mast-" + name for name in PLUGINS
                   if name not in registry.providers()}
        for name, document in self.documents.items():
            for target, anchor in re.findall(
                    r'href="(?:\./([\w-]+)\.html)?(?:#([^"]+))?"',
                    document.html):
                with self.subTest(document=name, link=(target, anchor)):
                    self.assertIn(target or name, ids)
                    if anchor and anchor not in missing:
                        self.assertIn(anchor, ids[target or name])

    def test_the_sections_that_the_guides_name_exist(self):
        headings = set()
        for name, entry in docs.DOCUMENTS.items():
            if entry.make is None:
                headings.update(re.findall(r"(?m)^#+ (.+?)\s*$",
                                           self.sources[name]))
        for name in ("getting-started", "installation", "operations",
                     "plugins", "contributing"):
            for section in re.findall(r'\b[Ss]ee\s+"([^"]+)"',
                                      self.sources[name]):
                with self.subTest(guide=name, section=section):
                    self.assertIn(" ".join(section.split()), headings)

    def test_the_examples_are_command_lines_that_mast_takes(self):
        checked = 0
        for name in ("getting-started", "installation", "operations",
                     "plugins"):
            for line in _examples(self.sources[name]):
                with self.subTest(guide=name, line=line):
                    problem = _problem(line)
                    self.assertIsNone(problem)
                    checked += 1
        self.assertGreater(checked, 100)

    def test_the_release_notes_start_with_this_version(self):
        sections = re.findall(r"(?m)^# (.+)$", self.sources["releasenotes"])
        self.assertEqual(sections[0], "MAST " + re.match(
            r"\d+\.\d+\.\d+", __version__)[0])
        for section in sections:
            self.assertNotRegex(section, "(?i)in development|next release")

    def test_no_markup_is_left_in_the_text(self):
        # A list or a table without an empty line before it is shown as
        # text, with its asterisks and bars
        for name, entry in docs.DOCUMENTS.items():
            if entry.make is not None:
                continue
            html = re.sub(r"(?s)<pre>.*?</pre>", "",
                          self.documents[name].html)
            with self.subTest(guide=name):
                self.assertEqual(
                    re.findall(r"(?m)^\s*(?:\* |\||#+ |:::|```).{0,60}", html),
                    [])

    def test_no_inline_style(self):
        # The Content Security Policy of the web UI refuses it
        for name, document in self.documents.items():
            self.assertNotRegex(document.html, r"<(style|script)\b|<[^>]+ style=",
                                name)


class TestWebDocs(WebCase):

    def test_they_need_a_login_and_no_permission(self):
        answer = self.client.get("/docs/operations.html")
        self.assertEqual(answer.status_code, 302)
        users.add("nobody", PASSWORD, [])
        users.set_password("nobody", PASSWORD)
        self.login("nobody")
        page = self.client.get("/docs/")
        self.assertEqual(page.status_code, 200)
        text = page.get_data(as_text=True)
        for name in docs.DOCUMENTS:
            with self.subTest(document=name):
                self.assertIn('href="./{}.html"'.format(name), text)
                found = self.client.get("/docs/{}.html".format(name))
                self.assertEqual(found.status_code, 200)
        self.assertEqual(self.client.get("/docs/index.html").status_code, 200)
        self.assertIn("mast remote run", self.client.get(
            "/docs/operations.html").get_data(as_text=True))

    def test_an_unknown_document(self):
        self.login("viewer")
        for name in ("nothing", "..%2f..%2fetc%2flocal%2fjobs", "_parser"):
            self.assertEqual(self.client.get(
                "/docs/{}.html".format(name)).status_code, 404)


class TestCliMigrationMap(unittest.TestCase):

    def setUp(self):
        self.text = docs.cli_migration()

    def test_every_command_of_3x(self):
        for old, new in v3.COMMANDS.items():
            namespace, _, name = old.partition(".")
            with self.subTest(command=old):
                self.assertIn("| `mast-{} {}` |".format(namespace, name),
                              self.text)
                self.assertIn("| `{}` |".format(new), self.text)
        for old in v3.REMOVED:
            self.assertIn(old.partition(".")[2], self.text)
        for launcher in v3.LAUNCHERS:
            self.assertIn("| `{}` |".format(launcher), self.text)

    def test_the_command_lines_of_40(self):
        self.assertIn("| `mast crypto inventory` | `core.crypto-inventory` |",
                      self.text)
        for new in v3.COMMANDS.values():
            try:
                prog = registry.resolve(new).parser.prog
            except registry.UnknownCommand:
                # Its plugin is not installed
                self.assertIn("`{}` (needs the {} plugin)".format(
                    new, new.partition(".")[0]), self.text)
            else:
                self.assertIn("`{}`".format(prog), self.text)


def _json_examples(name):
    """The `:::json` blocks of the guide `name` (contrib/templates)."""
    path = os.path.join(os.environ["MAST_HOME"], "contrib", "templates",
                        name)
    with open(path) as fp:
        text = fp.read()
    found = []
    for block in re.findall(r"\n    :::json\n((?:    .*\n)+)", text):
        found.append(json.loads("".join(
            line[4:] + "\n" for line in block.splitlines())))
    return found


class TestPermissionSetExamples(SqliteCase):
    """The examples of the Operator's Guide are sets that MAST takes."""

    def setUp(self):
        super().setUp()
        from mast import registry as targets
        for fleet in ("lab", "prod", "web"):
            targets.fleet_add(fleet, "device")

    def test_each_example(self):
        examples = _json_examples("operations.md")
        self.assertGreaterEqual(len(examples), 4)
        for number, example in enumerate(examples):
            with self.subTest(example=example["description"]):
                found = permissions.add_set(
                    "example-{}".format(number), example["rules"],
                    example["description"])
                self.assertEqual(len(found.rules), len(example["rules"]))


if __name__ == "__main__":
    unittest.main()
