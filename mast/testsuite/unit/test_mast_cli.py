# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for mast.cli: commands, which declare their parameters with
a model.
"""
import contextlib
import io
import unittest
from typing import Literal

from pydantic import field_validator

from mast.cli import (
    Cli, Option, Params, Result, Table, Text, captured, say)
from mast.cli import params as cli_params


class Greet(Params):
    name: str = Option(short="n", help="Who to greet")
    times: int = Option(1, short="t", help="How many times")
    shout: bool = Option(False, short="s", help="Use capitals")
    polite: bool = Option(True, help="Do not say please")
    tags: list[str] = Option(default_factory=list, short="T", help="Tags")
    style: Literal["plain", "fancy"] = Option("plain", help="The style")
    title: str | None = Option(None, help="A title, 100% optional")
    password: str = Option("", secret=True, help="A secret")


def make_cli():
    cli = Cli()
    calls = []

    @cli.command("greet", category="words")
    def greet(params: Greet):
        """Greet someone.

        More detail that the list of commands does not show."""
        calls.append(params)
        return Text("hello " + params.name)

    @cli.command("part", category="words")
    def part(params: Greet):
        """Say goodbye."""
        calls.append(params)

    return cli, calls, greet


def run(cli, *argv):
    """Run cli and return (exit status, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    status = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            cli.run(list(argv))
        except SystemExit as exc:
            status = exc.code
    return status, out.getvalue(), err.getvalue()


class TestModelCommand(unittest.TestCase):

    def test_defaults_come_from_the_model(self):
        cli, calls, _ = make_cli()
        status, out, _ = run(cli, "greet", "-n", "World")
        self.assertEqual(0, status)
        self.assertEqual("hello World\n", out)
        self.assertEqual(Greet(name="World"), calls[0])
        self.assertEqual([], calls[0].tags)
        self.assertIsNone(calls[0].title)

    def test_every_kind_of_option(self):
        cli, calls, _ = make_cli()
        status, _, err = run(
            cli, "greet", "--name", "World", "-t", "3", "-s", "--no-polite",
            "-T", "a", "-T", "b", "--style", "fancy", "--title", "Dr")
        self.assertEqual(0, status, err)
        params = calls[0]
        self.assertEqual(3, params.times)
        self.assertTrue(params.shout)
        self.assertFalse(params.polite)
        self.assertEqual(["a", "b"], params.tags)
        self.assertEqual("fancy", params.style)
        self.assertEqual("Dr", params.title)

    def test_bad_arguments_exit_with_status_2(self):
        cli, calls, _ = make_cli()
        for argv in (
                ["greet"],                               # --name is required
                ["greet", "-n", "x", "-t", "many"],      # not an int
                ["greet", "-n", "x", "--style", "loud"],  # not a choice
                ["greet", "-n", "x", "--unknown"],
                []):                                     # no command
            status, _, err = run(cli, *argv)
            self.assertEqual(2, status, argv)
            self.assertIn("error:", err)
        self.assertEqual([], calls)

    def test_model_validation_errors_name_the_option(self):
        class Checked(Params):
            retry_count: int = Option(1, help="Retries")

            @field_validator("retry_count")
            @classmethod
            def small(cls, value):
                if value > 5:
                    raise ValueError("must be 5 or less")
                return value

        cli = Cli()

        @cli.command("check")
        def check(params: Checked):
            raise AssertionError("must not be called")

        status, _, err = run(cli, "check", "--retry-count", "9")
        self.assertEqual(2, status)
        self.assertIn("--retry-count", err)
        self.assertIn("must be 5 or less", err)

    def test_help_lists_commands_and_options(self):
        cli, _, _ = make_cli()
        status, out, _ = run(cli, "--help")
        self.assertEqual(0, status)
        self.assertIn("Greet someone.", out)
        self.assertNotIn("More detail", out)
        status, out, _ = run(cli, "greet", "--help")
        self.assertEqual(0, status)
        self.assertIn("-n, --name", out)
        self.assertIn("Who to greet", out)
        self.assertIn("--no-polite", out)
        self.assertIn("100% optional", out)
        self.assertIn("(default: 1)", out)

    def test_command_can_be_called_from_python(self):
        _, calls, greet = make_cli()
        self.assertEqual("hello a", greet(name="a").text())
        self.assertEqual("hello b", greet(Greet(name="b", times="2")).text())
        self.assertEqual(2, calls[1].times)
        with self.assertRaises(ValueError):
            greet(name="a", times="many")
        with self.assertRaises(ValueError):
            greet(name="a", no_such_parameter=1)
        with self.assertRaises(TypeError):
            greet("a")

    def test_secret_is_not_in_repr(self):
        params = Greet(name="a", password="hunter2")
        self.assertNotIn("hunter2", repr(params))
        self.assertEqual("hunter2", params.password)

    def test_registry(self):
        cli, _, _ = make_cli()
        self.assertEqual(["greet", "part"], list(cli.commands))
        self.assertEqual(
            ["greet", "part"],
            [c.key for c in cli.categories()["words"]])
        self.assertIs(Greet, cli.find("greet").model)
        with self.assertRaises(KeyError):
            cli.find("missing")
        self.assertIn("* `-n, --name`: Who to greet", cli.find("greet").doc)

    def test_main_function_with_a_model(self):
        seen = []

        def main(params: Greet):
            """The whole program."""
            seen.append(params.name)

        status, _, err = run(Cli(main=main), "-n", "World")
        self.assertEqual(0, status, err)
        self.assertEqual(["World"], seen)


class TestDeclarationErrors(unittest.TestCase):

    def register(self, model):
        cli = Cli()

        @cli.command("x")
        def command(params: model):
            pass

    def test_two_options_with_the_same_short_letter(self):
        class Clash(Params):
            alpha: str = Option("", short="a")
            again: str = Option("", short="a")

        with self.assertRaises(Exception) as caught:
            self.register(Clash)
        self.assertIn("-a", str(caught.exception))

    def test_short_must_be_one_letter(self):
        with self.assertRaises(ValueError):
            Option("", short="ab")

    def test_unsupported_types(self):
        class Mapping(Params):
            values: dict = Option(default_factory=dict)

        class RequiredFlag(Params):
            flag: bool = Option()

        for model in (Mapping, RequiredFlag):
            with self.assertRaises(TypeError) as caught:
                self.register(model)
            self.assertIn(model.__name__, str(caught.exception))

    def test_duplicate_command_name(self):
        cli, _, _ = make_cli()
        with self.assertRaises(ValueError):
            @cli.command("greet")
            def other(params: Greet):
                pass


class TestNotACommand(unittest.TestCase):

    def test_a_function_without_a_model_is_refused(self):
        cli, _, _ = make_cli()

        def options_from_the_signature(name="", count=1):
            pass

        def not_a_model(params: dict):
            pass

        def two_parameters(params: Greet, other: Greet):
            pass

        for fn in (options_from_the_signature, not_a_model, two_parameters):
            with self.subTest(fn=fn.__name__):
                with self.assertRaises(TypeError) as caught:
                    cli.command()(fn)
                self.assertIn(fn.__name__, str(caught.exception))
                self.assertIn("mast.cli.Params", str(caught.exception))
                with self.assertRaises(TypeError):
                    Cli(main=fn)
        self.assertEqual(["greet", "part"], list(cli.commands))


class TestProgramName(unittest.TestCase):

    def usage(self, cli, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.parser.parse_args(list(argv) + ["--help"])
        return out.getvalue().splitlines()[0]

    def test_a_provider_is_named_after_its_command_line(self):
        cli = Cli(provider="backups")

        @cli.command("normal-backup")
        def normal_backup(params: Greet):
            pass

        self.assertTrue(self.usage(cli).startswith("usage: mast backups "))
        self.assertTrue(self.usage(cli, "normal-backup").startswith(
            "usage: mast backups normal-backup "))

    def test_prog_is_used_as_given(self):
        cli = Cli(provider="backups", prog="other")
        self.assertTrue(self.usage(cli).startswith("usage: other "))


class TestResults(unittest.TestCase):

    def test_say_prints_unless_captured(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            say("one", 2)
            with captured() as messages:
                say("hidden")
            say("three")
        self.assertEqual("one 2\nthree\n", out.getvalue())
        self.assertEqual(["hidden"], messages)

    def test_table(self):
        table = Table(("Appliance", "Result"), [("dp1", "ok"), ("<b>", "a\nb")])
        self.assertEqual(
            "Appliance  Result\n"
            "---------  ------\n"
            "dp1        ok\n"
            "<b>        a\n"
            "           b",
            table.text())
        self.assertIn("&lt;b&gt;", table.html())
        self.assertNotIn("<b>", table.html())

    def test_strip_ansi(self):
        from mast.cli.results import strip_ansi
        self.assertEqual(
            "red, a title, plain",
            strip_ansi("\x1b[1;31mred\x1b[0m, \x1b]0;t\x07a title, \x1bMplain"))
        self.assertEqual("", strip_ansi(""))
        self.assertIsNone(strip_ansi(None))

    def test_format_xml_colors_only_a_terminal(self):
        import xml.etree.ElementTree as etree
        from mast.pprint import format_xml

        class Terminal(io.StringIO):
            def isatty(self):
                return True

        def formatted(stdout, **kwargs):
            with contextlib.redirect_stdout(stdout):
                return format_xml(etree.fromstring("<a><b>x</b></a>"),
                                  **kwargs)

        # A file, a pipe or a job: plain text, as a str
        plain = formatted(io.StringIO())
        self.assertIsInstance(plain, str)
        self.assertIn("<b>x</b>", plain)
        self.assertNotIn("\x1b", plain)
        self.assertIn("\x1b[", formatted(Terminal()))
        with captured():
            self.assertNotIn("\x1b", formatted(Terminal()))
        # An explicit choice wins
        self.assertIn("\x1b[", formatted(io.StringIO(), color=True))
        self.assertNotIn("\x1b", formatted(Terminal(), color=False))

    def test_result_defaults(self):
        self.assertEqual("", Result().text())
        self.assertEqual("<pre>a &amp; b</pre>", Text("a & b").html())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            Result().emit()
            Text("shown").emit()
        self.assertEqual("shown\n", out.getvalue())


class TestUninterrupted(unittest.TestCase):
    """A step that must end: an undo, or the cleanup after a change."""

    def test_a_cancel_does_not_stop_the_step(self):
        from mast.cli import checkpoint, guarded, listening, say
        from mast.cli import uninterrupted

        class Cancelled(BaseException):
            pass

        def stop(*_):
            raise Cancelled()
        heard = []

        def sink(message):
            heard.append(message)
            raise Cancelled()
        with listening(sink), guarded(stop):
            with uninterrupted() as stopped:
                checkpoint()
                say("one")
                say("two")
            self.assertEqual(heard, ["one", "two"])
            self.assertEqual([type(e) for e in stopped], [Cancelled])
            # After the step, a cancel stops the command again
            with self.assertRaises(Cancelled):
                checkpoint()
            with self.assertRaises(Cancelled):
                say("three")


class Texts(Params):
    name: str = Option("", help="A name.")
    one: str = Option("", single_line=True, help="One line.")
    many: list[str] = Option(default_factory=list, help="Some.")
    word: str = Option("", secret=True, help="A secret.")


class TestControlCharacters(unittest.TestCase):

    def problems(self, **values):
        from pydantic import ValidationError
        try:
            Texts(**values)
        except ValidationError as exc:
            return cli_params.error_messages(Texts, exc), str(exc)
        return None

    def test_control_characters_are_refused(self):
        for values in ({"name": "a\x00b"}, {"name": "a\x1bb"},
                       {"many": ["ok", "a\x7fb"]}, {"word": "pa\x00ss"}):
            with self.subTest(values=values):
                messages, text = self.problems(**values)
                self.assertIn("has a control character", messages[0])
                self.assertTrue(messages[0].startswith("--"), messages)
        # The value is not in the messages
        messages, _ = self.problems(name="secret\x1bvalue")
        self.assertNotIn("secret", " ".join(messages))

    def test_tabs_and_line_breaks_are_allowed(self):
        self.assertIsNone(self.problems(name="a\nb\tc\r\n",
                                        many=["a\tb"]))

    def test_a_single_line_option_refuses_line_breaks(self):
        for value in ("a\nb", "a\rb"):
            with self.subTest(value=value):
                messages, _ = self.problems(one=value)
                self.assertIn("--one", messages[0])
                self.assertIn("line break", messages[0])
        self.assertIsNone(self.problems(one="a\tb"))
        spec, = [s for s in cli_params.options(Texts) if s.name == "one"]
        self.assertTrue(spec.single_line)


class TestOptions(unittest.TestCase):

    def test_specs(self):
        specs = {spec.name: spec for spec in cli_params.options(Greet)}
        self.assertEqual(("-n", "--name"), specs["name"].flags)
        self.assertTrue(specs["name"].required)
        self.assertEqual(("--no-polite",), specs["polite"].flags)
        self.assertEqual("list", specs["tags"].kind)
        self.assertEqual([], specs["tags"].default)
        self.assertEqual(("plain", "fancy"), specs["style"].choices)
        self.assertIs(int, specs["times"].type)
        self.assertTrue(specs["password"].secret)


class TestOutcome(unittest.TestCase):
    def test_a_result_that_does_not_say_succeeded(self):
        for result in (Result(), Text("x"), Table(("a",), [("Failed",)])):
            self.assertEqual(result.outcomes(), [])
            self.assertEqual(result.outcome, "succeeded")

    def test_the_command_line_exits_with_the_outcome(self):
        class Failed(Text):
            def outcomes(self):
                return [False]

        def main(params: Greet):
            return Failed("it did not work")

        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                self.assertRaises(SystemExit) as raised:
            Cli(main=main).run(["-n", "World"])
        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(out.getvalue(), "it did not work\n")


class TestListOptionHelp(unittest.TestCase):

    def test_no_list_option_repeats_the_hint(self):
        """The command line adds "Give the option again for each value."
        to each list option, so its own help must not say it again."""
        from mast.jobs import registry
        repeats = []
        for command in registry.commands():
            for spec in cli_params.options(command.model):
                if spec.kind == "list" and \
                        "once for each" in (spec.help or "").lower():
                    repeats.append("{} {}".format(command.id, spec.name))
        self.assertEqual(repeats, [])


class TestAccess(unittest.TestCase):
    """The access of a command: which managed role has it."""

    def command(self, **declared):
        cli = Cli()

        @cli.command("thing", **declared)
        def thing(params: Greet):
            """A thing."""

        return cli.commands["thing"]

    def test_an_undeclared_access_fails_closed(self):
        from mast.cli import SENSITIVE, CHANGE, default_access
        self.assertEqual(self.command(effect="read").access_level, SENSITIVE)
        self.assertEqual(self.command(effect="change").access_level, CHANGE)
        self.assertIsNone(self.command(effect="read").access)
        self.assertEqual(default_access("read"), SENSITIVE)
        self.assertEqual(default_access("change"), CHANGE)

    def test_a_declared_access_is_kept(self):
        for effect, access in (("read", "read"), ("read", "sensitive"),
                               ("change", "change"),
                               ("change", "privileged")):
            with self.subTest(access=access):
                found = self.command(effect=effect, access=access)
                self.assertEqual(found.access, access)
                self.assertEqual(found.access_level, access)

    def test_an_access_that_does_not_go_with_the_effect_is_refused(self):
        for effect, access in (("read", "change"), ("read", "privileged"),
                               ("change", "read"),
                               ("change", "sensitive")):
            with self.subTest(effect=effect, access=access):
                with self.assertRaises(ValueError):
                    self.command(effect=effect, access=access)
        with self.assertRaises(ValueError):
            self.command(effect="read", access="admin")

    def test_every_command_of_the_plugins_declares_its_access(self):
        from collections import Counter
        from mast.jobs import registry
        found = {}
        for provider in ("datapower", "linux", "conformance"):
            if provider in registry.providers():
                found[provider] = registry.commands(provider)
        for provider, commands in found.items():
            with self.subTest(provider=provider):
                self.assertEqual(
                    [c.id for c in commands if c.access is None], [])
        if "datapower" in found:
            self.assertEqual(
                Counter((c.effect, c.access) for c in found["datapower"]),
                {("read", "read"): 30, ("read", "sensitive"): 6,
                 ("change", "change"): 64, ("change", "privileged"): 2})
        if "linux" in found:
            self.assertEqual(
                Counter((c.effect, c.access) for c in found["linux"]),
                {("read", "read"): 25, ("read", "sensitive"): 6,
                 ("change", "change"): 44, ("change", "privileged"): 3})


if __name__ == "__main__":
    unittest.main()
