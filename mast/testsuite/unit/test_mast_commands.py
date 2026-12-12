# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The one command registry (`mast.jobs.registry`), the plugins
(`mast.plugins`), the `mast` command (`mast.main`) and the names of 3.x
(`mast.v3`).
"""
import contextlib
import importlib.metadata
import io
import os
import shutil
import subprocess
import sys
import types
import unittest
from unittest import mock

from mast import plugins, roots, v3
from mast.cli import Cli, Option, Params
from mast.plugins import Kind
from mast.jobs import registry
from mast.web import catalog


class Nothing(Params):
    pass


def run_mast(*argv):
    """Run the mast command: (exit status, stdout, stderr)."""
    from mast import main
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class OnTargets(Params):
    targets: list[str] = Option(default_factory=list, target=True)


def fake_plugin(provider, commands=("look",), manifest_provider=None,
                cli_provider=None, broken=False, api=1, core=">=4.0.0.dev0",
                kinds=(), effect="change", targets=(), pages=(), needs=(),
                collectors=(), status=None, choices=None):
    """An entry point of `mast_plugin` whose manifest and commands are in
    a module made here. Its commands take the parameter `targets` if
    they accept `targets`. Return (entry point, module name)."""
    name = "mast_test_plugin_{}".format(provider)
    module = types.ModuleType(name)
    module.manifest = plugins.Manifest(
        provider=manifest_provider or provider, title=provider.title(),
        version="1.0", api=api, core=core, commands="{}:cli".format(name),
        kinds=kinds, pages=pages, collectors=collectors, status=status,
        choices=choices)
    if broken:
        module.manifest = plugins.Manifest(
            provider=provider, title="Broken", version="1.0", api=1,
            core=">=4.0.0.dev0", commands="mast_no_such_module:cli")
    cli = Cli(provider=cli_provider or provider, targets=targets)
    for command in commands:
        if targets or needs:
            def fn(params: OnTargets):
                pass
        else:
            def fn(params: Nothing):
                pass
        fn.__name__ = command.replace("-", "_")
        cli.command(command, effect=effect, needs=needs)(fn)
    module.cli = cli
    sys.modules[name] = module
    entry_point = importlib.metadata.EntryPoint(
        provider, "{}:manifest".format(name), plugins.GROUP)
    return entry_point, name


class PluginsCase(unittest.TestCase):
    """Replace the installed plugins with fakes. The conformance plugin
    of the tests (mast.testsuite.conformance) is kept unless
    `keep_conformance` is False."""

    keep_conformance = True

    def use(self, *entry_points):
        # None of the installed plugins: the fakes stand in for them
        found = list(entry_points)
        patch = mock.patch.object(
            importlib.metadata, "entry_points",
            lambda group=None: found if group == plugins.GROUP else [])
        patch.start()
        self.addCleanup(patch.stop)
        if not self.keep_conformance:
            patch = mock.patch.dict(os.environ)
            patch.start()
            self.addCleanup(patch.stop)
            os.environ.pop(plugins.CONFORMANCE, None)
        registry.reset()
        self.addCleanup(registry.reset)


class TestIdentity(unittest.TestCase):
    """One mapping: id PROVIDER.NAME, path mast/PROVIDER/NAME, command
    line `mast PROVIDER NAME`."""

    def test_every_plugin_command(self):
        commands = registry.commands("conformance")
        self.assertGreater(len(commands), 5)
        for command in commands:
            with self.subTest(command=command.name):
                self.assertEqual(command.id, "conformance." + command.name)
                self.assertEqual(command.path,
                                 "mast/conformance/" + command.name)
                self.assertEqual(command.invocation,
                                 "mast conformance " + command.name)
                self.assertIs(registry.resolve(command.id), command)

    def test_categories_are_not_part_of_the_name(self):
        self.assertEqual(registry.resolve("conformance.get-status").category,
                         "status")
        self.assertEqual(registry.resolve("conformance.collect-crypto").group,
                         "inventory")

    def test_examples_of_the_design(self):
        for command_id, invocation, path in (
                ("conformance.get-status", "mast conformance get-status",
                 "mast/conformance/get-status"),
                ("conformance.add-item", "mast conformance add-item",
                 "mast/conformance/add-item"),
                ("core.crypto-inventory", "mast crypto inventory",
                 "mast/core/crypto-inventory"),
                ("core.add-target", "mast targets add", "mast/core/add-target")):
            with self.subTest(command=command_id):
                command = registry.resolve(command_id)
                self.assertEqual((command.invocation, command.path),
                                 (invocation, path))

    def test_each_core_command_names_its_id(self):
        names = [c.id_name for c in registry.commands(roots.CORE)]
        self.assertEqual(len(names), len(set(names)))
        for command in registry.commands(roots.CORE):
            with self.subTest(command=command.invocation):
                root = command.invocation.split()[1]
                self.assertIn(root, roots.ROOTS)
                self.assertFalse(roots.ROOTS[root].program)
                # The management commands of core run directly; those
                # that talk to targets are jobs
                if root != "crypto" and command.id != "core.collect-status":
                    self.assertFalse(command.queued)

    def test_the_queue_refuses_a_command_that_is_not_a_job(self):
        from mast.jobs import queue
        with self.assertRaises(queue.NotQueued):
            queue.submit("core.list-targets", {})


class TestRegistration(PluginsCase):

    def test_a_plugin_is_found_by_its_entry_point(self):
        entry_point, _ = fake_plugin("acme", ("get-status", "reboot"))
        self.use(entry_point)
        self.assertEqual(registry.providers(), ["core", "acme", "conformance"])
        self.assertEqual(registry.resolve("acme.reboot").invocation,
                         "mast acme reboot")
        # The same name in another provider is another command
        self.assertIsNot(registry.resolve("acme.get-status"),
                         registry.resolve("conformance.get-status"))

    def test_a_reserved_name_is_refused(self):
        entry_point, _ = fake_plugin("targets")
        self.use(entry_point)
        self.assertNotIn("targets", registry.providers())
        (failure,) = [f for f in plugins.failures() if f.name == "targets"]
        self.assertIn("is a name of core", failure.reason)

    def test_the_manifest_must_name_its_entry_point(self):
        entry_point, _ = fake_plugin("acme", manifest_provider="other")
        self.use(entry_point)
        self.assertNotIn("acme", registry.providers())
        self.assertIn("names the provider 'other'",
                      plugins.failures()[0].reason)

    def test_a_broken_plugin_leaves_the_others(self):
        broken, _ = fake_plugin("broken", broken=True)
        self.use(broken)
        commands = registry.commands()
        self.assertTrue(any(c.provider == "conformance" for c in commands))
        self.assertFalse(any(c.provider == "broken" for c in commands))
        (failure,) = [f for f in plugins.failures() if f.name == "broken"]
        self.assertIn("cannot be loaded", failure.reason)
        with self.assertRaises(registry.UnknownCommand):
            registry.resolve("broken.look")

    def test_a_cli_of_another_provider_is_refused(self):
        entry_point, _ = fake_plugin("acme", cli_provider="other")
        self.use(entry_point)
        registry.commands()
        self.assertIn("acme", [f.name for f in plugins.failures()])
        self.assertIn("conformance", registry.providers())

    def test_a_bad_command_registers_none_of_the_plugin(self):
        # A Cli refuses two commands with one name, so a plugin cannot
        # have two ids that are the same. A command whose id is not its
        # name is refused, and the whole plugin with it.
        entry_point, name = fake_plugin("acme", ("look",))
        cli = sys.modules[name].cli

        def other(params: Nothing):
            pass
        cli.command("other", effect="change")(other)
        cli.commands["other"].id_name = "look"
        self.use(entry_point)
        commands = registry.commands()
        self.assertFalse(any(c.provider == "acme" for c in commands))
        (failure,) = [f for f in plugins.failures() if f.name == "acme"]
        self.assertIn("the id of a plugin command is its name", failure.reason)

    def test_a_duplicate_core_id_fails_registration(self):
        cli = Cli(provider="core", prog="mast extra", queued=False)

        def again(params: Nothing):
            pass
        cli.command("again", effect="change", id="add-target")(again)
        clis = registry._core_clis()
        clis.append(cli)
        self.addCleanup(clis.remove, cli)
        registry._invalidate()
        self.addCleanup(registry._invalidate)
        with self.assertRaises(registry.RegistrationError) as caught:
            registry.commands()
        self.assertIn("core.add-target", str(caught.exception))

    def test_two_plugins_with_one_provider(self):
        first, _ = fake_plugin("acme", ("look",))
        second = importlib.metadata.EntryPoint(
            "acme", first.value, plugins.GROUP)
        self.use(first, second)
        self.assertIn("acme", registry.providers())
        self.assertIn("already given", [f for f in plugins.failures()
                                        if f.name == "acme"][0].reason)


class TestPluginApi(PluginsCase):
    """Plugin API 1: the manifest, and what every command declares. A
    plugin with one fault is left out whole, with what to do."""

    def failure(self, name):
        registry.commands()
        found = plugins.failure(name)
        self.assertIsNotNone(found, plugins.failures())
        self.assertNotIn(name, registry.providers())
        self.assertFalse(registry.commands(name))
        # Core and the other plugins stay
        self.assertTrue(registry.commands("core"))
        self.assertTrue(registry.commands("conformance"))
        return found

    def test_a_good_plugin(self):
        entry_point, _ = fake_plugin(
            "acme", ("get-status",), kinds=(Kind("acme", "Acme"),),
            effect="read", targets=("acme",))
        self.use(entry_point)
        command = registry.resolve("acme.get-status")
        self.assertEqual((command.effect, command.targets,
                          command.target_params), ("read", ("acme",),
                                                   ("targets",)))
        self.assertIsNone(plugins.failure("acme"))

    def test_another_plugin_api(self):
        entry_point, _ = fake_plugin("acme", api=2)
        self.use(entry_point)
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.INCOMPATIBLE)
        self.assertIn("plugin API 2", found.reason)
        self.assertIn("plugin API 1", found.fix)

    def test_another_version_of_core(self):
        entry_point, _ = fake_plugin("acme", core=">=5")
        self.use(entry_point)
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.INCOMPATIBLE)
        self.assertIn("it needs MAST >=5", found.reason)
        self.assertIn("or a MAST >=5", found.fix)

    def test_core_versions_that_are_not_a_specifier(self):
        entry_point, _ = fake_plugin("acme", core="four")
        self.use(entry_point)
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.INVALID)
        self.assertIn("Report this to the authors", found.fix)

    def test_a_kind_of_core(self):
        entry_point, _ = fake_plugin("acme",
                                     kinds=(Kind("endpoint", "Mine"),))
        self.use(entry_point)
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.CONFLICT)
        self.assertIn("a kind of core", found.reason)

    def test_a_kind_of_two_plugins_is_of_neither(self):
        first, _ = fake_plugin("acme", kinds=(Kind("widget", "A"),))
        second, _ = fake_plugin("bolt", kinds=(Kind("widget", "B"),
                                               Kind("bolt", "Bolt")))
        self.use(first, second)
        for name in ("acme", "bolt"):
            with self.subTest(plugin=name):
                found = self.failure(name)
                self.assertEqual(found.problem, plugins.CONFLICT)
                self.assertIn("the kind 'widget' is given by the "
                              "plugin acme and the plugin bolt", found.reason)
                self.assertIn("Uninstall all but one of", found.fix)

    def test_a_command_without_an_effect(self):
        entry_point, _ = fake_plugin("acme", ("look", "reboot"), effect=None)
        self.use(entry_point)
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.INVALID)
        self.assertIn("mast acme look: it declares no effect", found.reason)
        self.assertIn("mast acme reboot", found.reason)

    def test_a_command_may_accept_the_kind_of_another_plugin(self):
        entry_point, _ = fake_plugin("acme", ("audit-gateway",),
                                     targets=("device",), effect="read")
        self.use(entry_point)
        self.assertEqual(
            registry.accepted_kinds(registry.resolve("acme.audit-gateway")),
            ["device"])

    def test_a_command_of_a_kind_that_is_not_installed(self):
        # The rest of the plugin works; the command says what to install
        entry_point, name = fake_plugin("acme", ("look",))
        cli = sys.modules[name].cli

        def on_linux(params: OnTargets):
            pass
        cli.command("on-linux", effect="read", targets=("linux",))(on_linux)
        self.use(entry_point)
        self.assertIsNone(plugins.failure("acme"))
        self.assertIsNotNone(registry.resolve("acme.look"))
        with self.assertRaises(registry.UnknownCommand) as caught:
            registry.resolve("acme.on-linux")
        self.assertIn("accepts only the kinds linux, which no installed "
                      "plugin gives", str(caught.exception))
        self.assertEqual([c.id for c, _ in registry.unavailable("acme")],
                         ["acme.on-linux"])
        self.assertNotIn("acme.on-linux",
                         [c["id"] for c in catalog.all_commands()])

    def test_names_of_kinds_and_capabilities(self):
        cli = Cli(provider="acme")

        def look(params: OnTargets):
            pass
        for bad in ({"targets": ("*",)}, {"targets": ("Big",)},
                    {"needs": "collect-crypto"}, {"needs": ("a b",)}):
            with self.subTest(declaration=bad):
                with self.assertRaises(ValueError):
                    cli.command("look", effect="read", **bad)(look)
        entry_point, _ = fake_plugin("acme", kinds=(Kind("Acme", "A"),))
        self.use(entry_point)
        self.assertEqual(self.failure("acme").problem, plugins.INVALID)

    def test_a_command_of_core_names_no_kind_of_a_plugin(self):
        cli = Cli(provider="core", prog="mast extra")

        def extra(params: OnTargets):
            pass
        cli.command("extra", effect="read", id="extra",
                    targets=("device",))(extra)
        clis = registry._core_clis()
        clis.append(cli)
        self.addCleanup(clis.remove, cli)
        registry._invalidate()
        self.addCleanup(registry._invalidate)
        with self.assertRaises(registry.RegistrationError) as caught:
            registry.commands()
        self.assertIn("which is not a kind of core", str(caught.exception))

    def test_a_missing_plugin(self):
        self.use()
        with self.assertRaises(registry.UnknownCommand) as caught:
            registry.resolve("linux.get-status")
        self.assertIn("no installed plugin gives the provider 'linux'",
                      str(caught.exception))
        self.assertIn("Install the plugin", str(caught.exception))

    def test_the_job_of_a_plugin_that_was_left_out(self):
        entry_point, _ = fake_plugin("acme", api=2)
        self.use(entry_point)
        with self.assertRaises(registry.UnknownCommand) as caught:
            registry.resolve("acme.look")
        message = str(caught.exception)
        self.assertIn("the plugin acme was left out", message)
        self.assertIn("plugin API 1", message)

    def test_a_plugin_whose_page_does_not_load(self):
        from mast.web.page import load_pages
        entry_point, _ = fake_plugin(
            "acme", pages=("mast_no_such_module:page",))
        self.use(entry_point)
        names = [page.name for page in load_pages()]
        # The page of the conformance plugin stays
        self.assertIn("devices", names)
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.BROKEN)
        self.assertIn("its pages cannot be loaded", found.reason)

    def test_a_plugin_page_that_takes_the_name_of_another(self):
        import flask
        from mast.web.page import Page, load_pages
        entry_point, name = fake_plugin("acme", pages=("{}:page".format(
            "mast_test_plugin_acme"),))
        sys.modules[name].page = Page(
            name="jobs", title="Not jobs", order=1, requires="read",
            blueprint=flask.Blueprint("acme_jobs", __name__))
        self.use(entry_point)
        pages = {page.name: page for page in load_pages()}
        self.assertEqual(pages["jobs"].title, "Jobs")
        found = self.failure("acme")
        self.assertEqual(found.problem, plugins.CONFLICT)
        self.assertIn("takes the name 'jobs'", found.reason)

    def test_pages_that_are_not_module_attributes(self):
        entry_point, _ = fake_plugin("acme", pages="mast.web.pages.jobs:page")
        self.use(entry_point)
        self.assertEqual(self.failure("acme").problem, plugins.INVALID)

    def test_the_command_line_says_what_to_do(self):
        entry_point, _ = fake_plugin("acme", api=2)
        self.use(entry_point)
        code, out, err = run_mast("plugins", "list")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"acme .*left out")
        self.assertIn("plugin API 1", out)
        code, _, err = run_mast("acme", "look")
        self.assertEqual(code, 2)
        self.assertIn("the plugin acme was left out", err)
        self.assertIn("plugin API 1", err)


class TestCoreAndPluginVersions(PluginsCase):
    """The versions of core that a plugin takes (`Manifest.core`), in
    both directions (step 14 of docs/design/mast-4.0.md): a newer core
    with an older plugin, an older core with a newer plugin."""

    def loads(self, core_version, supported):
        entry_point, _ = fake_plugin("acme", core=supported)
        self.use(entry_point)
        with mock.patch.object(plugins, "_core_version",
                               lambda: core_version):
            registry.commands()
            return plugins.failure("acme")

    def test_the_combinations(self):
        cases = (
            # A newer core with an older plugin of the same major version
            ("4.0.0", ">=4.0.0.dev0,<5", True),
            ("4.7.2", ">=4.0.0.dev0,<5", True),
            ("4.1.0.dev3", ">=4.1.0.dev0,<5", True),
            # An older core with a newer plugin
            ("4.0.0", ">=4.2,<5", False),
            ("4.1.9", ">=4.2,<5", False),
            # Another major version of core
            ("5.0.0", ">=4.0.0.dev0,<5", False),
            ("3.4.1", ">=4.0.0.dev0,<5", False))
        for core_version, supported, loaded in cases:
            with self.subTest(core=core_version, supported=supported):
                found = self.loads(core_version, supported)
                if loaded:
                    self.assertIsNone(found)
                else:
                    self.assertEqual(found.problem, plugins.INCOMPATIBLE)
                    self.assertIn("it needs MAST {}, and this is MAST "
                                  "{}".format(supported, core_version),
                                  found.reason)

    def test_the_installed_plugins_take_the_whole_4x_line(self):
        """And their distributions need the same versions of mcindi-mast
        as their manifests say."""
        from packaging.requirements import Requirement
        from packaging.specifiers import SpecifierSet
        found = 0
        for entry_point in importlib.metadata.entry_points(
                group=plugins.GROUP):
            manifest = entry_point.load()
            supported = SpecifierSet(manifest.core)
            with self.subTest(plugin=entry_point.name):
                for version in ("4.0.0", "4.0.1", "4.99.0"):
                    self.assertIn(version, supported)
                for version in ("3.4.1", "5.0.0"):
                    self.assertNotIn(version, supported)
                requirements = [
                    Requirement(text) for text in
                    entry_point.dist.requires or ()]
                core = [r for r in requirements if r.name == "mcindi-mast"]
                self.assertEqual(len(core), 1, requirements)
                self.assertEqual(core[0].specifier, supported)
            found += 1
        if not found:
            self.skipTest("no plugin is installed")


class TestKinds(PluginsCase):
    """A target has a base kind and extensions; an extension extends a
    kind of any plugin, and inherits its capabilities and its
    commands."""

    def failure(self, name):
        return TestPluginApi.failure(self, name)

    def apic(self, **kwargs):
        """A plugin with an extension of the kind device (of the
        conformance plugin)."""
        kwargs.setdefault("kinds", (Kind(
            "apic-gateway", "API Connect gateway", extends="device",
            capabilities=("apic-gateway-service",)),))
        return fake_plugin("apic", ("sync-gateway",),
                           targets=("apic-gateway",), effect="change",
                           **kwargs)

    def test_an_extension_of_the_kind_of_another_plugin(self):
        entry_point, _ = self.apic()
        self.use(entry_point)
        self.assertEqual(plugins.lineage("apic-gateway"),
                         ["apic-gateway", "device"])
        self.assertEqual(plugins.provider_of("apic-gateway"), "apic")
        # It has the capabilities of a device as well as its own
        self.assertEqual(plugins.capabilities("apic-gateway"), {
            "apic-gateway-service", plugins.COLLECT_CRYPTO,
            plugins.COLLECT_STATUS,
            plugins.TEST_CREDENTIALS})
        # The commands of devices take it; its own commands take only it
        self.assertEqual(
            registry.accepted_kinds(registry.resolve("conformance.get-status")),
            ["apic-gateway", "device", "host"])
        self.assertEqual(
            registry.accepted_kinds(registry.resolve("apic.sync-gateway")),
            ["apic-gateway"])
        # Core finds it by its capabilities
        self.assertEqual(
            registry.accepted_kinds(registry.resolve("core.crypto-inventory")),
            ["apic-gateway", "device", "endpoint", "host"])
        help_text = " ".join(registry.resolve("conformance.get-status")
                             .parser.format_help().split())
        self.assertIn("Targets: apic-gateway, device, host.", help_text)

    def test_an_extension_of_a_kind_that_is_not_installed(self):
        entry_point, _ = fake_plugin("django", kinds=(Kind(
            "django", "Django site", extends="linux"),))
        self.use(entry_point)
        found = self.failure("django")
        self.assertEqual(found.problem, plugins.MISSING)
        self.assertIn("extends the kind 'linux', which no installed plugin "
                      "gives", found.reason)
        self.assertIn("Install the plugin that gives the kind 'linux'",
                      found.fix)

    def test_an_extension_goes_with_the_plugin_that_it_extends(self):
        # linux is left out for a fault in a command, after its kinds
        # were read: django, which extends it, goes too
        base, _ = fake_plugin("linux", ("get-status",), effect=None,
                              kinds=(Kind("linux", "Linux host"),))
        extension, _ = fake_plugin("django", kinds=(Kind(
            "django", "Django site", extends="linux"),))
        self.use(base, extension)
        self.assertEqual(self.failure("linux").problem, plugins.INVALID)
        self.assertEqual(self.failure("django").problem, plugins.MISSING)
        self.assertNotIn("django", plugins.kinds())

    def test_a_scope_that_is_not_a_name(self):
        bad, _ = fake_plugin("acme", kinds=(Kind("a", "A", scope="A Dir"),))
        self.use(bad)
        self.assertEqual(self.failure("acme").problem, plugins.INVALID)
        self.assertIn("scope", plugins.failure("acme").reason)

    def test_collectors_that_cannot_be_used(self):
        from mast.plugins import Collector
        for collectors, says in (
                ("acme.config", "not a tuple"),
                (("acme.config",), "is not a Collector"),
                ((Collector("config", ("a",), "acme.collect"),),
                 "does not start with"),
                ((Collector("acme.c", ("a",), "acme.collect"),
                  Collector("acme.c", ("a",), "acme.collect")), "two"),
                ((Collector("acme.c", "a", "acme.collect"),), "kinds"),
                ((Collector("acme.c", ("a",), "bolt.collect"),),
                 "not one of its commands"),
                ((Collector("acme.c", ("a",), "acme.collect",
                            params="acme"),), "module:function"),
                ((Collector("acme.c", ("a",), "acme.collect",
                            ports="acme"),), "the ports"),
                ((Collector("acme.c", ("a",), "acme.collect",
                            support="acme"),), "the support")):
            plugins.reset()
            bad, _ = fake_plugin("acme", kinds=(Kind("a", "A"),),
                                 collectors=collectors)
            self.use(bad)
            self.assertEqual(self.failure("acme").problem, plugins.INVALID,
                             says)
            self.assertIn(says, plugins.failure("acme").reason)

    def test_the_connectivity_test_of_a_kind(self):
        # Its own, else its credential test; and the check of the manifest
        self.assertEqual(plugins.connectivity_test("device"),
                         "conformance.test-connectivity")
        self.assertEqual(plugins.connectivity_test("host"),
                         "conformance.check-credentials")
        self.assertIsNone(plugins.connectivity_test("endpoint"))
        plugins.reset()
        bad, _ = fake_plugin("acme", kinds=(Kind(
            "a", "A", connectivity_test="no dot"),))
        self.use(bad)
        self.assertEqual(self.failure("acme").problem, plugins.INVALID)
        self.assertIn("connectivity test", plugins.failure("acme").reason)

    def test_a_status_or_choices_that_cannot_be_used(self):
        for kwargs, says in (({"status": "acme.status"}, "its status"),
                             ({"choices": "acme:choices"}, "its choices")):
            plugins.reset()
            bad, _ = fake_plugin("acme", **kwargs)
            self.use(bad)
            self.assertEqual(self.failure("acme").problem, plugins.INVALID)
            self.assertIn(says, plugins.failure("acme").reason)

    def test_the_collector_of_a_kind(self):
        from mast.plugins import Collector
        linux, _ = fake_plugin("linux", kinds=(Kind("linux", "Linux"),),
                               collectors=(Collector(
                                   "linux.files", ("linux",),
                                   "linux.collect"),))
        django, _ = fake_plugin("django", kinds=(
            Kind("django", "Django", extends="linux"),
            Kind("wagtail", "Wagtail", extends="django")),
            collectors=(Collector("django.settings", ("django",),
                                  "django.collect"),))
        self.use(linux, django)
        # The nearest kind wins
        self.assertEqual(plugins.collector_of("wagtail")[1].name,
                         "django.settings")
        self.assertEqual(plugins.collector_of("linux"),
                         ("linux", Collector("linux.files", ("linux",),
                                             "linux.collect")))
        # Core reads an endpoint itself
        self.assertEqual(plugins.collector_of("endpoint")[0], "core")
        self.assertEqual([c.name for _, c in plugins.collectors()],
                         ["core.tls-endpoint", "conformance.config",
                          "django.settings", "linux.files"])

    def test_extensions_in_a_circle(self):
        first, _ = fake_plugin("acme", kinds=(Kind("a", "A", extends="b"),))
        second, _ = fake_plugin("bolt", kinds=(Kind("b", "B", extends="a"),))
        self.use(first, second)
        self.assertEqual(self.failure("acme").problem, plugins.INVALID)
        self.assertIn("extends itself", plugins.failure("acme").reason)

    def test_extensions_of_extensions(self):
        linux, _ = fake_plugin("linux", kinds=(Kind(
            "linux", "Linux host", capabilities=("ssh",)),))
        django, _ = fake_plugin("django", ("restart-app",),
                                targets=("django",), kinds=(
            Kind("django", "Django site", extends="linux",
                 capabilities=("restart-app",)),
            Kind("wagtail", "Wagtail site", extends="django")))
        self.use(linux, django)
        self.assertEqual(plugins.lineage("wagtail"),
                         ["wagtail", "django", "linux"])
        self.assertEqual(plugins.capabilities("wagtail"),
                         {"ssh", "restart-app"})
        self.assertEqual(plugins.accepting(targets=("linux",)),
                         ["django", "linux", "wagtail"])
        self.assertEqual(plugins.accepting(needs=("restart-app",)),
                         ["django", "wagtail"])

    def test_a_capability_that_no_kind_has(self):
        cli = Cli(provider="core", prog="mast extra")

        def extra(params: OnTargets):
            pass
        cli.command("extra", effect="read", id="extra",
                    needs=("make-coffee",))(extra)
        clis = registry._core_clis()
        clis.append(cli)
        self.addCleanup(clis.remove, cli)
        registry._invalidate()
        self.addCleanup(registry._invalidate)
        command = registry.resolve("core.extra")
        self.assertEqual(registry.accepted_kinds(command), [])
        self.assertIn("no installed kind can make-coffee",
                      command.parser.format_help())

    def test_the_help_of_core_names_the_installed_kinds(self):
        entry_point, _ = self.apic()
        self.use(entry_point)
        code, out, _ = run_mast("crypto", "inventory", "--help")
        self.assertEqual(code, 0)
        self.assertIn("Targets: apic-gateway, device, endpoint, host.",
                      " ".join(out.split()))

    def test_the_command_line_lists_the_kinds(self):
        entry_point, _ = self.apic()
        self.use(entry_point)
        code, out, _ = run_mast("plugins", "kinds")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"(?m)^apic-gateway +API Connect gateway +apic "
                              r"+device +apic-gateway-service +"
                              r"collect-crypto, collect-status, "
                              r"test-credentials")
        self.assertRegex(out, r"(?m)^device .*\(base kind\)")
        self.assertRegex(out, r"(?m)^endpoint .*core")


class TestDeclarations(unittest.TestCase):
    """What every real command declares."""

    def test_every_command_declares_an_effect(self):
        for command in registry.commands():
            with self.subTest(command=command.id):
                self.assertIn(command.effect, ("read", "change"))
                self.assertEqual(command.problems(), [])

    def test_core_commands_name_no_kind_of_a_plugin(self):
        for command in registry.commands("core"):
            with self.subTest(command=command.id):
                # Only core's own kinds (an endpoint)
                self.assertLessEqual(set(command.targets),
                                     {k.name for k in plugins.CORE_KINDS})
                self.assertTrue(set(command.needs) <= {
                    plugins.COLLECT_CRYPTO, plugins.TEST_CREDENTIALS,
                    plugins.COLLECT_STATUS})

    def test_secret_parameters(self):
        command = registry.resolve("conformance.get-status")
        self.assertEqual(command.secret_params, ("credentials",))
        self.assertEqual(command.target_params, ("appliances",))

    def test_the_help_says_what_the_command_does(self):
        help_text = registry.resolve("conformance.add-item") \
            .parser.format_help()
        self.assertIn("Effect: it changes its targets or MAST. "
                      "Targets: device, host.", " ".join(help_text.split()))
        help_text = registry.resolve("core.list-targets").parser.format_help()
        self.assertIn("Effect: it only reads.", help_text)

    def test_a_target_parameter_needs_a_kind_and_the_other_way(self):
        cli = Cli(provider="acme")

        def one(params: OnTargets):
            pass

        def two(params: Nothing):
            pass
        cli.command("one", effect="read")(one)
        cli.command("two", effect="read", targets=("acme",))(two)
        self.assertIn("accepts no kind of target",
                      cli.commands["one"].problems()[0])
        self.assertIn("no parameter names them",
                      cli.commands["two"].problems()[0])

    def test_a_bad_effect_is_refused_at_once(self):
        cli = Cli(provider="acme")

        def look(params: Nothing):
            pass
        with self.assertRaises(ValueError):
            cli.command("look", effect="write")(look)
        with self.assertRaises(ValueError):
            cli.command("look", effect="read", targets="acme")(look)
        # A command that changes only its own login changes
        with self.assertRaises(ValueError):
            cli.command("look", effect="read", own_login=True)(look)


class TestCatalog(unittest.TestCase):

    def test_what_the_web_offers(self):
        offered = {c["id"] for c in catalog.all_commands()}
        self.assertIn("conformance.get-status", offered)
        self.assertIn("core.crypto-inventory", offered)
        # Not a job, but a plugin command: it runs now
        self.assertIn("conformance.echo", offered)
        # Core management, and what MAST runs itself
        for command_id in ("core.add-target", "core.add-user"):
            self.assertNotIn(command_id, offered)
            with self.assertRaises(catalog.CommandNotFound):
                catalog.find(command_id)


class TestMastCommand(unittest.TestCase):

    def run_mast(self, *argv):
        return run_mast(*argv)

    def test_help_lists_the_roots_and_the_plugins(self):
        for argv in ((), ("--help",), ("-h",)):
            code, out, _ = self.run_mast(*argv)
            self.assertEqual(code, 0)
            self.assertIn("usage: mast [--home PATH] [--as NAME] ROOT", out)
            for name in roots.ROOTS:
                self.assertRegex(out, r"(?m)^  {} ".format(name))
            self.assertRegex(out, r"(?m)^  conformance +Conformance tests")

    def test_an_unknown_root(self):
        code, _, err = self.run_mast("nothing")
        self.assertEqual(code, 2)
        self.assertIn("'nothing' is not a root of mast", err)

    def test_an_unknown_option(self):
        code, _, err = self.run_mast("--nope")
        self.assertEqual(code, 2)
        self.assertIn("unknown option --nope", err)

    def test_a_plugin_root(self):
        code, out, _ = self.run_mast("conformance", "echo", "-s", "user:pass")
        self.assertEqual((code, out), (0, "user:pass\n"))

    def test_a_core_root(self):
        code, out, _ = self.run_mast("plugins", "list")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"(?m)^conformance +Conformance tests .* loaded")

    def test_no_home_is_needed_for_the_help_and_the_version(self):
        env = {k: v for k, v in os.environ.items() if k != "MAST_HOME"}
        outside = os.path.abspath(os.sep)
        for argv, expected in (([], "plugins:"), (["version"], "Version")):
            with self.subTest(argv=argv):
                done = subprocess.run(
                    [sys.executable, "-c",
                     "import sys; sys.executable = sys.argv[1]; "
                     "import mast.main; sys.exit(mast.main.main(sys.argv[2:]))",
                     os.path.join(outside, "python3")] + argv,
                    cwd=outside, env=env, capture_output=True, text=True,
                    timeout=60)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(expected, done.stdout)


class TestV3Names(unittest.TestCase):

    def test_the_merged_commands(self):
        for name in ("flush-aaa-cache", "flush-arp-cache",
                     "flush-document-cache"):
            sources = sorted(old for old, new in v3.COMMANDS.items()
                             if new == "datapower." + name)
            self.assertEqual(len(sources), 2, sources)
        self.assertEqual(v3.command("deployment.get-file"),
                         v3.command("system.get-file"))
        self.assertEqual(v3.command("crypto.inventory-appliance"),
                         "datapower.collect-crypto")
        self.assertEqual(v3.command("status.collect"),
                         "datapower.collect-status")
        self.assertEqual(v3.command("crypto.inventory"),
                         "core.crypto-inventory")
        self.assertIsNone(v3.command("nothing.at-all"))
        self.assertIsNone(v3.command("deployment.git-deploy"))
        self.assertIn("removed", v3.removed("deployment.git-deploy"))
        self.assertIsNone(v3.removed("system.get-status"))

if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "the umask of POSIX")
class TestPrivateFiles(unittest.TestCase):
    """What MAST writes is not for the other users of the system (the
    job database, the logs, the uploads, the backups)."""

    def test_the_other_users_get_nothing(self):
        import stat
        import tempfile
        from mast.main import private_files
        before = os.umask(0o022)
        self.addCleanup(os.umask, before)
        private_files()
        self.assertEqual(os.umask(0o022), 0o027)
        private_files()
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        path = os.path.join(folder, "jobs.db")
        with open(path, "w") as fout:
            fout.write("x")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o007, 0)
        # A stricter umask stays as it is
        os.umask(0o077)
        private_files()
        self.assertEqual(os.umask(0o077), 0o077)
