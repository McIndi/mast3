"""
The tests of `mast plugins package` (mast.plugin_package): a release of
a new plugin, the same bytes from the same commit, and what stops it.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from importlib import metadata

from mast.testsuite.unit.test_mast_plugin_dev import PLUGINS, install, mast

from mast.plugin_package import _has_build

BUILDER = _has_build() or shutil.which("uv") is not None
EPOCH = "1767225600"  # 2026-01-01


@unittest.skipUnless(os.path.isdir(PLUGINS), "needs a checkout")
@unittest.skipUnless(BUILDER, "needs build or uv to build a wheel")
class TestPackage(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)
        done = mast("plugins", "new", "acme", "--tables", "--directory",
                    self.folder)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.plugin = os.path.join(self.folder, "mast-acme")
        self.dist = os.path.join(self.plugin, "dist")
        self.path = install(self.plugin, os.path.join(self.folder, "site"))

    def package(self, *argv, installed=True):
        env = {"SOURCE_DATE_EPOCH": EPOCH}
        if installed:
            env["PYTHONPATH"] = self.path
        return mast("plugins", "package", self.plugin, *argv, env=env)

    def sums(self):
        with open(os.path.join(self.dist, "SHA256SUMS")) as source:
            return dict(reversed(line.split()) for line in source)

    def test_a_release(self):
        done = self.package()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Packaged acme 0.1.0", done.stdout)
        self.assertIn("1 commands (0 change their targets), 0 templates, "
                      "1 tables", done.stdout)
        sums = self.sums()
        self.assertEqual(sorted(sums), [
            "mast_acme-0.1.0-py3-none-any.whl", "mast_acme-0.1.0.cdx.json",
            "mast_acme-0.1.0.plugin.json", "mast_acme-0.1.0.tar.gz"])
        for name, digest in sums.items():
            with open(os.path.join(self.dist, name), "rb") as source:
                self.assertEqual(
                    hashlib.sha256(source.read()).hexdigest(), digest, name)
        # What it gives, for the admin who decides whether to install it
        with open(os.path.join(self.dist,
                               "mast_acme-0.1.0.plugin.json")) as source:
            review = json.load(source)
        self.assertEqual(review["provider"], "acme")
        self.assertEqual([c["id"] for c in review["commands"]],
                         ["acme.list-targets"])
        self.assertEqual(review["templates"], [])
        self.assertEqual([c["access"] for c in review["commands"]],
                         ["read"])
        self.assertEqual(review["tables"], ["acme_readings"])
        self.assertEqual(review["sha256"],
                         sums["mast_acme-0.1.0-py3-none-any.whl"])
        # The SBOM: the wheel, and mcindi-mast among what it needs
        with open(os.path.join(self.dist,
                               "mast_acme-0.1.0.cdx.json")) as source:
            bom = json.load(source)
        self.assertEqual(bom["metadata"]["component"]["purl"],
                         "pkg:pypi/mast-acme@0.1.0")
        self.assertEqual(bom["metadata"]["component"]["hashes"][0]["content"],
                         sums["mast_acme-0.1.0-py3-none-any.whl"])
        self.assertEqual(bom["metadata"]["timestamp"], "2026-01-01T00:00:00Z")
        names = {c["name"].lower() for c in bom["components"]}
        self.assertIn("mcindi-mast", names)
        self.assertIn("sqlalchemy", names)
        # The extras that a requirement asks for: psycopg[binary]
        try:
            metadata.distribution("psycopg-binary")
        except metadata.PackageNotFoundError:
            pass
        else:
            self.assertIn("psycopg-binary", names)
        root = [d for d in bom["dependencies"]
                if d["ref"] == "pkg:pypi/mast-acme@0.1.0"]
        self.assertTrue(any(ref.startswith("pkg:pypi/mcindi-mast@")
                            for ref in root[0]["dependsOn"]))
        from mast.testsuite.cyclonedx import cyclonedx_errors
        self.assertEqual([e.message for e in cyclonedx_errors(bom)], [])

        # The same commit gives the same bytes, also when the files are
        # newer (a new clone) or older (an old checkout) than the commit
        os.utime(os.path.join(self.plugin, "mast_acme", "plugin.py"))
        os.utime(os.path.join(self.plugin, "mast_acme", "commands.py"),
                 (946684800, 946684800))
        again = self.package()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self.sums(), sums)

    def test_a_file_that_the_wheel_leaves_out(self):
        data = os.path.join(self.plugin, "mast_acme", "data")
        os.makedirs(data)
        with open(os.path.join(data, "rules.txt"), "w") as out:
            out.write("a rule\n")
        done = self.package()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("the wheel lacks 1 files of the package: "
                      "mast_acme/data/rules.txt", done.stderr)
        self.assertIn("[tool.setuptools.package-data]", done.stderr)

    def test_a_src_layout(self):
        # The package in src/: the check of the wheel walks it there
        shutil.move(os.path.join(self.plugin, "mast_acme"),
                    os.path.join(self.plugin, "src", "mast_acme"))
        pyproject = os.path.join(self.plugin, "pyproject.toml")
        with open(pyproject) as source:
            text = source.read()
        with open(pyproject, "w") as out:
            out.write(text.replace("[tool.setuptools.packages.find]\n",
                                   "[tool.setuptools.packages.find]\n"
                                   "where = [\"src\"]\n"))
        site = os.path.join(self.folder, "site")
        self.path = os.pathsep.join([site, os.path.join(self.plugin, "src")])
        done = self.package()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        data = os.path.join(self.plugin, "src", "mast_acme", "data")
        os.makedirs(data)
        with open(os.path.join(data, "rules.txt"), "w") as out:
            out.write("a rule\n")
        done = self.package()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("the wheel lacks 1 files of the package: "
                      "mast_acme/data/rules.txt", done.stderr)

    def test_a_failed_check_builds_nothing(self):
        manifest = os.path.join(self.plugin, "mast_acme", "plugin.py")
        with open(manifest) as source:
            text = source.read()
        with open(manifest, "w") as out:
            out.write(text.replace('CORE = ">=', 'CORE = ">=0.1,<9,>=', 1))
        done = self.package()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("a check failed, so nothing was built", done.stderr)
        self.assertIn("core = requirement", done.stderr)
        self.assertFalse(os.path.exists(self.dist))

    def test_the_plugin_must_be_installed_from_the_folder(self):
        done = self.package(installed=False)
        self.assertEqual(done.returncode, 1)
        self.assertIn("mast-acme is not installed in this Python. Run: "
                      "pip install -e", done.stderr)

    def test_a_folder_that_is_not_a_plugin(self):
        os.remove(os.path.join(self.plugin, "pyproject.toml"))
        done = self.package()
        self.assertEqual(done.returncode, 1)
        self.assertIn("has no pyproject.toml", done.stderr)


@unittest.skipUnless(os.path.isdir(PLUGINS), "needs a checkout")
class TestWheel(unittest.TestCase):
    """The check of the wheel, on wheels made by hand."""

    def wheel(self, files):
        import zipfile
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        path = os.path.join(folder, "mast_acme-1.0-py3-none-any.whl")
        with zipfile.ZipFile(path, "w") as archive:
            for name, text in files.items():
                archive.writestr(name, text)
        return path, folder

    def test_the_entry_point_and_the_requirement(self):
        from mast.plugin_package import wheel_problems
        path, folder = self.wheel({
            "mast_acme-1.0.dist-info/METADATA":
                "Name: mast-acme\nRequires-Dist: mcindi-mast>=4.0,<6\n",
            "mast_acme-1.0.dist-info/entry_points.txt":
                "[mast_plugin]\nacme = mast_acme.other:manifest\n"})
        os.makedirs(os.path.join(folder, "mast_acme"))
        problems = wheel_problems(
            path, folder, {"provider": "acme", "package": "mast_acme",
                           "entry": "mast_acme.plugin:manifest"},
            ">=4.0,<5")
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("no entry point 'acme = mast_acme.plugin:manifest'",
                      problems[0])
        self.assertIn("needs mcindi-mast<6,>=4.0 but Manifest.core is "
                      ">=4.0,<5", problems[1])


if __name__ == "__main__":
    unittest.main()
