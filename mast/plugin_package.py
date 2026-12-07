"""
_module_: `mast.plugin_package`

`mast plugins package [FOLDER]`: what a release of a plugin needs, in
`FOLDER/dist`. It needs no MAST home.

1. The checks of `mast plugins check`, on the plugin of FOLDER as it is
installed (`pip install -e FOLDER`). A failed check stops it.
2. The wheel and the source distribution, built by `python -m build` (or
`uv build` where `build` is not installed). With `SOURCE_DATE_EPOCH`
from the last commit when FOLDER is a git checkout, so that two builds
of one commit are the same.
3. A check of the wheel: every file of the package in FOLDER is in it,
its entry point names the manifest, and it needs `mcindi-mast` in the
versions of `Manifest.core`.
4. `NAME-VERSION.cdx.json`: the software bill of materials (CycloneDX
1.6) of the wheel and of the packages that it needs, as they are
installed here.
5. `NAME-VERSION.plugin.json`: what the plugin gives an installation (its
kinds, its commands and whether each changes its targets, its groups
and their rules, its tables) and the results of the checks, for the
person who decides whether to install it.
6. `SHA256SUMS` of these files.
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import uuid
import zipfile
import gzip
from datetime import datetime, timezone

__all__ = ["package_program", "package", "sbom", "wheel_problems",
           "Packaged"]

_SPEC = "1.6"


class PackageError(Exception):
    """The plugin cannot be packaged: the message says why and what to
    do."""


class Packaged(object):
    """The files that `package` made, in `out`, and what it found."""

    def __init__(self, out, files, checks, description, warnings):
        self.out = out
        self.files = files
        self.checks = checks
        self.description = description
        self.warnings = warnings


def _normal(name):
    """The name of a distribution in the names of its files."""
    return re.sub(r"[-_.]+", "_", name).lower()


def _project(folder):
    path = os.path.join(folder, "pyproject.toml")
    if not os.path.isfile(path):
        raise PackageError("{} has no pyproject.toml: give the folder of "
                           "the plugin".format(folder))
    with open(path, "rb") as source:
        project = tomllib.load(source).get("project", {})
    from mast.plugins import GROUP
    entries = project.get("entry-points", {}).get(GROUP, {})
    if len(entries) != 1:
        raise PackageError(
            "pyproject.toml must have one entry point in "
            "[project.entry-points.{}] (it has {})".format(
                GROUP, len(entries)))
    if "version" not in project:
        raise PackageError("pyproject.toml must give project.version: a "
                           "release has a fixed version")
    (provider, target), = entries.items()
    return {"name": project["name"], "version": str(project["version"]),
            "provider": provider, "entry": target,
            "package": target.split(":")[0].split(".")[0],
            "license": project.get("license")}


def _installed_here(project, folder):
    """The plugin of `folder` must be the one that this Python loads."""
    from importlib import metadata
    from importlib.util import find_spec
    try:
        installed = metadata.distribution(project["name"])
    except metadata.PackageNotFoundError:
        raise PackageError(
            "{} is not installed in this Python. Run: pip install -e "
            "{}".format(project["name"], folder))
    if installed.version != project["version"]:
        raise PackageError(
            "{} {} is installed, but pyproject.toml says {}. Run: pip "
            "install -e {}".format(project["name"], installed.version,
                                   project["version"], folder))
    spec = find_spec(project["package"])
    origin = os.path.realpath(os.path.dirname(spec.origin)) \
        if spec and spec.origin else ""
    # The folder of the package, as installed from FOLDER: FOLDER/PACKAGE
    # or FOLDER/src/PACKAGE. The check of the wheel walks it
    project["location"] = origin
    if not origin.startswith(os.path.realpath(folder) + os.sep):
        raise PackageError(
            "the package {} is loaded from {}, not from {}. Run: pip "
            "install -e {}".format(project["package"], origin or "nowhere",
                                   folder, folder))
    return installed


def _source_date_epoch(folder):
    if "SOURCE_DATE_EPOCH" in os.environ:
        return os.environ["SOURCE_DATE_EPOCH"]
    if not os.path.isdir(os.path.join(folder, ".git")) or \
            not shutil.which("git"):
        return None
    done = subprocess.run(["git", "-C", folder, "log", "-1", "--format=%ct"],
                          capture_output=True, text=True)
    value = done.stdout.strip()
    return value if done.returncode == 0 and value.isdigit() else None


def _has_build():
    """Whether pypa/build is installed: a folder named build (a
    namespace package) is not it."""
    from importlib.util import find_spec
    try:
        return find_spec("build.__main__") is not None
    except ImportError:
        return False


def _builder(choice):
    if choice in ("auto", "build"):
        if _has_build():
            return [sys.executable, "-m", "build", "--sdist", "--wheel",
                    "--outdir"]
        if choice == "build":
            raise PackageError("build is not installed: pip install build")
    uv = shutil.which("uv")
    if uv:
        return [uv, "build", "--sdist", "--wheel", "--out-dir"]
    raise PackageError("there is nothing to build with: pip install build "
                       "(or install uv)")


def _build(folder, out, project, builder, epoch):
    stem = "{}-{}".format(_normal(project["name"]), project["version"])
    os.makedirs(out, exist_ok=True)
    # Only the files of this version: those of other releases stay
    for name in os.listdir(out):
        if name.startswith(stem + "-") or name.startswith(stem + ".") or \
                name == "SHA256SUMS":
            os.remove(os.path.join(out, name))
    env = dict(os.environ)
    if epoch:
        env["SOURCE_DATE_EPOCH"] = epoch
    done = subprocess.run(_builder(builder) + [out, folder], cwd=folder,
                          env=env, capture_output=True, text=True,
                          timeout=900)
    if done.returncode:
        raise PackageError("the build failed:\n" +
                           (done.stdout + done.stderr).strip()[-3000:])
    wheels = [n for n in os.listdir(out)
              if n.startswith(stem + "-") and n.endswith(".whl")]
    sdists = [n for n in os.listdir(out) if n == stem + ".tar.gz"]
    if len(wheels) != 1 or len(sdists) != 1:
        raise PackageError("the build made {} in {}, not one wheel and one "
                           "{}.tar.gz".format(sorted(os.listdir(out)), out,
                                              stem))
    sdist = os.path.join(out, sdists[0])
    if epoch:
        _normal_sdist(sdist, epoch)
    return os.path.join(out, wheels[0]), sdist


def _normal_sdist(path, epoch):
    """Write the source distribution again so that one commit always
    gives the same bytes: its members in order, each with the time of the
    commit, no owner, fixed modes, and no time in the gzip header.
    setuptools sets none of these."""
    epoch = int(epoch)
    with tarfile.open(path, "r:gz") as source:
        members = [(m, source.extractfile(m).read() if m.isfile() else None)
                   for m in source.getmembers()]
    members.sort(key=lambda item: item[0].name)
    temporary = path + ".tmp"
    with open(temporary, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                           mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w",
                              format=tarfile.PAX_FORMAT) as target:
                for member, data in members:
                    # Every member: an older file of an old checkout
                    # must not differ from the same file of a new clone
                    member.mtime = epoch
                    # The umask of the machine that built it must not
                    # matter: 755 for folders and programs, else 644
                    member.mode = 0o755 if member.isdir() or \
                        member.mode & 0o100 else 0o644
                    member.uid = member.gid = 0
                    member.uname = member.gname = ""
                    member.pax_headers = {}
                    target.addfile(member, None if data is None
                                   else io.BytesIO(data))
    os.replace(temporary, path)


def wheel_problems(wheel, folder, project, core):
    """
    _function_: `mast.plugin_package.wheel_problems(wheel, folder,
    project, core)`

    What is wrong with the wheel of the plugin: files of its package in
    `folder` that it lacks (package data that pyproject.toml does not
    name), an entry point that is not the one of pyproject.toml, or a
    requirement of `mcindi-mast` that is not `core`.
    """
    from packaging.requirements import Requirement
    from mast.plugins import GROUP
    problems = []
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        info = [n for n in names if n.count("/") == 1 and
                n.split("/")[0].endswith(".dist-info")]
        info_dir = info[0].split("/")[0] if info else ""
        entry_points = archive.read(info_dir + "/entry_points.txt").decode() \
            if info_dir + "/entry_points.txt" in names else ""
        metadata = archive.read(info_dir + "/METADATA").decode() \
            if info_dir + "/METADATA" in names else ""
    root = project.get("location") or os.path.join(folder,
                                                    project["package"])
    missing = []
    for here, folders, files in os.walk(root):
        folders[:] = [f for f in folders if f != "__pycache__"
                      and not f.endswith(".egg-info")]
        for name in files:
            if name.endswith((".pyc", ".pyo")):
                continue
            # Its path in the wheel: from the folder that holds the
            # package (FOLDER, or FOLDER/src)
            path = os.path.relpath(os.path.join(here, name),
                                   os.path.dirname(root))
            if path.replace(os.sep, "/") not in names:
                missing.append(path.replace(os.sep, "/"))
    if missing:
        problems.append(
            "the wheel lacks {} files of the package: {}{}. Name them in "
            "[tool.setuptools.package-data] of pyproject.toml".format(
                len(missing), ", ".join(sorted(missing)[:8]),
                ", ..." if len(missing) > 8 else ""))
    wanted = "{} = {}".format(project["provider"], project["entry"])
    section = re.search(r"^\[{}\]\n(.*?)(?:^\[|\Z)".format(re.escape(GROUP)),
                        entry_points, re.M | re.S)
    if not section or wanted not in [line.strip() for line in
                                     section.group(1).splitlines()]:
        problems.append("the wheel has no entry point {!r} in [{}]".format(
            wanted, GROUP))
    requirements = [Requirement(line.split(":", 1)[1].strip())
                    for line in metadata.splitlines()
                    if line.startswith("Requires-Dist:")]
    mast = [r for r in requirements if _normal(r.name) == "mcindi_mast"
            and not r.marker]
    if not mast:
        problems.append("the wheel does not need mcindi-mast")
    elif core and str(mast[0].specifier) != str(
            Requirement("x" + core).specifier):
        problems.append("the wheel needs mcindi-mast{} but Manifest.core is "
                        "{}".format(mast[0].specifier, core))
    return problems


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _purl(name, version):
    return "pkg:pypi/{}@{}".format(re.sub(r"[-_.]+", "-", name).lower(),
                                   version)


def _licenses(meta):
    expression = meta.get("License-Expression")
    if expression:
        return [{"expression": expression}]
    names = [c.split(" :: ")[-1] for c in meta.get_all("Classifier") or ()
             if c.startswith("License :: ")]
    text = (meta.get("License") or "").strip()
    if not names and text and len(text) <= 80 and "\n" not in text:
        names = [text]
    return [{"license": {"name": name}} for name in names]


def _closure(installed):
    """The installed distributions that `installed` needs, at every
    depth, with the extras that are asked of them (`psycopg[binary]`
    needs psycopg-binary): {normal name: distribution}, the edges
    {normal name: [normal names]}, and the requirements that are not
    installed."""
    from importlib import metadata
    from packaging.requirements import Requirement
    found, edges, missing = {}, {}, []
    done = {}  # normal name: the extras whose requirements were read
    todo = [(installed, frozenset())]
    while todo:
        dist, extras = todo.pop()
        key = _normal(dist.metadata["Name"])
        seen = done.setdefault(key, set())
        new = ({""} | set(extras)) - seen
        if not new:
            continue
        seen |= new
        edges.setdefault(key, [])
        for line in dist.requires or ():
            requirement = Requirement(line)
            if requirement.marker and not any(
                    requirement.marker.evaluate({"extra": extra})
                    for extra in new):
                continue
            if not requirement.marker and "" not in new:
                continue
            name = _normal(requirement.name)
            try:
                needed = found.get(name) or metadata.distribution(
                    requirement.name)
            except metadata.PackageNotFoundError:
                missing.append(str(requirement))
                continue
            found[name] = needed
            if name not in edges[key]:
                edges[key].append(name)
            todo.append((needed, frozenset(requirement.extras)))
    return found, edges, missing


def sbom(project, installed, wheel, epoch=None):
    """
    _function_: `mast.plugin_package.sbom(project, installed, wheel,
    epoch=None)`

    The CycloneDX 1.6 SBOM of the wheel of the plugin and of the
    packages that it needs, at every depth, as they are installed in
    this Python. Returns `(document, missing requirements)`.
    """
    from mast.plugin_dev import _mast_version
    found, edges, missing = _closure(installed)
    root = _purl(project["name"], project["version"])
    refs = {_normal(project["name"]): root}
    components = []
    for key in sorted(found):
        dist = found[key]
        ref = _purl(dist.metadata["Name"], dist.version)
        refs[key] = ref
        component = {"type": "library", "bom-ref": ref,
                     "name": dist.metadata["Name"], "version": dist.version,
                     "purl": ref, "scope": "required"}
        licenses = _licenses(dist.metadata)
        if licenses:
            component["licenses"] = licenses
        components.append(component)
    digest = _sha256(wheel)
    when = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch \
        else datetime.now(timezone.utc)
    main = {"type": "library", "bom-ref": root, "name": project["name"],
            "version": project["version"], "purl": root,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [{"name": "mast:provider",
                            "value": project["provider"]},
                           {"name": "mast:wheel",
                            "value": os.path.basename(wheel)}]}
    license = project.get("license")
    if isinstance(license, str):
        main["licenses"] = [{"expression": license}]
    document = {
        "bomFormat": "CycloneDX", "specVersion": _SPEC,
        # The same wheel gives the same serial number
        "serialNumber": "urn:uuid:{}".format(
            uuid.uuid5(uuid.NAMESPACE_URL, root + "#" + digest)),
        "version": 1,
        "metadata": {
            "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{
                "type": "application", "name": "mast plugins package",
                "version": _mast_version()}]},
            "component": main},
        "components": components,
        "dependencies": [
            {"ref": refs[key],
             "dependsOn": sorted({refs[n] for n in edges[key] if n in refs})}
            for key in sorted(edges) if key in refs],
    }
    return document, sorted(set(missing))


def package(folder, out=None, builder="auto"):
    """
    _function_: `mast.plugin_package.package(folder, out=None,
    builder="auto")`

    Package the plugin in `folder` (see the module) into `out`
    (`folder/dist`). Returns a `Packaged`; raises `PackageError` if a
    check fails or a step cannot be done.
    """
    from mast.plugin_dev import FAIL, WARN, in_temporary_home
    folder = os.path.realpath(folder)
    out = os.path.realpath(out or os.path.join(folder, "dist"))
    project = _project(folder)
    installed = _installed_here(project, folder)
    provider = project["provider"]
    try:
        found = in_temporary_home([provider], describe=True)
    except RuntimeError as exc:
        raise PackageError(str(exc))
    checks = found["checks"].get(provider, [])
    description = found["describe"].get(provider)
    failed = [c for c in checks if c["result"] == FAIL]
    if failed or description is None:
        raise PackageError("a check failed, so nothing was built:\n" +
                           "\n".join("  {}: {}".format(c["name"], c["detail"])
                                     for c in failed))
    warnings = ["{}: {}".format(c["name"], c["detail"]) for c in checks
                if c["result"] == WARN]
    epoch = _source_date_epoch(folder)
    wheel, sdist = _build(folder, out, project, builder, epoch)
    problems = wheel_problems(wheel, folder, project, description["core"])
    if problems:
        raise PackageError("the wheel {} is not right:\n{}".format(
            os.path.basename(wheel),
            "\n".join("  " + problem for problem in problems)))
    stem = "{}-{}".format(_normal(project["name"]), project["version"])
    document, missing = sbom(project, installed, wheel, epoch)
    if missing:
        warnings.append("sbom: not installed here, so not in the SBOM: " +
                        ", ".join(missing))
    bom = os.path.join(out, stem + ".cdx.json")
    with open(bom, "w", encoding="utf-8") as target:
        json.dump(document, target, indent=2)
        target.write("\n")
    review = os.path.join(out, stem + ".plugin.json")
    with open(review, "w", encoding="utf-8") as target:
        json.dump(dict(description, distribution=project["name"],
                       wheel=os.path.basename(wheel),
                       sha256=_sha256(wheel), checks=checks), target,
                  indent=2)
        target.write("\n")
    files = [wheel, sdist, bom, review]
    sums = os.path.join(out, "SHA256SUMS")
    with open(sums, "w", encoding="utf-8") as target:
        for path in files:
            target.write("{}  {}\n".format(_sha256(path),
                                           os.path.basename(path)))
    return Packaged(out, files + [sums], checks, description, warnings)


def _summary(done):
    d = done.description
    changes = [c["id"] for c in d["commands"] if c["effect"] == "change"]
    lines = ["Packaged {} {} (mast {}) in {}:".format(
        d["provider"], d["version"], d["core"], done.out)]
    lines += ["  " + os.path.basename(path) for path in done.files]
    lines += ["",
              "It gives: {} kinds, {} commands ({} change their targets), "
              "{} groups, {} tables.".format(
                  len(d["kinds"]), len(d["commands"]), len(changes),
                  len(d["groups"]), len(d["tables"]))]
    for warning in done.warnings:
        lines.append("Warning: " + warning)
    lines += ["",
              "Next: check the sums (cd {} && sha256sum -c SHA256SUMS),"
              " then publish the wheel and the .tar.gz (twine upload, or"
              " a release of your repository with every file).".format(
                  done.out)]
    return "\n".join(lines)


def package_parser():
    """The options of `mast plugins package`."""
    parser = argparse.ArgumentParser(
        prog="mast plugins package",
        description="Make a release of the plugin in FOLDER: run the "
        "checks of mast plugins check, build its wheel and source "
        "distribution, check that the wheel has every file of the "
        "package, and write its SBOM (CycloneDX), what it gives an "
        "installation (NAME-VERSION.plugin.json) and SHA256SUMS, in "
        "FOLDER/dist. The plugin must be installed from FOLDER (pip "
        "install -e FOLDER). It needs no MAST home.")
    parser.add_argument("folder", nargs="?", default=".",
                        help="The folder of the plugin (here).")
    parser.add_argument("--out", help="Where to write the files "
                        "(FOLDER/dist).")
    parser.add_argument("--builder", choices=("auto", "build", "uv"),
                        default="auto", help="What builds the wheel: "
                        "python -m build, uv build, or the first that is "
                        "installed (auto).")
    parser.add_argument("--json", action="store_true",
                        help="Write the result as JSON.")
    return parser


def package_program(argv):
    """
    _function_: `mast.plugin_package.package_program(argv)`

    `mast plugins package [FOLDER]`. It needs no MAST home.
    """
    args = package_parser().parse_args(argv)
    try:
        done = package(args.folder, out=args.out, builder=args.builder)
    except PackageError as exc:
        print("mast plugins package: {}".format(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"out": done.out, "files": done.files,
                          "warnings": done.warnings,
                          "describe": done.description}, indent=2))
    else:
        print(_summary(done))
    return 0
