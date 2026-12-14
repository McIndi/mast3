# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.config.settings`

Read and change the configuration of MAST, for `mast config` and
Admin → Configuration.

The configuration is in two places:

* The files: `$MAST_HOME/etc/default/FILE.conf` has the defaults that
  MAST and its plugins ship, with comments that say what each option
  does. `$MAST_HOME/etc/local/FILE.conf` has the options that this home
  changes, and overrides the default option by option (see
  `mast.config`). A change is always written to the local file, and the
  default file is never changed. A change keeps the comments and the
  order of the local file.
* The database: the settings that all the hosts of MAST share. Today
  these are how each fleet is polled for its status (see
  `mast.status.monitoring`): every_minutes, enabled and credential. The
  settings of one target (its ports, for example) are attributes of the
  target (`mast targets update`), not configuration.

A change to a file takes effect when a process of MAST next reads it.
Most read their files when they start, so restart mastd (and any `mast
worker`) after a change. A change in the database takes effect at once.

The values of secret options (a password, a token, the password in a
database URL) are never shown. Some options can be changed only on the
command line (`PROTECTED`): a wrong value would stop MAST or its web
UI, and the web UI could then not undo it.
"""
import configparser
import os
import re
import tempfile
from dataclasses import asdict, dataclass

from mast import config as _config

__all__ = ["ConfigError", "Entry", "PROTECTED", "files", "entries",
           "entry", "file_name", "set_option", "unset_option", "database_entries",
           "set_database", "DATABASE", "DATABASE_OPTIONS", "mask"]

# The name of the place of the settings in the database
DATABASE = "database"
# The options of the polling of a fleet that can be set here
DATABASE_OPTIONS = {
    "every_minutes": ("number", "How often the fleet is polled, in minutes: "
                                "1, 2, 3, 4, 5, 6, 10, 12, 15, 20, 30 or 60."),
    "enabled": ("boolean", "Whether the fleet is polled."),
    "credential": ("text", "The stored credential of the polls, which must "
                           "be bound to the targets of the fleet."),
}

# (file, section, option): only on the command line. A section of None
# is every option of the file, an option of None every option of the
# section
PROTECTED = {
    ("jobs.conf", "database", None),
    ("jobs.conf", "secrets", None),
    ("jobs.conf", "credentials", None),
    ("server.conf", "server", None),
    # Who may log in: not with a stolen session of the web UI
    ("sso.conf", None, None),
    # Where the audit trail goes: not with a stolen session either
    ("audit.conf", None, None),
    ("xor.conf", None, None),
}
_WHY_PROTECTED = ("Change it on the command line (mast config set): a wrong "
                  "value stops MAST or its web UI, which could then not undo "
                  "it, or lets others in.")

_FILE = re.compile(r"^[A-Za-z0-9_-]{1,64}\.conf$")
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SECRET = re.compile(r"password|passwd|secret|token|passphrase", re.I)
_URL_PASSWORD = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://[^:/@\s]*:)"
                           r"([^@\s]+)(@)")
_TRUE = ("on", "true", "t", "yes", "y")
_FALSE = ("off", "false", "f", "no", "n")
_HEADER = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_OPTION = re.compile(r"^([^\s#;\[][^=:]*?)\s*[=:]")
HIDDEN = "(hidden)"


class ConfigError(ValueError):
    """A change was refused; the message says why."""


@dataclass
class Entry(object):
    """
    _class_: `mast.config.settings.Entry`

    One option: where it is (`file` is FILE.conf, or `database`), its
    value and its default (masked if secret), where the value comes
    from (`source`: default, local, local only, or database), its kind
    (number, boolean or text, from the default), what the comment above
    it in the default file says (`help`), and whether it may be changed
    only on the command line (`protected`).
    """
    file: str
    section: str
    option: str
    value: str
    default: str | None
    source: str
    kind: str
    help: str = ""
    secret: bool = False
    protected: bool = False

    def json(self):
        return asdict(self)


def _home():
    return _config.MAST_HOME


def _dir(where):
    return os.path.join(_home(), "etc", where)


def file_name(name):
    """`jobs` or `jobs.conf`: `jobs.conf`."""
    name = (name or "").strip()
    if not name.endswith(".conf"):
        name += ".conf"
    if not _FILE.match(name):
        raise ConfigError("{!r} is not the name of a configuration file "
                          "(such as jobs or jobs.conf).".format(name))
    return name


def files():
    """
    _function_: `mast.config.settings.files()`

    The names of the configuration files: those in etc/default and those
    only in etc/local, sorted.
    """
    found = set()
    for where in ("default", "local"):
        try:
            found |= {n for n in os.listdir(_dir(where)) if _FILE.match(n)}
        except FileNotFoundError:
            pass
    return sorted(found)


def _parse(path):
    parser = configparser.RawConfigParser(strict=False,
                                          default_section="\0none")
    try:
        parser.read(path)
    except configparser.Error as exc:
        raise ConfigError("{} cannot be read: {}".format(path, exc))
    return parser


def _helps(path):
    """`{(section, option): text}` and `{(section, None): text}`: the
    comment lines right above each option and section of a file. An
    option with no comment of its own right under another option (no
    blank line between) shares the comment of that one: one comment
    often explains a few options."""
    found = {}
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return found
    section, comment, shared = None, [], ""
    for line in lines:
        stripped = line.strip()
        header = _HEADER.match(line)
        if not stripped:
            comment, shared = [], ""
        elif stripped[0] in "#;":
            comment.append(stripped.lstrip("#;").strip())
        elif header:
            section = header.group(1).strip()
            if comment:
                found[(section, None)] = " ".join(comment).strip()
            comment, shared = [], ""
        elif line[0].isspace():
            continue
        else:
            option = _OPTION.match(line)
            if option and section is not None:
                key = (section, option.group(1).strip().lower())
                if comment:
                    shared = " ".join(comment).strip()
                if shared:
                    found[key] = shared
            comment = []
    return found


def _kind(default):
    if default is None:
        return "text"
    text = default.strip().lower()
    if text in _TRUE or text in _FALSE:
        return "boolean"
    if re.match(r"^-?\d+$", text):
        return "number"
    return "text"


def _is_secret(file, option):
    return bool(_SECRET.search(option)) or file == "xor.conf"


def mask(file, option, value):
    """
    _function_: `mast.config.settings.mask(file, option, value)`

    The value as it may be shown: `(hidden)` for a secret option, and a
    URL without its password.
    """
    if value is None:
        return None
    if value and _is_secret(file, option):
        return HIDDEN
    return _URL_PASSWORD.sub(r"\1***\3", value)


def protected(file, section, option):
    """
    _function_: `mast.config.settings.protected(file, section, option)`

    Whether the option may be changed only on the command line.
    """
    return any(f == file and s in (None, section) and o in (None, option)
               for f, s, o in PROTECTED)


def entries(file=None, section=None):
    """
    _function_: `mast.config.settings.entries(file=None, section=None)`

    Every option of the files (or of one file, or of one section of it),
    as `Entry`s, in the order of the files and sections.
    """
    names = [file_name(file)] if file else files()
    found = []
    for name in names:
        default_path = os.path.join(_dir("default"), name)
        default = _parse(default_path)
        local = _parse(os.path.join(_dir("local"), name))
        helps = _helps(default_path)
        sections = list(default.sections()) + [
            s for s in local.sections() if not default.has_section(s)]
        for sect in sections:
            if section is not None and sect != section:
                continue
            options = (list(default.options(sect))
                       if default.has_section(sect) else [])
            if local.has_section(sect):
                options += [o for o in local.options(sect)
                            if o not in options]
            for option in options:
                given = default.get(sect, option) \
                    if default.has_option(sect, option) else None
                if local.has_option(sect, option):
                    value = local.get(sect, option)
                    source = "local" if given is not None else "local only"
                else:
                    value, source = given, "default"
                found.append(Entry(
                    file=name, section=sect, option=option,
                    value=mask(name, option, value),
                    default=mask(name, option, given), source=source,
                    kind=_kind(given if given is not None else value),
                    help=helps.get((sect, option), ""),
                    secret=_is_secret(name, option),
                    protected=protected(name, sect, option)))
    if file and not found and not os.path.exists(
            os.path.join(_dir("default"), file_name(file))) and \
            not os.path.exists(os.path.join(_dir("local"), file_name(file))):
        raise ConfigError("There is no configuration file {} (mast config "
                          "list shows them).".format(file_name(file)))
    return found


def entry(file, section, option):
    """
    _function_: `mast.config.settings.entry(file, section, option)`

    One option, as an `Entry`, or None if no file has it.
    """
    option = option.strip().lower()
    for found in entries(file, section):
        if found.option == option:
            return found
    return None


def _check_value(kind, value):
    if "\n" in value or "\r" in value:
        raise ConfigError("A value is one line.")
    if kind == "number" and not re.match(r"^-?\d+$", value.strip()):
        raise ConfigError("The value is a whole number, such as its "
                          "default.")
    if kind == "boolean" and value.strip().lower() not in _TRUE + _FALSE:
        raise ConfigError("The value is true or false.")
    return value.strip()


def _write(path, lines):
    """Write the lines to path at once (a temporary file then a rename),
    with the mode of the file it replaces, or 0600 for a new one: the
    local files can hold secrets."""
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        mode = 0o600
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".config-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write("".join(lines))
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _read_lines(path):
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()
    except FileNotFoundError:
        return []
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    return lines


def _locate(lines, section, option):
    """`(header, end, start, stop)`: the line of the header of section
    (None if there is none), the line after its last line, and the
    lines of the option with its continuation lines (None if absent)."""
    header, end, start, stop = None, len(lines), None, None
    # The indentation of the option line before, while its value may
    # go on
    current = None
    for number, line in enumerate(lines):
        found = _HEADER.match(line)
        if found:
            if header is not None:
                end = number
                break
            if found.group(1).strip() == section:
                header = number
            continue
        if header is None:
            continue
        # As configparser reads it: a line indented more than the option
        # that it follows continues that option; any other option line,
        # indented or not, is an option of its own
        indent = len(line) - len(line.lstrip())
        if current is not None and line.strip() and indent > current:
            continue
        current = None
        if start is not None and stop is None:
            stop = number
        name = _OPTION.match(line.lstrip())
        if name:
            current = indent
            if start is None and name.group(1).strip().lower() == option:
                start = number
    if start is not None and stop is None:
        stop = end
    return header, end, start, stop


def set_option(file, section, option, value, new=False, web=False):
    """
    _function_: `mast.config.settings.set_option(file, section, option,
    value, new=False, web=False)`

    Set an option in the local file, and return its `Entry`. The option
    must be in the default file unless `new`, and the value must be of
    the kind of its default (a whole number, true or false). `web`
    refuses the options that only the command line may change.
    """
    name = file_name(file)
    section, option = (section or "").strip(), (option or "").strip().lower()
    if not _NAME.match(section) or not _NAME.match(option):
        raise ConfigError("A section and an option are names of letters, "
                          "digits, _, . and -.")
    if name not in files():
        # Not even with new: a file that no program reads does nothing
        raise ConfigError("There is no configuration file {} (mast config "
                          "list shows them).".format(name))
    current = entry(name, section, option)
    if current is None and not new:
        raise ConfigError(
            "{} has no option {} in [{}]. mast config list -f {} shows its "
            "options; --new adds one that MAST or a plugin reads but that "
            "the default file does not have.".format(
                name, option, section, name[:-5]))
    if web and protected(name, section, option):
        raise ConfigError(_WHY_PROTECTED)
    value = _check_value(current.kind if current else "text", str(value))
    path = os.path.join(_dir("local"), name)
    lines = _read_lines(path)
    header, end, start, stop = _locate(lines, section, option)
    text = "{} = {}\n".format(option, value)
    if start is not None:
        # Its indentation stays: the lines indented more than it after
        # it would otherwise become the rest of its value
        old = lines[start]
        lines[start:stop] = [old[:len(old) - len(old.lstrip())] + text]
    elif header is not None:
        at = end
        while at > header + 1 and not lines[at - 1].strip():
            at -= 1
        lines.insert(at, text)
    else:
        if lines and lines[-1].strip():
            lines.append("\n")
        lines += ["[{}]\n".format(section), text]
    try:
        _write(path, lines)
    except OSError as exc:
        raise ConfigError("{} cannot be written: {}".format(path, exc))
    _event("set", name, section, option,
           value=mask(name, option, value),
           before=None if current is None
           or not current.source.startswith("local")
           else mask(name, option, current.value), web=web)
    return entry(name, section, option)


def unset_option(file, section, option, web=False):
    """
    _function_: `mast.config.settings.unset_option(file, section, option,
    web=False)`

    Remove an option from the local file, so that its default is used
    again (an option with no default is gone). Returns the `Entry` that
    is left, or None. A section left with no options is removed too, and
    a file left empty.
    """
    name = file_name(file)
    section, option = (section or "").strip(), (option or "").strip().lower()
    if web and protected(name, section, option):
        raise ConfigError(_WHY_PROTECTED)
    path = os.path.join(_dir("local"), name)
    lines = _read_lines(path)
    header, end, start, stop = _locate(lines, section, option)
    if start is None:
        raise ConfigError("{} does not set {} in [{}]: it already has its "
                          "default.".format(path, option, section))
    del lines[start:stop]
    header, end, _, _ = _locate(lines, section, option)
    body = lines[header + 1:end]
    if not any(line.strip() for line in body):
        del lines[header:end]
        while lines and not lines[-1].strip():
            lines.pop()
    try:
        if any(line.strip() for line in lines):
            _write(path, lines)
        else:
            # Nothing is left: the defaults are used, as with no file
            os.unlink(path)
    except OSError as exc:
        raise ConfigError("{} cannot be written: {}".format(path, exc))
    _event("unset", name, section, option, web=web)
    return entry(name, section, option)


def _event(action, name, section, option, **detail):
    """Record a change of a file (mast.audit), after it is written: the
    file is not in the transaction of the database. If the event cannot
    be written, the change stays and the log says so."""
    from mast import audit
    try:
        audit.record("core.config." + action, "config:" + name,
                     section=section, option=option, **detail)
    except Exception:
        from mast.logging import make_logger
        make_logger("mast.audit").exception(
            "The change of {} [{}] {} was not recorded in the audit "
            "trail".format(name, section, option))


# The database
# ============

def _show(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def database_entries(fleet=None):
    """
    _function_: `mast.config.settings.database_entries(fleet=None)`

    The settings in the database, as `Entry`s with the file `database`:
    the polling of each fleet (section `monitoring FLEET`), with its
    thresholds, which only `mast monitoring set` and Admin → Monitoring
    change.
    """
    from mast.status import monitoring
    found = []
    for setting in monitoring.list_settings():
        if fleet is not None and setting.fleet != fleet:
            continue
        section = "monitoring " + setting.fleet
        for option, (kind, text) in DATABASE_OPTIONS.items():
            found.append(Entry(
                file=DATABASE, section=section, option=option,
                value=_show(getattr(setting, option)), default=None,
                source=DATABASE, kind=kind, help=text))
        thresholds = ", ".join(
            "{} {}/{}".format(m, _show(w), _show(c))
            for m, (w, c) in sorted((setting.thresholds or {}).items()))
        found.append(Entry(
            file=DATABASE, section=section, option="thresholds",
            value=thresholds or "the plugin's", default=None,
            source=DATABASE, kind="text", protected=True,
            help="METRIC WARNING/CRITICAL of this fleet. Change them with "
                 "mast monitoring set -T or on Admin → Monitoring."))
    return found


def set_database(fleet, option, value, principal):
    """
    _function_: `mast.config.settings.set_database(fleet, option, value,
    principal)`

    Set one option of the polling of a fleet (`DATABASE_OPTIONS`), as
    `principal`, who needs w on mast/core/manage-monitoring for it.
    Returns its `Entry`.
    """
    from mast.status import monitoring
    if option not in DATABASE_OPTIONS:
        raise ConfigError("The polling of a fleet has the options {}; "
                          "its thresholds are set with mast monitoring set "
                          "-T.".format(", ".join(DATABASE_OPTIONS)))
    value = _check_value(DATABASE_OPTIONS[option][0], str(value))
    arguments = {}
    if option == "every_minutes":
        arguments["every"] = int(value)
    elif option == "enabled":
        arguments["enabled"] = value.lower() in _TRUE
    else:
        arguments["credential"] = value
    from mast.jobs import schedules
    try:
        monitoring.set_polling(fleet, principal, **arguments)
    except (monitoring.MonitoringError, schedules.ScheduleError) as exc:
        raise ConfigError(str(exc))
    return next(e for e in database_entries(fleet) if e.option == option)
