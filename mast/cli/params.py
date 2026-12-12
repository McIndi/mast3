# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.cli.params`

Typed parameters for MAST commands.

A command declares its parameters as a `Params` model, with one
`Option` for each parameter:

    :::python
    from mast.cli import Params, Option

    class FetchLogs(Params):
        out_dir: str = Option("tmp", short="o", help="Where to save the logs")
        verbose: bool = Option(False, short="v", help="Print each file name")

The model is the only description of the parameters. The command line
parser, the web form and the help text are all made from it, so they
cannot disagree.

The supported types are `str`, `int`, `float`, `bool`, `pathlib.Path`,
`typing.Literal`, an `enum.Enum`, `Optional` of one of these, and a
`list` of one of these (except `bool`).
"""
import enum
import pathlib
import re
import types
import typing
from textwrap import dedent

from pydantic import (BaseModel, ConfigDict, Field, field_validator,
                      model_validator)
from pydantic_core import PydanticUndefined

from mast._options import OptionSpec, add_options

__all__ = ["Params", "Option", "OptionSpec", "options", "add_options"]

_META = "mast"


class Params(BaseModel):
    """
    _class_: `mast.cli.params.Params`

    The base class for the parameters of a command. A parameter that
    the model does not declare is an error.

    One string is accepted where a list is expected, and becomes a list
    of that one string. Python code that calls a command often has only
    one value (`appliances=appliance.hostname`).

    A text value (or an item of a list) may not have a control
    character other than a tab or a line break: a NUL or an escape is no
    part of a value, and can change what a terminal or a protocol does
    with the rest. An option with `single_line=True` may not have a line
    break either.
    """
    model_config = ConfigDict(extra="forbid")

    @field_validator("*", mode="after")
    @classmethod
    def _no_control_characters(cls, value, info):
        items = value if isinstance(value, list) else [value]
        field = cls.model_fields.get(info.field_name)
        extra = field.json_schema_extra if field is not None else None
        meta = extra.get(_META, {}) if isinstance(extra, dict) else {}
        for item in items:
            if not isinstance(item, str):
                continue
            # The value is not in the message: it may be a secret
            if _CONTROL.search(item):
                raise ValueError("it has a control character, which it may "
                                 "not have")
            if meta.get("single_line") and _LINE_BREAK.search(item):
                raise ValueError("it has a line break, which it may not "
                                 "have")
        return value

    @model_validator(mode="before")
    @classmethod
    def _one_string_is_a_list(cls, values):
        if not isinstance(values, dict):
            return values
        values = dict(values)
        for name, field in cls.model_fields.items():
            if isinstance(values.get(name), str) \
                    and _classify(field.annotation)[0] == "list":
                values[name] = [values[name]]
        return values


# The control characters that no text option may have: all but tab, line
# feed and carriage return (Params)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LINE_BREAK = re.compile(r"[\r\n]")


def Option(default=PydanticUndefined, *, help="", short=None, widget=None,
           secret=False, target=False, default_factory=None, complete=None,
           single_line=False):
    """
    _function_: `mast.cli.params.Option(default, help="", short=None,
    widget=None, secret=False, target=False, default_factory=None,
    complete=None, single_line=False)`

    Declare one parameter of a command.

    Parameters:

    * `default`: The value to use when the parameter is not given. A
    parameter with no default is required.
    * `help`: The description shown in `--help` and in the web GUI.
    * `short`: One letter for the short option (`"o"` gives `-o`). A
    parameter with no `short` has only a long option. Short options do
    not change when other parameters are added.
    * `widget`: A hint for the web GUI about how to ask for the value.
    `mast.cli` does not interpret it.
    * `secret`: If True, the value is kept out of `repr()`, and so out
    of the logs. It is a secret parameter of the command (see
    `mast.cli.Command.secret_params`).
    * `target`: If True, the value names the targets that the command
    acts on (see `mast.cli.Command.target_params`).
    * `default_factory`: A function that returns the default. Use it
    for a `list`.
    * `complete`: The source of the names that the web UI offers as
    one types (`mast.web.complete`): `"target"`, `"linux.user"`. The
    command line does not use it.
    * `single_line`: If True, the value may not have a line break (`\r`
    or `\n`). Give it to an option that goes into a command line or a
    field of one line of a protocol (a domain, a user name). Every text
    option refuses the other control characters.
    """
    if short is not None and (len(short) != 1 or not short.isalpha()):
        raise ValueError(
            "short must be one letter, got {!r}".format(short))
    kwargs = {
        "description": help,
        "json_schema_extra": {_META: {"short": short, "widget": widget,
                                      "secret": secret,
                                      "target": target,
                                      "complete": complete,
                                      "single_line": single_line}},
    }
    if secret:
        kwargs["repr"] = False
    if default_factory is not None:
        return Field(default_factory=default_factory, **kwargs)
    return Field(default, **kwargs)


def _classify(annotation):
    """Return `(kind, type, choices)` for the annotation of a field."""
    origin = typing.get_origin(annotation)
    if origin in (typing.Union, types.UnionType):
        members = [a for a in typing.get_args(annotation)
                   if a is not type(None)]
        if len(members) != 1:
            raise TypeError("a union of several types is not supported")
        return _classify(members[0])
    if origin is list:
        kind, _type, choices = _classify(typing.get_args(annotation)[0])
        if kind != "value":
            raise TypeError("a list of that type is not supported")
        return "list", _type, choices
    if origin is typing.Literal:
        choices = typing.get_args(annotation)
        _type = type(choices[0])
        if _type not in (str, int, float) or any(
                type(c) is not _type for c in choices):
            raise TypeError(
                "a Literal must hold only str, only int or only float")
        return "value", _type, choices
    if annotation is bool:
        return "flag", bool, None
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        return "value", str, tuple(str(m.value) for m in annotation)
    if annotation in (int, float):
        return "value", annotation, None
    if annotation in (str, pathlib.Path):
        return "value", str, None
    raise TypeError("the type {!r} is not supported".format(annotation))


def options(model):
    """
    _function_: `mast.cli.params.options(model)`

    Return a list with one `OptionSpec` for each field of `model`, in
    the order in which the model declares them.
    """
    specs = []
    for name, field in model.model_fields.items():
        try:
            kind, _type, choices = _classify(field.annotation)
        except TypeError as exc:
            raise TypeError("{}.{}: {}".format(model.__name__, name, exc))
        required = field.is_required()
        if kind == "flag" and required:
            raise TypeError(
                "{}.{}: a bool parameter needs a default".format(
                    model.__name__, name))
        extra = field.json_schema_extra
        meta = extra.get(_META, {}) if isinstance(extra, dict) else {}
        specs.append(OptionSpec(
            name=name,
            kind=kind,
            type=_type,
            default=None if required else field.get_default(
                call_default_factory=True),
            required=required,
            choices=choices,
            help=field.description or "",
            short=meta.get("short"),
            widget=meta.get("widget"),
            secret=bool(meta.get("secret")),
            target=bool(meta.get("target")),
            complete=meta.get("complete"),
            single_line=bool(meta.get("single_line")),
        ))
    return specs


def add_arguments(parser, model):
    """
    _function_: `mast.cli.params.add_arguments(parser, model)`

    Add one option to the `argparse` parser for each field of `model`
    (see `add_options`).
    """
    add_options(parser, options(model))


def from_namespace(model, namespace):
    """
    _function_: `mast.cli.params.from_namespace(model, namespace)`

    Build `model` from the namespace that `argparse` returned. Raises
    `pydantic.ValidationError` if a value is not valid.
    """
    values = vars(namespace)
    return model(**{
        name: values[name] for name in model.model_fields if name in values})


def error_messages(model, exc, flags=True):
    """
    _function_: `mast.cli.params.error_messages(model, exc, flags=True)`

    Return the problems in a `pydantic.ValidationError` as a list of
    strings. Each one names the command line option if `flags` is True,
    otherwise the field.
    """
    specs = {spec.name: spec for spec in options(model)}
    messages = []
    for error in exc.errors():
        location = error["loc"][0] if error["loc"] else None
        if location in specs:
            messages.append("{}: {}".format(
                specs[location].long if flags else location, error["msg"]))
        else:
            messages.append(error["msg"])
    return messages


def describe(model, doc=""):
    """
    _function_: `mast.cli.params.describe(model, doc="")`

    Return the help for a command as markdown: `doc`, then a list of
    the parameters of `model`.
    """
    lines = [dedent(doc or "").strip(), "", "Parameters:", ""]
    for spec in options(model):
        lines.append("* `{}`: {}".format(", ".join(spec.flags), spec.help))
    return "\n".join(lines).strip()
