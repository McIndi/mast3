# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast._options`

The options of a command, and how they become options of `argparse`.
It imports nothing else of MAST, so that `mast remote`, which has no
MAST home, can use it. Everything else uses it through
`mast.cli.params`.
"""
import argparse
import typing
from dataclasses import dataclass

__all__ = ["OptionSpec", "add_options"]


@dataclass(frozen=True)
class OptionSpec(object):
    """
    _class_: `mast.cli.params.OptionSpec`

    One parameter of a `Params` model, in the form that the command
    line parser and the web GUI need.

    * `name`: The name of the field in the model.
    * `kind`: `"flag"` for a `bool`, `"list"` for a `list`, otherwise
    `"value"`.
    * `type`: `str`, `int` or `float`. For a list, the type of one item.
    * `default`: The default value. `None` if the parameter is required.
    * `required`: True if the parameter has no default.
    * `choices`: The permitted values, or `None` if any value is permitted.
    * `help`, `short`, `widget`, `secret`, `target`, `complete`,
    `single_line`: As given to `Option`.
    """
    name: str
    kind: str
    type: type
    default: object
    required: bool
    choices: typing.Optional[tuple]
    help: str
    short: typing.Optional[str]
    widget: typing.Optional[str]
    secret: bool
    target: bool = False
    complete: typing.Optional[str] = None
    single_line: bool = False

    @property
    def long(self):
        """The long option. A flag that is on by default gets `--no-`,
        because giving the flag turns it off."""
        name = self.name.replace("_", "-")
        if self.kind == "flag" and self.default:
            return "--no-" + name
        return "--" + name

    @property
    def flags(self):
        """The option strings, short option first."""
        if self.short:
            return ("-" + self.short, self.long)
        return (self.long,)


def add_options(parser, specs):
    """
    _function_: `mast._options.add_options(parser, specs)`

    Add one option to the `argparse` parser for each `OptionSpec`. Two fields that ask for the same option string are an error.

    The parser does not fill in defaults. An option that is not on the
    command line is absent from the namespace, and the model supplies
    its default.
    """
    for spec in specs:
        kwargs = {
            "dest": spec.name,
            "default": argparse.SUPPRESS,
            "help": _cli_help(spec),
        }
        if spec.kind == "flag":
            kwargs["action"] = "store_false" if spec.default else "store_true"
        else:
            kwargs["type"] = spec.type
            kwargs["metavar"] = spec.name.upper()
            if spec.choices:
                kwargs["choices"] = spec.choices
                kwargs["metavar"] = "{" + ",".join(
                    str(c) for c in spec.choices) + "}"
            if spec.kind == "list":
                kwargs["action"] = "append"
            kwargs["required"] = spec.required
        parser.add_argument(*spec.flags, **kwargs)


def _cli_help(spec):
    text = spec.help
    if spec.kind == "list":
        text += " Give the option again for each value."
    elif spec.kind == "value" and spec.default not in (None, "") \
            and not spec.secret:
        text += " (default: {})".format(spec.default)
    # argparse expands %-sequences in help strings.
    return text.strip().replace("%", "%%")
