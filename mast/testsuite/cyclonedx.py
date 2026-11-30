# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The check of a CycloneDX document against the schema of CycloneDX 1.6,
for the tests of the exports of core and of each plugin.
"""
import unittest
from pathlib import Path

__all__ = ["cyclonedx_errors", "SCHEMAS"]

SCHEMAS = Path(__file__).resolve().parent / "data" / "cyclonedx"


def cyclonedx_errors(document):
    """The errors of `document` against the CycloneDX 1.6 schema. The
    test is skipped where jsonschema, a development dependency, is not
    installed (`mast selftest` in an installed home)."""
    import json
    try:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
    except ImportError:
        raise unittest.SkipTest(
            "jsonschema is not installed: the CycloneDX schema is checked "
            "only in a development checkout")
    schemas = {name: json.loads((SCHEMAS / name).read_text())
               for name in ("bom-1.6.schema.json", "spdx.schema.json",
                            "jsf-0.82.schema.json")}
    resources = [(n, Resource.from_contents(s)) for n, s in schemas.items()]
    resources += [(s["$id"], Resource.from_contents(s))
                  for s in schemas.values() if "$id" in s]
    validator = Draft7Validator(schemas["bom-1.6.schema.json"],
                                registry=Registry().with_resources(resources))
    return list(validator.iter_errors(document))
