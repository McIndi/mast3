# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Combine the coverage data of the unit and component tests."""

import argparse
import json
from pathlib import Path

from coverage import Coverage, CoverageData, CoverageException


# The first complete run measured 84.05% of lines and 78.04% of branches.
# Leave one whole point below the rounded baseline for differences between runs.
# Raise the floors after tests cover more paths.
LINE_FLOOR = 83
BRANCH_FLOOR = 77


def data_files(directory):
    """_function_: `tools.coverage_report.data_files(directory)`

    Find usable branch data and report any missing tier or unreadable file.
    """
    files = []
    complete = True
    for tier in ("unit", "component"):
        found = []
        tier_dir = directory / ("coverage-data-" + tier)
        for path in sorted(tier_dir.glob(".coverage.*")):
            data = CoverageData(basename=str(path))
            try:
                data.read()
                if not data.measured_files():
                    continue
                if not data.has_arcs():
                    print("Coverage file has line data only: {}".format(path))
                    complete = False
                    continue
                found.append(path)
            except (CoverageException, OSError) as error:
                print("Could not read {}: {}".format(path, error))
                complete = False
        if not found:
            print("Missing branch coverage data for the {} tier.".format(tier))
            complete = False
        files.extend(found)
    return files, complete


def check_floors(report):
    """_function_: `tools.coverage_report.check_floors(report)`

    Read the JSON report and check line and branch coverage separately.
    """
    results = json.loads(report.read_text(encoding="utf-8"))
    packages = {"mast", "mast_datapower", "mast_linux"}
    for filename in results["files"]:
        packages.difference_update(filename.replace("\\", "/").split("/")[:-1])
    if packages:
        print("Coverage report is missing: {}.".format(", ".join(sorted(packages))))
        return False

    totals = results["totals"]
    metrics = (
        ("Line", totals["covered_lines"], totals["num_statements"], LINE_FLOOR),
        ("Branch", totals["covered_branches"], totals["num_branches"], BRANCH_FLOOR),
    )
    passed = True
    for name, covered, total, floor in metrics:
        if total == 0:
            print("{} coverage has no data.".format(name))
            passed = False
            continue
        print("{} coverage {:.2f}% ({}/{}), floor {}%.".format(
            name, 100 * covered / total, covered, total, floor))
        if 100 * covered < floor * total:
            print("{} coverage is below its floor.".format(name))
            passed = False
    return passed


def main():
    """_function_: `tools.coverage_report.main()`

    Write reports from available data and check a complete run.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, help="Directory of the tier artifacts")
    parser.add_argument("reports", type=Path, help="Directory for the reports")
    parser.add_argument("--tests-failed", action="store_true",
                        help="Write reports from a failed test run")
    args = parser.parse_args()

    files, complete = data_files(args.data)
    if not files:
        return 1
    args.reports.mkdir(parents=True, exist_ok=True)
    cov = Coverage()
    cov.combine(data_paths=[str(path) for path in files], strict=True, keep=True)
    cov.save()
    report = args.reports / "coverage.json"
    cov.json_report(outfile=str(report))
    cov.xml_report(outfile=str(args.reports / "coverage.xml"))
    cov.html_report(directory=str(args.reports / "html"))
    if not complete or args.tests_failed:
        print("Coverage floors require both tiers and successful test jobs.")
        return 1
    return 0 if check_floors(report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
