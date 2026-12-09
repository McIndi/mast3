[Back to index](./index.html)

<h1>MAST for IBM DataPower Version {0}</h1>
<h2>Licensing</h2>

[TOC]

# MAST

From version 4.0.0, MAST is licensed under the Business Source License
1.1 (SPDX: `BUSL-1.1`), with an Additional Use Grant. Each of its three
packages has that license, and its text, in its `LICENSE` file:

| Package | What |
|---|---|
| `mcindi-mast` | The core |
| `mcindi-mast-datapower` | The IBM DataPower plugin |
| `mcindi-mast-linux` | The Linux plugin |

The installers and the images have the same packages, so the same
license. Copyright McIndi Solutions, LLC. The `LICENSE` file is the
license; this page only says what it means in practice.

## What is free

* **Evaluation, testing and development.** Anyone may copy, change and
  run MAST for any purpose other than production use, and give copies
  to others, with the license.
* **Personal use.** An individual may use MAST in production for their
  own purposes.
* **Smaller organizations.** A company, non-profit, educational
  institution, government body or other organization may use MAST in
  production if, together with its affiliates, it had less than
  US$10,000,000 in total finances in its most recent fiscal year. Total
  finances are annual revenue plus capital raised or, for a public body
  or a non-profit, its annual budget. The same rule applies to every
  kind of organization.

## What needs a commercial license

Production use by any other organization needs a commercial license
from [McIndi Solutions](https://www.mcindi.com/software/mast/), which
also sells commercial support.

## No managed services

No one, whatever the size of their organization, may host MAST for
others as a managed service or resell access to it (its web UI, its API
or its commands). "Others" are anyone but you and, for an organization,
its affiliates.

## Plugins

You may write, use and distribute a plugin for MAST (software that MAST
loads through its `mast_plugin` entry point group) under the license of
your choice. A plugin does not take the license of MAST only because it
uses the interfaces that MAST gives to plugins. The DataPower and Linux
plugins of McIndi are licensed like the core.

## The Change Date

Four years after a version of MAST is published, that version is also
licensed under the GNU General Public License version 3 only
(`GPL-3.0-only`). Each version has its own date.

## MAST 3.x

MAST 3.x (the branch `version_3`) stays licensed under the GNU General
Public License version 3 only. McIndi Solutions gives best-effort
security fixes for 3.x for issues reported before January 1, 2029.

# Bundled Cronex code

The cron-expression parser in `mast/cron/__init__.py` is adapted from
[Eric Pruitt's Cronex](https://github.com/ericpruitt/cronex/blob/5b004cac239db7e1ff49fa92b9732335bbd23556/cronex.py),
whose upstream revision marks the original code as public domain.
McIndi's modifications and MAST scheduling integration are licensed under
the Business Source License 1.1 (BUSL-1.1).

# The packages that MAST uses

MAST uses other open-source packages, such as Flask, SQLAlchemy,
cryptography and paramiko. Each one keeps its own license. Each release
lists them, with their versions, in its software bill of materials
(`MAST-<version>_sbom.cdx.json`, CycloneDX). The installers also have
their own Python runtime (python-build-standalone): CPython, under the
Python Software Foundation License, and the libraries that it is built
with (such as OpenSSL), each under its own license.

# IBM DataPower

MAST manages IBM DataPower appliances; it does not include DataPower.
The integration tests of MAST start the IBM DataPower "limited" image,
which IBM licenses for non-production use. The tests start it only if
`MAST_TEST_DATAPOWER_ACCEPT_LICENSE` is `true`: setting it accepts IBM's
license for that image.

# Links

* [Business Source License 1.1](https://mariadb.com/bsl11/)
* [GNU General Public License version 3](https://www.gnu.org/licenses/gpl-3.0.html)
* [McIndi Solutions](https://www.mcindi.com/software/mast/)
