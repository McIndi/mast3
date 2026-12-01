[Back to index](./index.html)

<h1>MAST for IBM DataPower Version {0}</h1>
<h2>Licensing</h2>

[TOC]

# MAST

MAST is free software, licensed under the GNU General Public License
version 3 only (SPDX: `GPL-3.0-only`). Each of its three packages has
that license, and the text of it in its `LICENSE` file:

| Package | What |
|---|---|
| `mcindi-mast` | The core |
| `mcindi-mast-datapower` | The IBM DataPower plugin |
| `mcindi-mast-linux` | The Linux plugin |

The installers and the images have the same packages, so the same
license. Copyright McIndi Solutions.

A commercial license, and commercial support, are available from
[McIndi Solutions](https://www.mcindi.com/software/mast/). For the
terms that apply to a plugin that you write and distribute, contact
McIndi Solutions too.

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

* [GNU General Public License version 3](https://www.gnu.org/licenses/gpl-3.0.html)
* [McIndi Solutions](https://www.mcindi.com/software/mast/)
