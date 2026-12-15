# MAST: Fleet Automation for IBM DataPower and Linux

McIndi's Automated Solutions Tool (MAST) gives teams one place to run, schedule, and audit jobs across IBM DataPower appliances and Linux hosts. The DataPower and Linux plugins ship with MAST. Use the bundled plugins for those targets, or build a plugin for another system using the [plugin interface](mast/_home/contrib/templates/plugins.md).

MAST has run in large financial services and healthcare DataPower estates for over a decade, including a commercial license held by a Big Four firm from 2015 to 2026. From 4.0.0 it is source-available under the Business Source License 1.1: evaluation, personal use, and production use by an organization whose total finances (revenue plus capital raised, or the budget of a public body or non-profit, with its affiliates) were less than US$10 million in its last fiscal year are free; larger organizations need a commercial license from [McIndi Solutions](https://www.mcindi.com/software/mast/), which also sells support. No one, whatever their size, may host MAST for others as a managed service or resell access to it. Each version becomes GPL-3.0-only four years after its release. MAST 3.x stays under the GPLv3.

## What MAST does

- **DataPower appliances:** backups and checkpoints, configuration exports, imports and deployments, domain and firmware management, files, logs, and IBM support cases (PMR).
- **Administration:** users and groups, network addresses, routes and host aliases, connection tests, on many targets at once.
- **Linux hosts:** files, users, packages, services, the firewall, backups and deployments, and an index of every host to search.
- **Monitoring:** the health of each target, with thresholds and up to 400 days of history.
- **Crypto:** an inventory of certificates, keys and TLS profiles, what expires, and the readiness for post-quantum cryptography.
- **Control:** users and permissions, single sign-on, stored credentials, and an audit trail with syslog and webhooks.
- **Automation:** every command on the command line, in the web UI, in a schedule, and from a pipeline with `mast remote run`.

## Quick start

1. Download the installer for Linux, Windows or macOS from the [releases](https://github.com/McIndi/mast3/releases), and unzip it where MAST should live. It has its own Python and needs no internet access. Container images and Python package installation are covered in the [Installation Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/installation.md).
2. In that folder, make a certificate for the web UI and the first admin, and log in (on Windows, `mast.bat` and `mast-python.bat`):

   ```shell
   ./mast-python contrib/gen-cert.py
   ./mast users add-first-admin -u NAME
   ./mast login -u NAME
   ./mast groups add-member -n datapower-operator -u NAME
   ```

3. Add your appliances and a stored credential for them, and run a
   command on all of them. `credentials add` asks for the password, so
   it is not in the history of the shell or in the list of processes:

   ```shell
   ./mast targets add -n dp1 -k datapower -A 192.168.0.10
   ./mast targets add -n dp2 -k datapower -A 192.168.0.20
   ./mast fleets add -n lab -k datapower -m dp1 -m dp2
   ./mast targets pin -n dp1    # for a self-signed certificate: shows it and asks
   ./mast targets pin -n dp2
   ./mast credentials add -n lab-admin -u USER -p change -b lab
   ./mast datapower list-domains -a lab --credential lab-admin
   ```

4. Start the web UI with `./mast web`, and open `https://127.0.0.1:5000/`.

For Linux targets, see [A Linux host](mast/_home/contrib/templates/getting-started.md#a-linux-host).

## Documentation

All the documentation of MAST is in its guides. A running MAST serves them under **Docs**, at `/docs/`, with a reference of every command and API request. Here are their sources:

| Guide | For |
|---|---|
| [Installation Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/installation.md) | Installing MAST, the first run, and upgrading from 3.x |
| [Getting Started Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/getting-started.md) | The first targets and commands |
| [Operator's Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/operations.md) | Running MAST for a team |
| [Plugin Author's Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/plugins.md) | Writing a plugin for a new kind of target |
| [Contributor's Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/contributing.md) | Changing, building and testing MAST |
| [Release Notes](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/releasenotes.md) | What changed, and what needs your attention |
| [Road Map](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/roadmap.md) | The next steps, and the known issues |
| [Licensing](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/licensing.md) | What the license means in practice |

Report a bug or ask for a feature on the [issue tracker](https://github.com/McIndi/mast3/issues).

## Development

You need [uv](https://docs.astral.sh/uv/) and git:

```shell
git clone https://github.com/McIndi/mast3
cd mast3
uv sync
uv run pytest
```

The [Contributor's Guide](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/contributing.md) has the rest: the development home, the installer, the tests and the releases.

## Commercial support

McIndi offers commercial support, commercial licensing, and DataPower engineering, including certificate-lifetime and post-quantum readiness engagements. See [mcindi.com](https://www.mcindi.com/) or email sales@mcindi.com.

## License

MAST 4.0.0 and later: the Business Source License 1.1 (`BUSL-1.1`), with an Additional Use Grant. See [LICENSE](https://github.com/McIndi/mast3/blob/main/LICENSE), and [Licensing](https://github.com/McIndi/mast3/blob/main/mast/_home/contrib/templates/licensing.md) for what it means in practice. The DataPower and Linux plugins have the same license, in their own `LICENSE` files. You may write and distribute plugins of your own under the license of your choice.

MAST 3.x (the branch `version_3`): GPLv3. McIndi gives best-effort security fixes for 3.x for issues reported before January 1, 2029.
