# Plan: the Linux plugin at the level of the DataPower plugin

| | |
|---|---|
| Date | 2026-12-05 |
| Status | Built (#171). It ships in 4.0.0-rc4: there are no rc5 and rc6 for it |
| Related | `docs/design/mast-4.0.md` (step 8, step 10, step 14, D16, D18, D22, D23), `docs/design/mast-4.x-planning.md`, `plugins/mast-linux` |

The Linux plugin only reads (status, the network, the credential test,
the crypto inventory), in about 1,800 lines. The DataPower plugin reads
and changes: about 100 commands in 21,700 lines. This plan brings the
operations and administration of DataPower to Linux hosts, where they
mean something on Linux. It adds what DataPower does not have: an index
of the accounts and software of every host, searchable across fleets,
with actions on each of them, and the management of addresses, routes
and the firewall.

It changes a rule of 4.0. Step 14 says "The Linux plugin stays within
its collection scope", and every Linux command but the terminal reads.
After this plan the plugin changes hosts too, so that sentence and the
comment over `GROUPS` in `mast_linux/plugin.py` change with the first
pull request.

## What maps, and what does not

The DataPower commands by area, and what each becomes on Linux. "None"
means the command has no meaning on a Linux host.

| DataPower area | DataPower commands | Linux |
|---|---|---|
| Accounts | `list-users`, `list-groups`, `add-user`, `del-user`, `add-group`, `del-group`, `change-password`, `force-change-password` | The same names, on local accounts, plus group membership and account locks, and SSH keys (LX4) |
| Accounts | `list-rbm-fallback`, `add-rbm-fallback`, `del-rbm-fallback` | None |
| Backups | `normal-backup`, `restore-normal-backup` | `backup` and `restore`: a tar of the paths in a new attribute `backup_paths`, with a manifest of SHA-256 sums |
| Backups | `secure-backup`, `restore-secure-backup`, checkpoints (4 commands) | None in this plan. LVM and Btrfs snapshots could be a later step |
| Deployment | `predeploy`, `deploy`, `postdeploy` | The same three: back up the files that the deployment replaces, put the new files, restart the named services |
| Deployment | `add-password-map-alias`, `del-password-map-alias` | None |
| Developer | `import`, `export`, `list-probes` | None. `set-file` and `get-file` cover import and export of files |
| Files | `get-filestore`, `get-file`, `set-file`, `copy-file`, `del-file`, `create-dir`, `copy-directory` | `list-files`, `get-file`, `get-directory`, `set-file`, `copy-file`, `del-file`, `create-dir`: any path but those of the deny list (L3) |
| Services and domains | `quiesce-service`, `unquiesce-service`, the 7 domain commands, `list-domains` | Services (LX5), on systemd and OpenRC |
| Power | `reboot-appliance`, `shutdown-appliance`, `reload-appliance`, `quiesce-appliance`, `unquiesce-appliance` | `reboot`, `shutdown` |
| Firmware | `firmware-upgrade` | Packages (LX6): actions on named packages, and `apply-updates` |
| Network | `tcp-connection-test`, `check-connectivity` | The same names, run from the host |
| Network | `list-static-hosts`, `add-static-host`, `del-static-host`, `list-host-aliases` | `list-hosts-entries`, `add-hosts-entry`, `del-hosts-entry` (`/etc/hosts`) |
| Network | `display-ethernet-interface`, `display-routing-table` | Already in `get-network`. `get-interfaces` adds link state and MTU |
| Network | `list-secondary-addresses`, `add-secondary-address`, `del-secondary-address`, `list-static-routes`, `add-static-route`, `del-static-route` | `add-address`, `del-address`, `add-route`, `del-route`, live and persistent (LX9). The lists are in `get-network` |
| Firewall | (none) | `get-firewall`, `allow-port`, `del-firewall-rule`, `enable-firewall`, `disable-firewall` (LX10) |
| Caches | 10 `flush-*` commands | `flush-dns-cache` only (`resolvectl flush-caches` or `nscd -i hosts`, where present) |
| Diagnostics | `fetch-logs`, `get-error-reports`, `generate-error-report`, `get-pmr-info` | `fetch-logs` (the journal or `/var/log`, by unit and time) and `get-diag-info` (one archive for a support case) |
| Config | `save`, `get-config`, `list-objects`, `object-audit`, `clean-up`, `xor` | None |
| Crypto | `cert-audit`, `cert-file-audit`, `export-certs`, `collect-crypto` | `collect-crypto` exists. `export-certs` becomes `get-file` on a source of `cert_sources` |
| Status, terminal, credentials | `collect-status`, `get-status`, `terminal`, `ssh`, `check-credentials`, `test-connectivity` | Exist already |
| (none) | (none) | The host index (LX2): the accounts and software of every host, and its firewall, searched across fleets, with its history |

That makes about 70 Linux commands, against about 100 for DataPower. The
gap is in what Linux does not have (domains, objects, checkpoints, RBM),
not in what an operator of Linux hosts needs.

## Decided

**L1. MAST gets root through a helper on the host** (decided
2026-12-05). The administrator installs one fixed script,
`/usr/local/libexec/mast-helper`, owned by root, and a sudoers rule that
lets the MAST user run only it, with no password. MAST sends an
operation name and its arguments; the helper checks them and runs a
fixed command. This keeps the rule of `mast_linux.host` that there is no
way to send a command line, and the helper enforces the deny list (L3)
on the host itself. A host without the helper keeps every read command
that needs no root, and a change command fails with a problem that says
how to install it. Rejected: `sudo -n` before each fixed command
(sudoers cannot check arguments, so `sudo -n tar` gives root to any
path), and logging in as root (many sites forbid it).

**L2. Three families of distributions** (decided 2026-12-05):

* Alpine: OpenRC, BusyBox, `apk`, ifupdown-ng, nftables.
* Debian and Ubuntu: systemd, `apt`. Debian with ifupdown and nftables,
  Ubuntu with netplan and ufw.
* RHEL 8 and newer, Rocky and Alma: systemd, `dnf`, NetworkManager,
  firewalld.

The helper reads the family from `/etc/os-release` (`ID`, `ID_LIKE`) and
then looks for each tool rather than trusting the family: a Debian host
can run NetworkManager, and a RHEL host can run plain nftables. A host
of another family gets the commands that need no family (files,
accounts, backups), and the rest fail with "not supported on this
distribution".

**L3. Files: a deny list, not an allow list** (decided 2026-12-05). A
host has too many files to name the ones MAST may touch. The file
commands work on any absolute path, through the helper (so as root),
except the paths of a deny list:

* *Built into the helper*, which no setting removes: the helper and its
  configuration, `/etc/sudoers` and `/etc/sudoers.d`, `/etc/shadow`,
  `/etc/gshadow`, the private host keys of SSH
  (`/etc/ssh/ssh_host_*_key`), the `authorized_keys` of the MAST user,
  and `/proc`, `/sys` and `/dev`.
* *The attribute `file_deny`* of the kind: glob patterns, one per line,
  with a default list (`/root/**`, `/home/*/.ssh/id_*`, `/etc/ssl/private/**`,
  `/etc/pki/tls/private/**`). An administrator adds to it or trims it for
  a target or a fleet.
* *The `deny` lines of `/etc/mast-helper.conf`* on the host, which only
  root can write: the owner of a host can deny more than MAST asks, and
  a stolen MAST credential cannot undo it.

A path is checked after the helper resolves it (`realpath`), so a link
cannot reach a denied file. `get-file` and `get-directory` also refuse a
file that holds a PEM private key, as the crypto collector does: no key
leaves a host through the file commands. Backups (LX7) are the one
exception, and are handled as secrets.

The commands that read files are still `effect="read"` (D16), but their
access is `sensitive`, so the role `mast-viewer` does not have them:
`get-file`, `get-directory`, `fetch-logs`, `backup`, `get-diag-info` and
`check-paths`. The role `mast-operator` and the template `linux-files`
grant them.

The same rule holds for the index: what needs root (the state of a
password) comes from the helper as a summary, never as the file.

**L4. Addresses, routes and the firewall are in** (decided 2026-12-05).
MAST adds and removes IP addresses and static routes, live and so that
they survive a reboot, and manages the firewall: it reads it, indexes
it, opens and closes ports, and turns it on or off. The design is in
"The network and the firewall" below. Two rules make it safe:

* *Never cut MAST off.* The helper refuses a change that removes the
  address or the route of the SSH session of MAST, or a firewall rule
  that blocks it.
* *Confirm or revert.* The helper makes the change, and reverts it after
  60 seconds unless MAST confirms it over a new SSH connection. A change
  that breaks the network undoes itself.

**L6. All of it goes into 4.0** (decided 2026-12-05). Shipping the
changes in 4.0 shows which actions on Linux hosts the audit trail of 4.1
must record. This changes three documents, in the first pull request:

* `mast-4.x-planning.md`: 4.0.0 is no longer "rc3, with the fixes that
  rc3 needs, and no new features". The plan adds 4.0.0-rc5 (LX1 to LX5)
  and 4.0.0-rc6 (LX6 to LX12), and 4.0.0 follows rc6 with its fixes.
  These were rc4 and rc5 when L6 was decided; step 16 of `mast-4.0.md`
  took rc4 on main first (renumbered 2026-12-05).
* The 4.0.0 plan (`mast-4.0.0-plan.md`, on the `plan-4.0.0-ga` branch):
  "4.0.0 has no feature that rc3 does not have" becomes rc6, and its
  demo script gets the steps of LX12.
* `mast-4.0.md`: the sentence of step 14 about the collection scope.

**L5. `apply-updates` is in rc6** (decided 2026-12-05 as rc5, the
second Linux candidate). It is the Linux
form of `firmware-upgrade`, and the action with the most risk. It comes
in LX6 with the actions on named packages, with `--security-only` where
the package manager has one, and the lab runs it on every family before
4.0.0.

**L7. The index lives in the Linux plugin** (decided 2026-12-05), in its
own tables. Crypto (step 8) and status (D23) started in a plugin and
moved into core, and an index of users and groups would serve DataPower
too, but the 4.x planning keeps work on the plugin API waiting until
after 4.0. The tables are shaped as core's crypto snapshots are (one
snapshot of each host for each run, with its completeness and problems),
so that the index can move into core later with no change to what it
records.

## The host index

The index is to the accounts and software of a host what the crypto
inventory is to certificates: one command collects it, a schedule keeps
it fresh, and the web UI and the CLI search it across every host that a
user may see.

**What it records.** For each host, at each collection:

| Record | Fields | Read from |
|---|---|---|
| User | name, uid, primary gid, home, shell, locked, password expired, days since the password changed, member of a sudo or wheel group, SSH key count and fingerprints | `getent passwd`, `~/.ssh/authorized_keys`, and the helper's `shadow-summary`, which gives the state of each password but never its hash |
| Group | name, gid, members | `getent group` |
| Package | name, version, release, architecture, source repository, install time | `dpkg-query`, `rpm -qa`, or `apk info -v` |
| Service | name, its unit or script, and its state (enabled at boot or not, running or failed) | `systemctl list-unit-files` and `list-units`, or `rc-update show` and `rc-status` |
| Firewall | the backend, whether it is on, the default policy of incoming traffic, and each rule as allow or deny of a protocol and port from a source, with its zone or chain | `firewall-cmd`, `ufw status`, or `nft -j list ruleset` (LX10) |

A host without the helper is indexed too. Its users have no password
state and its firewall is not read, and the snapshot is `partial` with
a problem that says so.

**Commands.**

* `linux.collect-index` (read): collects one snapshot of each host. It
  runs on a schedule like the crypto inventory and the status poll
  (`mast schedules`). Each change command collects the part of the index
  that it changed, on its hosts, so the index does not lie between two
  schedules.
* `linux.find-user`, `linux.find-group`, `linux.find-package`,
  `linux.find-service`, `linux.find-port` (reads, on the index, not on
  the hosts): which hosts have this user, are in this group, run this
  version of this package, have this service failed, have this port
  open in the firewall. A package query takes a version range
  (`openssl<3.0.13`). They read the newest snapshot of each host, and
  say how old it is.
* `linux.index-changes` (read): what changed on a host or a fleet
  between two snapshots or since a date: users and groups added and
  removed, membership changed, package versions that changed, services
  whose state changed, firewall rules added and removed.
* `linux.compare-hosts` (read): the differences between two hosts, or
  each host of a fleet against one host taken as the baseline.

**Rules.** The index has rules of its own (`mast_linux.index.RULES`).
They are not a rule pack of the crypto inventory, whose rules read
crypto assets. `linux.check-index` runs them on the newest snapshot of
each host, and the panel of a host on its Targets page shows them:

* a user other than root with uid 0
* a user with an empty password, or one that can log in with an
  expired password
* a service that is enabled but failed
* a user in a sudo or wheel group who is not in a group that the
  attribute `admin_groups` permits
* hosts of one fleet that run different versions of a package named in
  the attribute `pinned_packages`
* a host with no firewall on, or whose default policy for incoming
  traffic is to accept
* a port that listens on an address other than loopback (`get-network`)
  and that the firewall lets in from anywhere

Vulnerability matching (a package version against OSV or a distribution
advisory feed) is not in this plan. The index records what it needs:
the name and version of each package, with its release and source.

**Web UI.** Each host page gets a panel with its newest snapshot in
short (its age, its users and packages, its services, its firewall) and the
findings of the rules. A new Linux index page
searches across every host that the user may see. Its result is a set
of hosts, and Run a command acts on that set: find every host with a
package below a version and update it there, or every host where a
service failed and restart it.

**Retention.** The plugin prunes its own snapshots
(`Manifest.retention`), keeping the newest of each host and the
snapshots of `[retention] linux_index_days` (default 90), so that
`index-changes` reaches back that far. Core's retention knows only its
own rules, so the plugin reads this one from `jobs.conf` itself.

## The network and the firewall

**Addresses and routes.** `add-address` and `del-address` (an address
with its prefix, on an interface), `add-route` and `del-route` (a
destination, a gateway or an interface, and a metric). The helper makes
each change live with `ip`, then writes it where the network stack of
the host keeps it:

| Stack | Where MAST writes |
|---|---|
| NetworkManager | the connection of the interface (`nmcli connection modify` with `+ipv4.addresses` or `+ipv4.routes`) |
| netplan | its own file, `/etc/netplan/90-mast.yaml`, then `netplan generate` |
| systemd-networkd | its own drop-in, `/etc/systemd/network/<file>.network.d/90-mast.conf` |
| ifupdown and ifupdown-ng | its own file, `/etc/network/interfaces.d/mast`, sourced from `/etc/network/interfaces` |

MAST writes only its own files and the properties that it added, so an
administrator can see what came from MAST. `del-address` and
`del-route` remove an address or a route live wherever it came from; if
it is in a file that MAST does not own, the result says that it comes
back at the next reboot, and names the file.

**The firewall.** The helper works with the backend that the host runs:

| Backend | Families | How MAST changes it |
|---|---|---|
| firewalld | RHEL, Rocky, Alma | `firewall-cmd --permanent`, then `--reload`, in the zone of the interface or the one given |
| ufw | Ubuntu | `ufw allow` and `ufw delete`, which ufw keeps |
| nftables | Debian, Alpine | its own table, `inet mast`, kept in `/etc/nftables.d/mast.nft` and loaded at boot |
| iptables (legacy) | any | read only |

The commands:

* `get-firewall` (read): the backend, whether it is on, its default
  policy, and its rules, normalized as the index records them, with the
  native rule set kept as is.
* `allow-port` (change): a protocol and port, with an optional source
  (an address or a CIDR) and zone. `del-firewall-rule` removes one.
* `enable-firewall` and `disable-firewall` (change). Enabling always
  allows SSH from the address of MAST first.

On nftables, a packet dropped by any table is dropped, so an accept in
the table of MAST cannot open what another table blocks. MAST manages an
nftables host only when its table is the one that filters incoming
traffic: `enable-firewall` creates it, with a default policy of drop,
SSH from MAST and established connections allowed. A host whose incoming
traffic another table filters is read, and a change on it is refused
with a problem that says why.

**Safety.** Both rules of L4 apply to every command of this section:

* The helper knows the address that MAST connects to (MAST gives it,
  and the helper checks it against `SSH_CONNECTION`). It refuses to
  remove that address or the route to MAST, to delete a rule that lets
  MAST in, or to disable a firewall rule set that MAST did not make if
  that would change how MAST gets in.
* Confirm or revert: the helper saves the state, makes the change, and
  starts a revert that runs after `confirm_seconds` (an attribute,
  default 60) unless MAST connects again and confirms it with the token
  that the change returned. A revert is reported as the job's failure,
  with the state that was restored. systemd runs the wait as a unit of
  its own, so that the end of the SSH session does not stop it. A reboot
  does, so a unit (or a script of OpenRC) undoes at boot what was not
  confirmed before it, once the network stack has set up the interfaces.

## Steps

One pull request each. Each step adds its commands to the CLI, the web
UI (Run a command, the target pages), the catalog and the CLI migration
map, with unit tests against the SSH server of the tests and integration
tests against the lab containers (LX12). rc5 has LX1 to LX5, rc6 has LX6
to LX12.

### LX1. The helper and the operator group

* `mast_linux/helper/mast-helper`: a POSIX shell script with a fixed
  table of operations, each with checked arguments, and the built-in
  deny list (L3). It reads more `deny` lines from
  `/etc/mast-helper.conf`, which only root can write.
* `Host.run_privileged(operation, *args)`: runs `sudo -n
  /usr/local/libexec/mast-helper OPERATION ARGS`, each argument quoted,
  through the request guard as `run` does.
* `linux.install-helper` (change): puts the script and the sudoers rule
  on a host, with a credential that has root. `linux.check-credentials`
  reports whether the helper is there and its version. A newer plugin
  with a newer helper says that the host needs it reinstalled.
* New attributes of the kind: `file_deny` (with its default list),
  `backup_paths` and `confirm_seconds`.
* The roles cover `mast/linux/*` by access: `mast-operator` has the
  commands that read files and the commands that change a host, and
  `mast-privileged` the terminal and the helper. Templates narrow the
  operator: `linux-files` (the file commands and backups),
  `linux-accounts` (users and groups), `linux-packages` (packages and
  services) and `linux-network` (addresses, routes, the firewall). The
  viewer has no read of files (L3).
* The changes to the three documents of L6.

Done when: a change on a host without the helper fails with the fix in
the problem; with it, a test operation runs as root, nothing outside the
helper's table runs, and no path of the deny list can be reached, also
through a link.

### LX2. The host index

The tables of the index (the plugin's migration `0001`), the helper's
`shadow-summary`, `linux.collect-index`, the `find-*` commands,
`index-changes`, `compare-hosts`, `check-index` and its rules, the
panel of the host page, the Linux index page and the retention, as "The
host index" describes. The firewall record and `find-port` came with
it, as LX10 was built first.

Done when: the lab's hosts of the three families are indexed on a
schedule, a search finds a package by version range, and Run a command
acts on the hosts that it found.

### LX3. Files

`list-files`, `get-file`, `get-directory`, `set-file` (an upload),
`copy-file`, `del-file`, `create-dir`, through the helper, on any path
but those of the deny list (L3). Changes take the owner and the mode as
options. `del-file` refuses a directory.

### LX4. Users and groups

* Users: `add-user`, `del-user`, `lock-user`, `unlock-user`,
  `change-password` (the new password is a secret parameter, given to
  `chpasswd` on its input, never on a command line),
  `force-change-password` (`passwd -e`, or `chage -d 0`), `set-shell`,
  and `list-authorized-keys`, `add-authorized-key`,
  `del-authorized-key`.
* Groups: `add-group`, `del-group`, `add-group-member`,
  `del-group-member`, and `set-user-groups`, which makes the
  supplementary groups of a user exactly the list given.
* `list-users` and `list-groups` read the host live; the index (LX2)
  reads across hosts.

`useradd` and BusyBox `adduser` differ: the helper hides that.
`del-user` and `lock-user` refuse uid 0 and the MAST user itself.
`del-group` refuses a group that is the primary group of a user, and
`del-group-member` refuses to take the MAST user out of the group that
lets it run the helper.

### LX5. Services and power

`list-services`, `start-service`, `stop-service`, `restart-service`,
`enable-service`, `disable-service`, `reboot`, `shutdown`, for systemd
and OpenRC. `reboot` and `shutdown` mark the target as expected down for
the status monitoring, so that a planned reboot raises no health alarm.
Stopping or disabling `sshd` is refused: MAST would lose the host.

### LX6. Packages

* `list-packages` (read, live) and `list-updates` (read: the updates
  available, and which are for security where the manager says so).
* `install-package`, `remove-package`, `update-package` (change), each
  with one or more names and an optional exact version.
* `apply-updates` (change), with `--security-only` (L5).

The helper runs `apt-get`, `dnf` or `apk` with no prompt, and refuses to
remove the packages that MAST needs on the host (`openssh-server`,
`sudo`, the shell of the helper). A package action reports the packages
that changed, from the package manager's own output, and updates the
index.

### LX7. Backups

`backup` writes a tar of `backup_paths` to `out_dir`, with a manifest of
each file's SHA-256, as DataPower writes its normal backup. `restore`
takes an upload, checks the manifest, and extracts it to the same paths.
A restore of a backup made on another host needs `--force`. The archive
can hold private keys, so it is kept as DataPower's secure backup is,
and the deny list applies to what `restore` writes.

### LX8. Deployment

`predeploy` backs up the files that a deployment will replace (LX7 on
those paths), `deploy` puts the files of a bundle (a tar with a manifest
of the target path and mode of each file), and `postdeploy` restarts the
services that the bundle names (LX5). Each step works alone and the
three run as one, as on DataPower. A bundle may also name packages to
install first (LX6).

### LX9. Network

* `add-address`, `del-address`, `add-route`, `del-route`, live and
  persistent, with confirm or revert ("The network and the firewall").
* `get-interfaces`, the three `/etc/hosts` commands, and
  `flush-dns-cache` where there is a cache.
* `tcp-connection-test` and `check-connectivity` from the host (bash
  `/dev/tcp`, `nc` or BusyBox `nc`, and `ping`).

### LX10. The firewall

`get-firewall`, `allow-port`, `del-firewall-rule`, `enable-firewall`,
`disable-firewall` on firewalld, ufw and nftables, with confirm or
revert. The firewall record of the index, `find-port`, and the two
firewall rules of the rule pack.

### LX11. Logs and diagnostics

`fetch-logs` (`journalctl` by unit and time, else the files of
`/var/log`) and `get-diag-info`: one archive for a support case, with
`os-release`, the newest snapshot of the index, the last day of the
journal, and the state of the disks and the network. The helper makes
it and MAST writes it to `out_dir`.

### LX12. Documents and the lab

The Operator's Guide gets a Linux chapter, with the helper's install,
its sudoers rule, the deny list, confirm or revert, and the index.

The lab (`datapower-lab` skill) adds two hosts with systemd next to the
two Alpine hosts: Ubuntu (netplan, ufw) and Rocky (NetworkManager,
firewalld). With Alpine (ifupdown-ng, nftables), that covers every
service manager, package manager and firewall backend of L2 but
systemd-networkd. These hosts are needed from LX2 on, so their
containers come with LX2, and the skill's documents with this step.

The demo script of the 4.0.0 plan gets these steps: find every host
with a given package version on the Linux index page and update it there,
restart a service on the hosts that a search found, open a port on a
fleet, and watch a change that cuts the network revert itself.

## Risks

* The helper is new code that runs as root. It gets its own tests
  (every operation, every bad argument, every path of the deny list)
  and a review before LX2 starts.
* A deny list misses what an allow list would have caught. The defaults
  cover the secrets that a Linux host keeps in known places, `get-file`
  refuses private keys wherever they are, and the owner of a host can
  deny more in `/etc/mast-helper.conf`. Changes to `file_deny` are
  configuration, so they raise the revision of the target and the audit
  trail of 4.1 records them.
* A change to the network or the firewall that cuts the host off. The
  helper refuses what it can see, and confirm or revert undoes the rest.
  A revert that fails leaves the host unreachable: the result says what
  the change was, so that someone with a console can undo it.
* A partial change on a fleet. MAST stops at the first failure on a
  target (step 9b), as for DataPower, and the job is `partial`. The
  index of each host that changed is collected again either way.
* An index that is out of date. Every search says the age of the
  snapshot that it read, and a change made outside MAST shows only at
  the next collection.
* The lab runs containers. systemd needs `podman run --systemd=always`,
  and the network and firewall tests need `NET_ADMIN` and their own
  network namespace. If NetworkManager or firewalld will not run in a
  container, those tests run in a small VM instead.
* rc5 and rc6 move 4.0.0 out. That is the cost of L6.
