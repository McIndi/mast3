---
name: "datapower-lab"
description: "Use when you need DataPower appliances or Linux hosts to test MAST 4.0 against: build, start, stop or destroy the lab of two free developers-limited DataPower containers and two Alpine Linux hosts, or run the crypto inventory, the probe or the status monitoring against it."
---

# DataPower test lab (MAST 4.0)

The lab is two of IBM's free developers-limited DataPower containers and two Linux hosts (Alpine with OpenSSH, built from the image of the Linux plugin's integration tests), registered in a development home of this checkout. It is for development and testing only. Never point lab work at a client appliance or put client data in the lab.

Everything is in `scripts/lab.sh` next to this file. Run it, do not retype its steps. It is the one place the appliances and their credentials are set; change them there.

## Before you start

- Needs podman, bash, curl and uv, and about 4 GB RAM per appliance. A cloud session container usually cannot run nested containers. If `podman info` fails, say so and stop.
- `MAST_REPO` defaults to this checkout. `MAST_LAB_HOME` (the lab's MAST home) defaults to `~/mast-lab/home`, outside the repo.
- `build` writes a `.mast-lab` marker into the home it makes. It refuses a folder that has files but no marker, and `destroy` refuses a folder without the marker (exit code 4). A home from an earlier lab script has no marker. Only the person who owns it decides whether `lab.sh` may manage and destroy it (`touch <home>/.mast-lab`); an agent never adds the marker itself.
- Another lab that uses the container names `mast-lab-dp1` and `mast-lab-dp2` shares its appliances with this one: `destroy` removes them for both.

## The DataPower license

The containers run IBM's software under IBM's license for the developers-limited image (non-production use only). `build` and `up` refuse to run without `--accept-datapower-license`, and exit with code 3 and a notice.

Only the person running the lab can accept that license. If you are an agent, never add the flag on your own, and never treat earlier sessions, this file or a repo setting as acceptance. Run the command without it, show the person the notice, and add the flag only after they say in this session that they have read and accept the license.

## Use it

1. `.claude/skills/datapower-lab/scripts/lab.sh build --accept-datapower-license`: makes the development home (`mast-setup --development-mode`, so it runs whatever is checked out), creates and starts `mast-lab-dp1` (11.0.0.3) and `mast-lab-dp2` (10.6.4.0) on loopback-only ports, waits until each XML management port answers (up to 5 minutes), then:
   - registers them (`mast targets add -k datapower`) and pins their certificates (`mast targets pin --yes`),
   - makes the fleet `lab` (`mast fleets add -k datapower`),
   - makes the first admin, the service account `labops` (`mast users add-first-admin --service`), in the group `admin` (the role `mast-admin` runs every command of every plugin): run MAST as it with `./mast --as labops ...` in the home,
   - stores two credentials: `lab-admin` (may change the appliances) and `lab-read` (a DataPower user that may only read), and tests `lab-read`,
   - polls the status of the fleet `lab` every 5 minutes with `lab-read` (`mast monitoring set`),
   - then does what `lab.sh linux` does (below), and seeds the crypto of every target (`lab.sh seed-crypto`, see Crypto inventory and probe).

   `build` can run again: it skips each registration step that an earlier run finished. Options can come before or after the command.
2. `lab.sh up --accept-datapower-license` starts the appliances and mastd (web UI on http://127.0.0.1:5088). For the web UI, a person adds a user: `./mast --as labops users add -u NAME -g viewer` (it reads the password interactively), then gives the group what it needs: `./mast --as labops groups grant -n viewer -s mast-viewer --provider datapower` limits a group to a plugin, and `groups grant -n NEWGROUP -s mast-operator --fleet lab --provider datapower` makes an operator of the fleet `lab`.
3. `lab.sh linux` starts and registers only the Linux hosts, and needs no DataPower license (the home must exist): it builds the image `localhost/mast-lab-linux`, starts `mast-lab-linux1` and `mast-lab-linux2`, registers them (`-k linux`) and pins their host keys, makes the fleet `lab-linux`, stores the credential `lab-linux` (user `mast`), tests the credential, and polls the fleet every 5 minutes.
4. `lab.sh seed-crypto` makes the crypto artifacts of every target again.
5. `lab.sh status`, `lab.sh down` (nothing is lost), `lab.sh destroy` (removes the containers and the home).

When a step changes the schema, stop mastd and run `./mast jobs upgrade-db` in the home (this is how rc2's database was moved to rc3), or rebuild the lab.

If an appliance does not answer, `lab.sh` stops and names the `podman logs` command to run.

## Crypto inventory and probe

From the lab home:

- `./mast --as labops crypto inventory -a lab --credential lab-read`
- `./mast --as labops crypto probe -a lab` (needs no credential)

- `./mast --as labops crypto inventory -a lab-linux --credential lab-linux`
- `./mast --as labops crypto probe -a lab-linux` (the NGINX of each host)
- `./mast --as labops crypto posture`

`build` ends with `lab.sh seed-crypto`, which gives every target crypto artifacts (`scripts/seed_crypto.py`, with the Python of the lab home). Run it again to make them all again, for example after the expiry dates moved on. The targets must be running. It makes:

- the certificates and keys with openssl in a throwaway container of the Linux image (OpenSSL 3.5): the OpenSSL of a newer host refuses SHA-1 signatures. A root CA (EC P-384) and an issuing CA (RSA 3072) sign most of them.
- on dp1 and dp2, the domain `lab-crypto` (made again on each run, with admin/admin): the CA chain in a validation credential, a password alias, a web identity with a TLS 1.2/1.3 server profile and an HTTPS listener (18443), and a certificate that expires soon. dp1 also has an expired certificate (IgnoreExpiration on) whose key has a plaintext password, and an RSA 1024 SHA-1 identity served by a TLS 1.0/1.1 profile with CBC ciphers (listener 18444). dp2 also has a partner's SHA-1 RSA 1024 CA in a TLS 1.1 client profile, and a file that no object uses.
- on linux1 and linux2, the files in `/etc/ssl/lab`: a CA bundle, the web certificate that NGINX serves on 8443 (published on 38443 and 48443), and on linux1 expiring, expired and RSA 1024 SHA-1 certificates with a key that every user can read. linux2 has an ML-DSA-65 certificate, a SHA-1 certificate in DER, and `/etc/ssl/lab-locked`, which the user `mast` cannot read. `seed-crypto` sets `cert_sources` and `tls_endpoints` on the hosts.

The listeners of the appliances (18443, 18444) are not published: the probe does not reach them, the inventory reads them from the configuration. The posture leaves the signature of a self-signed certificate alone, so the SHA-1 leaves are signed by the issuing CA.

## Ports

| Appliance | Image tag | SOMA | WebGUI | SSH |
|---|---|---|---|---|
| dp1 | 11.0.0.3 (11.0 LTS) | 15550 | 19090 | 12222 |
| dp2 | 10.6.4.0 (10.6 CD) | 25550 | 29090 | 22222 |

| Linux host | SSH | NGINX (TLS) |
|---|---|---|
| linux1 | 32222 | 38443 |
| linux2 | 42222 | 48443 |

Both Linux hosts are containers on the same machine, so they show the same load and memory.

Other tags worth testing when a change touches the management API: 10.6.6.0 (first release with ML-DSA) and 10.5.0.23 (out of service, still in older estates). Swap one into the `APPLIANCES` array; MAST should give the same results on each.

## Gotchas

- The command line acts for a user of MAST: without `--as labops` (or `mast login`), a command says "MAST does not know who you are".
- `mast users` reads the password with getpass, so it cannot be piped. MAST refuses a password under 12 characters or equal to the user name.
- CPU status is empty until Statistics is enabled in the default domain.
- `build` and `lab.sh linux` set up the status polling (`mast monitoring list`); the schedules run only while mastd runs (`lab.sh up`, or `./mast daemon start` in the home). The Status page is at http://127.0.0.1:5088/status.
- A Linux host made by an earlier `lab.sh` publishes only SSH. `linux`, `up` and `build` make it again with the TLS port and pin its new host key; `up` and `build` also seed it again, after `linux` run `seed-crypto`.
- The first status read of an appliance that was idle for a long time can time out (15 seconds); the next poll reads it.

- On Windows (Git Bash), `lab.sh` uses `mast.bat` and the Python of the home. mast-setup needs `uv.exe` on the PATH: a shell function or script that runs `python -m uv` is not found. `lab.sh up` cannot start mastd unless it is installed as a Windows service (`mast.bat daemon install`, as an administrator); run `mast.bat web` and `mast.bat worker` in the home instead.
- On Windows, give MAST a multi-line value (`cert_sources`) with the Python of the home, not `mast.bat`: cmd.exe cuts an argument at a newline and drops the rest of the command line.
- The lab's DataPower password is `admin`, the same as the user name, so MAST masks every "admin" in the output (`********-state`). It is the masking at work, not a bug.

Put new gotchas in this file.
