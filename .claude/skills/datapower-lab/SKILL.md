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
   - makes the first admin, the service account `labops` (`mast users add-first-admin --service`), in the group `datapower-operator` too: run MAST as it with `./mast --as labops ...` in the home,
   - stores two credentials: `lab-admin` (may change the appliances) and `lab-read` (a DataPower user that may only read), and tests `lab-read`,
   - polls the status of the fleet `lab` every 5 minutes with `lab-read` (`mast monitoring set`),
   - then does what `lab.sh linux` does (below).

   `build` can run again: it skips each registration step that an earlier run finished. Options can come before or after the command.
2. `lab.sh up --accept-datapower-license` starts the appliances and mastd (web UI on http://127.0.0.1:5088). For the web UI, a person adds a user: `./mast --as labops users add -u NAME -g viewer -g operator -g admin -g datapower-operator` (it reads the password interactively).
3. `lab.sh linux` starts and registers only the Linux hosts, and needs no DataPower license (the home must exist): it builds the image `localhost/mast-lab-linux`, starts `mast-lab-linux1` and `mast-lab-linux2`, registers them (`-k linux`) and pins their host keys, makes the fleet `lab-linux`, stores the credential `lab-linux` (user `mast`), puts `labops` in `linux-reader`, tests the credential, and polls the fleet every 5 minutes.
4. `lab.sh status`, `lab.sh down` (nothing is lost), `lab.sh destroy` (removes the containers and the home).

When a step changes the schema, stop mastd and run `./mast jobs upgrade-db` in the home (this is how rc2's database was moved to rc3), or rebuild the lab.

If an appliance does not answer, `lab.sh` stops and names the `podman logs` command to run.

## Crypto inventory and probe

From the lab home:

- `./mast --as labops crypto inventory -a lab --credential lab-read`
- `./mast --as labops crypto probe -a lab` (needs no credential)

The appliances start with only their default crypto objects. There is no 4.0 script yet that loads test crypto objects (weak, expiring and expired certificates, legacy TLS profiles). If a test needs them, write it as a step after `build` in `lab.sh`, not as a separate script.

## Ports

| Appliance | Image tag | SOMA | WebGUI | SSH |
|---|---|---|---|---|
| dp1 | 11.0.0.3 (11.0 LTS) | 15550 | 19090 | 12222 |
| dp2 | 10.6.4.0 (10.6 LTS) | 25550 | 29090 | 22222 |

| Linux host | SSH |
|---|---|
| linux1 | 32222 |
| linux2 | 42222 |

Both Linux hosts are containers on the same machine, so they show the same load and memory.

Other tags worth testing when a change touches the management API: 10.6.6.0 (first release with ML-DSA) and 10.5.0.23 (out of service, still in older estates). Swap one into the `APPLIANCES` array; MAST should give the same results on each.

## Gotchas

- The command line acts for a user of MAST: without `--as labops` (or `mast login`), a command says "MAST does not know who you are".
- `mast users` reads the password with getpass, so it cannot be piped. MAST refuses a password under 12 characters or equal to the user name.
- CPU status is empty until Statistics is enabled in the default domain.
- `build` and `lab.sh linux` set up the status polling (`mast monitoring list`); the schedules run only while mastd runs (`lab.sh up`, or `./mast daemon start` in the home). The Status page is at http://127.0.0.1:5088/status.
- The first status read of an appliance that was idle for a long time can time out (15 seconds); the next poll reads it.

Put new gotchas in this file.
