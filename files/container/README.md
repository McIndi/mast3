# MAST in containers

The image of MAST (`Containerfile`) has the core and the plugins of its
bundle (`--build-arg PLUGINS=none`, `linux`, `datapower` or `all`, the
default), installed from the same `uv.lock` as the installer. Each
release publishes the four on GHCR: `ghcr.io/mcindi/mast:VERSION` (both
plugins), `VERSION-core`, `VERSION-linux` and `VERSION-datapower`. It holds no secret,
runs as a user with no privilege (uid 10001), and works with a read-only
root file system: everything that MAST writes is in its home, the volume
`/mast/home`, and in `/tmp`.

    podman build -f files/container/Containerfile -t mast .

## Roles

The entry point, `mast-container ROLE`, has these roles:

| Role | What it runs |
|---|---|
| `init` | Makes the home in `/mast/home` (`mast setup install`), or brings it up to date (`mast setup upgrade`); gives the web UI a self-signed certificate and every address of the container, if it has none; upgrades the database (`mast jobs upgrade-db`). Run it before the services, and again after each new image. |
| `web` | The web UI and its API, on port 5000 (HTTPS). |
| `worker` | A worker of the job queue. Every worker also queues the jobs of the schedules, once for all of them: there is no other scheduler. |
| any other | That root of `mast`: `mast-container users add-first-admin -u NAME`. |

## In a pipeline

`remote` needs no home, no `init` and no volume: the image is then only
the client of a MAST server that runs elsewhere ("Pipelines and the API"
in the Operator's Guide). `VERSION-core` is enough for every plugin:

    docker run --rm -e MAST_URL -e MAST_TOKEN -v "$PWD:/work" -w /work \
        ghcr.io/mcindi/mast:VERSION-core remote run linux deploy ...

## Several containers, with PostgreSQL

`compose.yaml` runs PostgreSQL, `init`, `web` and a worker:

    podman compose -f files/container/compose.yaml up -d
    podman compose -f files/container/compose.yaml run --rm init users add-first-admin -u NAME

Set `POSTGRES_PASSWORD` first. The services find the database through
`MAST_JOBS_DB_URL`. `web` and the workers start after `init` ends.

## The keys

`etc/local` of the home holds the keys of the installation: `jobs.key`
(the secrets of the jobs), `credentials.key` (the stored credentials) and
`server.key` (the sessions of the web UI). MAST makes them when it first
needs them. Every container that uses the home shares them through the
volume, and nothing else has them: back the volume up, and protect it as
you protect the keys. Replace the self-signed certificate of the web UI
(`etc/crypto/cert/mast.crt`, `etc/crypto/private/mast.key`) with one that
your browsers trust.
