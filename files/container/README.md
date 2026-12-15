# MAST in containers

`Containerfile` builds the image of MAST, and `compose.yaml` runs it with
PostgreSQL. "Installing in containers" in the [Installation
Guide](../../mast/_home/contrib/templates/installation.md#installing-in-containers)
has the images of each release, the roles, the keys and how to start.

`compose.yaml` needs `POSTGRES_PASSWORD`: it stops with "Set
POSTGRES_PASSWORD" without it. There is no default password.

## The base image

Both stages start `FROM python:3.15-slim` pinned by its digest, so a
build of the same commit uses the same base. Dependabot (the `docker`
ecosystem of `.github/dependabot.yml`) proposes a new digest each week:
merge it when the tests pass. To bump it by hand:

    skopeo inspect --format '{{.Digest}}' docker://docker.io/library/python:3.15-slim

and put the digest in both `FROM` lines.

## The scan

`scan-image.sh IMAGE OUT_DIR` downloads a pinned Trivy, checks its
SHA-256, writes the SBOM of the image (`sbom.cdx.json`, CycloneDX) and
fails on a HIGH or CRITICAL finding that has a fix. The tests run it on
each image, and a release does not push an image that fails it.

The image has no pip: MAST does not use it when it runs, and its
vendored packages gave findings of their own. Build a new image to add
packages.
