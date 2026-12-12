#!/bin/sh
# Scan a container image of MAST, and write its SBOM.
#
#     files/container/scan-image.sh IMAGE OUT_DIR
#
# It downloads a pinned release of Trivy and checks its SHA-256 before
# it runs it: not an action by tag (in March 2026 the tags of
# aquasecurity/trivy-action were force-pushed to a credential stealer,
# GHSA-69fq-xp46-6x23). To update Trivy, take the version and the
# SHA-256 of trivy_VERSION_Linux-64bit.tar.gz from the checksums of its
# release, after checking its signature.
#
# OUT_DIR gets scan.txt (the findings) and sbom.cdx.json (CycloneDX: the
# OS packages, the bundled Python and the Python packages). It fails
# (exit 1) on a finding of severity HIGH or CRITICAL that has a fix.
set -eu
TRIVY_VERSION=0.77.0
TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6

image=$1
out=$2
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
curl -fsSL -o "$work/$archive" \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/$archive"
echo "$TRIVY_SHA256  $work/$archive" | sha256sum -c -
tar -xzf "$work/$archive" -C "$work" trivy
"$work/trivy" image --format cyclonedx --output "$out/sbom.cdx.json" "$image"
"$work/trivy" image --severity CRITICAL,HIGH --ignore-unfixed \
    --exit-code 1 --output "$out/scan.txt" "$image" || status=$?
cat "$out/scan.txt"
exit "${status:-0}"
