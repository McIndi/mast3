#!/usr/bin/env bash
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
#
# A MAST 4.0 lab: a development home of this checkout (editable, so it
# runs whatever is checked out), two DataPower containers and two Linux
# hosts (Alpine with OpenSSH, the image of the Linux plugin's tests).
#
#   lab.sh build --accept-datapower-license
#                    make the home, start the appliances and the Linux
#                    hosts, register them, poll their status, and seed
#                    their crypto (seed-crypto)
#   lab.sh up --accept-datapower-license
#                    start the appliances, the hosts and mastd
#   lab.sh linux     the Linux hosts only (start, register, poll); no
#                    DataPower license is needed, but the home must exist
#   lab.sh seed-crypto
#                    make the crypto artifacts of every target again
#                    (seed_crypto.py); the targets must be running
#   lab.sh down      stop mastd, the appliances and the hosts (nothing
#                    is lost)
#   lab.sh status    show what runs
#   lab.sh destroy   remove the containers and the home
#
# MAST runs as the service account labops (mast --as labops), the first
# admin of the home, in the groups admin, datapower-operator and
# linux-reader.
#
# Options may come before or after the command. build can run again:
# it skips what is registered already.
#
# MAST_REPO is the checkout (default: the one holding this script).
# MAST_LAB_HOME is the lab's MAST home (default: ~/mast-lab/home).
# build marks the home it makes with a .mast-lab file. It refuses a
# folder that has files but no marker, and destroy refuses to delete a
# folder without the marker.
#
# build and up create or start IBM DataPower containers, which run
# IBM's software under IBM's license for the developers-limited image
# (non-production use only). They refuse to run unless you pass
# --accept-datapower-license, which says that you have read and accept
# that license; only then do the containers get
# DATAPOWER_ACCEPT_LICENSE=true. The passwords below are lab-only: the
# images' published admin/admin, and a reader user that exists only
# inside these loopback-only containers.
set -euo pipefail

COMMAND=""
ACCEPT_LICENSE=false
for arg in "$@"; do
  case "$arg" in
    --accept-datapower-license) ACCEPT_LICENSE=true ;;
    -*) echo "Unknown option: $arg" >&2; exit 2 ;;
    *)
      if [ -n "$COMMAND" ]; then
        echo "One command only, got: $COMMAND $arg" >&2; exit 2
      fi
      COMMAND=$arg ;;
  esac
done

require_license() {
  if [ "$ACCEPT_LICENSE" != true ]; then
    cat >&2 <<'EOF'
This starts IBM DataPower Gateway containers
(icr.io/cpopen/datapower/datapower-limited), which run under IBM's
license for that image: non-production use only. Read the license
terms in IBM's DataPower Gateway documentation. If you accept them,
run this command again with --accept-datapower-license.
EOF
    exit 3
  fi
}

SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
REPO="${MAST_REPO:-$(cd "$SCRIPTS/../../../.." && pwd)}"
HOME_DIR="${MAST_LAB_HOME:-$HOME/mast-lab/home}"
# An absolute path: lab_mast changes directory, which a relative one would not survive
case "$HOME_DIR" in /*|[A-Za-z]:*) ;; *) HOME_DIR="$PWD/$HOME_DIR" ;; esac
MARKER="$HOME_DIR/.mast-lab"
MAST="$HOME_DIR/mast"
WINDOWS=false
# A home made on Windows (Git Bash) has mast.bat and python/X/python.exe
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) MAST="$HOME_DIR/mast.bat"; WINDOWS=true ;;
esac
# The command line acts for a user of MAST: the lab's service account
# labops, its first admin, which build makes (its token file is in
# etc/local/tokens of the home)
LAB_USER=labops
lab_mast() {
  if ! $WINDOWS; then "$MAST" --as "$LAB_USER" "$@"; return; fi
  # On Windows, call the Python of the home, not mast.bat: cmd.exe cuts
  # an argument at a newline (cert_sources has one path per line). The
  # MSYS variables stop Git Bash from turning cert_sources=/etc/ssl/lab
  # into a Windows path.
  local python
  python=$(ls "$HOME_DIR"/python/*/python.exe | head -1)
  (cd "$HOME_DIR" && MAST_HOME="$(cygpath -w "$HOME_DIR")\\" \
    MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
    "$python" -m mast --as "$LAB_USER" "$@")
}
WEB_PORT=5088

# Refuse a folder that is not a lab home, so build cannot write into
# it and destroy cannot delete it.
require_lab_home() {
  if [ -f "$MARKER" ]; then return; fi
  if [ "$COMMAND" = build ] && { [ ! -e "$HOME_DIR" ] ||
      [ -z "$(ls -A "$HOME_DIR")" ]; }; then
    mkdir -p "$HOME_DIR"
    touch "$MARKER"
    return
  fi
  cat >&2 <<EOF
$HOME_DIR is not a lab home made by lab.sh: it has no .mast-lab
marker. Set MAST_LAB_HOME to an empty or new folder. If it is a lab
home from an earlier lab script, and you want lab.sh to manage (and
destroy) it, run: touch "$MARKER"
EOF
  exit 4
}

# name image soma web ssh
APPLIANCES=(
  "dp1 icr.io/cpopen/datapower/datapower-limited:11.0.0.3 15550 19090 12222"
  "dp2 icr.io/cpopen/datapower/datapower-limited:10.6.4.0 25550 29090 22222"
)

STARTUP_CONFIG='top; configure terminal;

web-mgmt
  admin-state enabled
  local-address 0.0.0.0 9090
exit

xml-mgmt
  admin-state enabled
  local-address 0.0.0.0 5550
exit

ssh 0.0.0.0 2222
'

# name ssh tls. The hosts' user is mast; the password is lab-only,
# inside loopback-only containers. tls is the port of NGINX (8443 in the
# container), which serves a seeded certificate (seed-crypto).
LINUX_HOSTS=(
  "linux1 32222 38443"
  "linux2 42222 48443"
)
LINUX_USER=mast
LINUX_PASSWORD='Lab-Linux-2026x'
LINUX_IMAGE=localhost/mast-lab-linux:latest

container() { echo "mast-lab-$1"; }

# The Linux hosts that linux_up made again: their host keys changed
RECREATED=()

linux_up() {
  local context="$REPO/plugins/mast-linux/mast_linux/tests/integration/linux"
  if ! podman image exists "$LINUX_IMAGE"; then
    podman build -q -t "$LINUX_IMAGE" "$context" >/dev/null
  fi
  for line in "${LINUX_HOSTS[@]}"; do
    read -r name ssh tls <<<"$line"
    # A host from an earlier lab.sh publishes only SSH. A port cannot be
    # added to a container, so make it again (it has nothing to keep:
    # seed-crypto writes its files again)
    if podman container exists "$(container "$name")" &&
       ! podman port "$(container "$name")" 8443/tcp >/dev/null 2>&1; then
      echo "$name does not publish TLS on $tls: making it again"
      podman rm -f "$(container "$name")" >/dev/null
      RECREATED+=("$name")
    fi
    if ! podman container exists "$(container "$name")"; then
      podman create --name "$(container "$name")" --hostname "$name" \
        --env "MAST_PASSWORD=$LINUX_PASSWORD" \
        --publish "127.0.0.1:$ssh:2222" \
        --publish "127.0.0.1:$tls:8443" "$LINUX_IMAGE" >/dev/null
    fi
    podman start "$(container "$name")" >/dev/null
    # NGINX does not start with the container: start it again when
    # seed-crypto configured it
    podman exec "$(container "$name")" sh -c \
      '[ ! -f /etc/nginx/http.d/lab.conf ] || pgrep nginx >/dev/null || nginx'
  done
  for line in "${LINUX_HOSTS[@]}"; do
    read -r name ssh _ <<<"$line"
    printf 'Waiting for %s' "$name"
    for _ in $(seq 30); do
      if (exec 3<>"/dev/tcp/127.0.0.1/$ssh") 2>/dev/null; then
        echo " ready"; continue 2
      fi
      printf '.'; sleep 1
    done
    echo; echo "$name did not answer; see: podman logs $(container "$name")" >&2
    exit 1
  done
}

# Register the Linux hosts, their fleet lab-linux and the credential
# lab-linux, and poll the status of both fleets
linux_register() {
  if ! lab_mast groups list | grep -E '^linux-reader[[:space:]]' | grep -qw "$LAB_USER"
  then
    lab_mast groups add-member -n linux-reader -u "$LAB_USER"
  fi
  for line in "${LINUX_HOSTS[@]}"; do
    read -r name ssh _ <<<"$line"
    if ! lab_mast targets show -n "$name" >/dev/null 2>&1; then
      lab_mast targets add -n "$name" -k linux -A 127.0.0.1 \
        -s "ssh_port=$ssh" --notes "lab: Alpine with OpenSSH"
      lab_mast targets pin -n "$name" --yes
    elif [[ " ${RECREATED[*]} " == *" $name "* ]]; then
      # A new container has a new host key: pin it again
      lab_mast targets pin -n "$name" --yes
    fi
  done
  if ! lab_mast fleets list | grep -qE '(^|[[:space:]|])lab-linux([[:space:]|]|$)'
  then
    lab_mast fleets add -n lab-linux -k linux -m linux1 -m linux2
  fi
  if ! lab_mast credentials show -n lab-linux >/dev/null 2>&1; then
    echo "$LINUX_PASSWORD" | lab_mast credentials add -n lab-linux \
      -u "$LINUX_USER" -p collect -b lab-linux --password-stdin \
      -d "the user of the lab's Linux hosts"
  fi
  lab_mast credentials test -n lab-linux -a linux1
  if ! lab_mast monitoring list | grep -qE '^lab-linux[[:space:]]'; then
    lab_mast monitoring set -f lab-linux -e 5 -c lab-linux
  fi
}

# Seed every target with crypto artifacts (seed_crypto.py: the domain
# lab-crypto on each appliance, /etc/ssl/lab on each Linux host), and
# point the Linux hosts' inventory at them. It replaces what an earlier
# run made.
seed_crypto() {
  local python args=(--image "$LINUX_IMAGE")
  # bin/python3 on Linux and macOS, python.exe on Windows
  python=$(ls "$HOME_DIR"/python/*/bin/python3 \
    "$HOME_DIR"/python/*/python.exe 2>/dev/null | head -1 || true)
  if [ -z "$python" ]; then
    echo "No Python in the lab home $HOME_DIR" >&2; exit 4
  fi
  for line in "${APPLIANCES[@]}"; do
    read -r name _ soma _ <<<"$line"
    args+=(--datapower "$name=$soma")
  done
  for line in "${LINUX_HOSTS[@]}"; do
    read -r name _ <<<"$line"
    args+=(--linux "$name=$(container "$name")")
  done
  "$python" "$SCRIPTS/seed_crypto.py" "${args[@]}"
  for line in "${LINUX_HOSTS[@]}"; do
    read -r name _ tls <<<"$line"
    local sources=/etc/ssl/lab
    # linux2 has a directory that the user of MAST cannot read
    if [ "$name" = linux2 ]; then sources+=$'\n/etc/ssl/lab-locked'; fi
    lab_mast targets update -n "$name" -s "cert_sources=$sources" \
      -s "tls_endpoints=$tls $name.lab.test" >/dev/null
  done
}

poll_lab() {
  if ! lab_mast monitoring list | grep -qE '^lab[[:space:]]'; then
    lab_mast monitoring set -f lab -e 5 -c lab-read
  fi
}

create_appliance() {
  local name=$1 image=$2 soma=$3 web=$4 ssh=$5 cname
  cname=$(container "$name")
  if podman container exists "$cname"; then return; fi
  require_license
  podman create --name "$cname" \
    --env DATAPOWER_ACCEPT_LICENSE=true --env DATAPOWER_LOG_LEVEL=3 \
    --publish "127.0.0.1:$soma:5550" --publish "127.0.0.1:$web:9090" \
    --publish "127.0.0.1:$ssh:2222" "$image" >/dev/null
  local tmp
  tmp=$(mktemp -d)
  printf '%s' "$STARTUP_CONFIG" > "$tmp/auto-startup.cfg"
  podman cp "$tmp/auto-startup.cfg" \
    "$cname:/opt/ibm/datapower/drouter/config/auto-startup.cfg"
  rm -rf "$tmp"
}

wait_for() {
  local name=$1 soma=$2
  printf 'Waiting for %s' "$name"
  for _ in $(seq 150); do
    if curl -sk -o /dev/null "https://127.0.0.1:$soma/service/mgmt/current"; then
      echo " ready"; return
    fi
    printf '.'; sleep 2
  done
  echo; echo "$name did not answer; see: podman logs $(container "$name")" >&2
  exit 1
}

appliances_up() {
  require_license
  for line in "${APPLIANCES[@]}"; do
    read -r name image soma web ssh <<<"$line"
    create_appliance "$name" "$image" "$soma" "$web" "$ssh"
    podman start "$(container "$name")" >/dev/null
  done
  for line in "${APPLIANCES[@]}"; do
    read -r name image soma web ssh <<<"$line"
    wait_for "$name" "$soma"
  done
}

daemon() { (cd "$HOME_DIR" && "$MAST" daemon "$@"); }

case "$COMMAND" in
  build)
    require_license
    require_lab_home
    if [ ! -f "$MAST" ]; then
      (cd "$REPO" && uv run --locked python mast-setup --development-mode \
        --home "$HOME_DIR")
      mkdir -p "$HOME_DIR/etc/local"
      printf '[server]\nport = %s\nsecure = false\n' "$WEB_PORT" \
        > "$HOME_DIR/etc/local/server.conf"
    fi
    # Each step below is skipped when an earlier build did it
    if [ ! -f "$HOME_DIR/etc/local/tokens/$LAB_USER.token" ]; then
      "$MAST" users add-first-admin -u "$LAB_USER" --service
      lab_mast groups add-member -n datapower-operator -u "$LAB_USER"
    fi
    appliances_up
    for line in "${APPLIANCES[@]}"; do
      read -r name image soma web ssh <<<"$line"
      if ! lab_mast targets show -n "$name" >/dev/null 2>&1; then
        lab_mast targets add -n "$name" -k datapower -A 127.0.0.1 \
          -s "soma_port=$soma" -s "web_port=$web" -s "ssh_port=$ssh" \
          --notes "lab: $image"
        # The containers have self-signed certificates: pin every
        # endpoint
        lab_mast targets pin -n "$name" --yes
      fi
    done
    if ! lab_mast fleets list | grep -qE '(^|[[:space:]|])lab([[:space:]|]|$)'
    then
      lab_mast fleets add -n lab -k datapower -m dp1 -m dp2
    fi
    # A credential that may change the appliances (the limited images
    # start with admin/admin)
    if ! lab_mast credentials show -n lab-admin >/dev/null 2>&1; then
      echo admin | lab_mast credentials add -n lab-admin -u admin \
        -p change -b lab --password-stdin -d "admin of the lab appliances"
    fi
    # A DataPower user that may only read, and a credential for it
    if ! lab_mast credentials show -n lab-read >/dev/null 2>&1; then
      lab_mast datapower add-group -a lab --credential lab-admin \
        -N readers -A '*/*/*?Access=r' -s
      lab_mast datapower add-user -a lab --credential lab-admin \
        -u reader -p 'LabReader-2026x' -g readers \
        --supress-force-password-change -s
      echo 'LabReader-2026x' | lab_mast credentials add -n lab-read \
        -u reader -p collect -b lab --password-stdin \
        -d "a DataPower user that may only read"
    fi
    lab_mast credentials test -n lab-read -a dp1
    poll_lab
    linux_up
    linux_register
    seed_crypto
    echo "Next: lab.sh up. Run MAST as $LAB_USER with: $MAST --as $LAB_USER ..."
    ;;
  up)
    appliances_up
    linux_up
    if [ "${#RECREATED[@]}" -gt 0 ]; then
      # Pin the new host keys, and give the new hosts their files
      linux_register
      seed_crypto
    fi
    daemon start
    echo "Web UI: http://127.0.0.1:$WEB_PORT"
    ;;
  linux)
    if [ ! -f "$MARKER" ] || [ ! -f "$MAST" ]; then
      echo "No lab home at $HOME_DIR: run lab.sh build first." >&2; exit 4
    fi
    linux_up
    linux_register
    if [ "${#RECREATED[@]}" -gt 0 ]; then
      # seed-crypto needs the appliances too, which may be stopped
      echo "Made ${RECREATED[*]} again: run lab.sh seed-crypto to seed them."
    fi
    ;;
  seed-crypto)
    if [ ! -f "$MARKER" ] || [ ! -f "$MAST" ]; then
      echo "No lab home at $HOME_DIR: run lab.sh build first." >&2; exit 4
    fi
    seed_crypto
    ;;
  down)
    daemon stop || true
    for line in "${APPLIANCES[@]}" "${LINUX_HOSTS[@]}"; do
      read -r name _ <<<"$line"
      podman stop "$(container "$name")" >/dev/null 2>&1 || true
    done
    ;;
  status)
    podman ps -a --filter name=mast-lab- \
      --format '{{.Names}}  {{.Status}}  {{.Ports}}'
    daemon status || true
    ;;
  destroy)
    require_lab_home
    daemon stop 2>/dev/null || true
    for line in "${APPLIANCES[@]}" "${LINUX_HOSTS[@]}"; do
      read -r name _ <<<"$line"
      podman rm -f "$(container "$name")" >/dev/null 2>&1 || true
    done
    rm -rf "$HOME_DIR"
    ;;
  *)
    sed -n '10,35p' "$0"; exit 2 ;;
esac
