# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.services`

The services, power and packages of Linux hosts (LX5 and LX6 of
docs/design/mast-4.x-linux.md), on systemd or OpenRC, and apt, dnf or
apk, through the root helper. Stopping or disabling SSH is refused
(MAST would lose the host), and so is removing a package that MAST
needs on the host (openssh-server, sudo, the shell of the helper).
"""
from mast.cli import Option, say
from mast_linux import inventory, privileged
from mast_linux.actions import for_each_host
from mast_linux.commands import LinuxParams, cli

__all__ = ["list_services", "start_service", "stop_service",
           "restart_service", "enable_service", "disable_service", "reboot",
           "shutdown", "list_packages", "list_updates", "install_package",
           "remove_package", "update_package", "apply_updates"]

services = cli.section("services")
packages = cli.section("packages")

SERVICES = ("services",)
PACKAGES = ("packages", "services")
# A package manager can take minutes
PACKAGE_SECONDS = 1800


@services.command("list-services", effect="read", access="read", exclusive=False,
                  group="services")
def list_services(params: LinuxParams):
    """The services of each host: whether each starts at boot, and its
state now (running, stopped, failed). Needs the root helper."""
    def read(host, target, login):
        return [[s["name"], s["enabled"], s["state"]]
                for s in inventory.read_services(host, target)]
    return for_each_host(params, "Reading the services of", read,
                         ("service", "at boot", "state"))


class Service(LinuxParams):
    service: str = Option(complete="linux.service", short="s",
                          help="The name of the service (nginx, or "
                               "nginx.service).")


def _service_command(params, action, verb):
    name = params.service

    def act(host, target, login):
        privileged.call(host, target, "service", name, action,
                        timeout=300)
        return [name, action]
    return for_each_host(params, "{} {} on".format(verb, name), act,
                         ("service", "done"), change=True, refresh=SERVICES)


@services.command("start-service", effect="change", access="change", group="services")
def start_service(params: Service):
    """Start a service on each host."""
    return _service_command(params, "start", "Starting")


@services.command("stop-service", effect="change", access="change", group="services")
def stop_service(params: Service):
    """Stop a service on each host. SSH is refused."""
    return _service_command(params, "stop", "Stopping")


@services.command("restart-service", effect="change", access="change", group="services")
def restart_service(params: Service):
    """Restart a service on each host."""
    return _service_command(params, "restart", "Restarting")


@services.command("enable-service", effect="change", access="change", group="services")
def enable_service(params: Service):
    """Make a service start at boot on each host, and start it now."""
    return _service_command(params, "enable", "Enabling")


@services.command("disable-service", effect="change", access="change", group="services")
def disable_service(params: Service):
    """Keep a service from starting at boot on each host, and stop it now.
SSH is refused."""
    return _service_command(params, "disable", "Disabling")


def _power(params, action):
    def act(host, target, login):
        out = privileged.call(host, target, "power", action).strip()
        return [out]
    return for_each_host(params, "{} ".format(action.capitalize()), act,
                         ("done",), change=True)


@services.command("reboot", effect="change", access="change", group="power")
def reboot(params: LinuxParams):
    """Reboot each host, a few seconds after the command ends."""
    return _power(params, "reboot")


@services.command("shutdown", effect="change", access="change", group="power")
def shutdown(params: LinuxParams):
    """Power off each host, a few seconds after the command ends. MAST
cannot start it again."""
    return _power(params, "poweroff")


# Packages
# ========

@packages.command("list-packages", effect="read", access="read", exclusive=False,
                  group="packages")
def list_packages(params: LinuxParams):
    """The packages installed on each host: name, version, architecture
and source. Needs the root helper."""
    def read(host, target, login):
        return [[p["name"], p["version"], p["arch"], p["source"]]
                for p in inventory.read_packages(host, target)]
    return for_each_host(params, "Reading the packages of", read,
                         ("package", "version", "arch", "source"))


@packages.command("list-updates", effect="read", access="read", exclusive=False,
                  group="packages")
def list_updates(params: LinuxParams):
    """The updates that each host can install, and which are for security
where the package manager says so (dnf, and apt from a -security
repository). It refreshes the lists of packages of the host first."""
    def read(host, target, login):
        rows = []
        for line in privileged.call(host, target, "updates",
                                    timeout=PACKAGE_SECONDS).splitlines():
            parts = (line.split("\t") + ["", "", ""])[:3]
            if parts[0]:
                rows.append(parts)
        return rows or [["(none)", "", ""]]
    return for_each_host(params, "Reading the updates of", read,
                         ("package", "new version", "security"))


class Packages(LinuxParams):
    package: list[str] = Option(complete="linux.package",
        default_factory=list, short="p",
        help="A package, or package=version for an exact version (repeat "
             "it).")


def _packages(params):
    names = []
    for item in params.package:
        names.extend(n.strip() for n in item.split(",") if n.strip())
    if not names:
        raise ValueError("Give the packages (--package).")
    return names


def _package_command(params, action, verb):
    names = _packages(params)

    def act(host, target, login):
        out = privileged.call(host, target, "package", action, *names,
                              timeout=PACKAGE_SECONDS)
        tail = [line for line in out.splitlines() if line.strip()][-3:]
        return [" ".join(names), action, "\n".join(tail)]
    return for_each_host(params, "{} {} on".format(verb, " ".join(names)),
                         act, ("packages", "done", "output"), change=True,
                         refresh=PACKAGES)


@packages.command("install-package", effect="change", access="change", group="packages")
def install_package(params: Packages):
    """Install packages on each host (apt, dnf or apk), with no
prompt."""
    return _package_command(params, "install", "Installing")


@packages.command("remove-package", effect="change", access="change", group="packages")
def remove_package(params: Packages):
    """Remove packages from each host. A package that MAST needs on the
host (openssh-server, sudo, the shell of the helper) is refused."""
    return _package_command(params, "remove", "Removing")


@packages.command("update-package", effect="change", access="change", group="packages")
def update_package(params: Packages):
    """Update packages that are installed on each host, to their newest
version or to package=version."""
    return _package_command(params, "update", "Updating")


class ApplyUpdates(LinuxParams):
    security_only: bool = Option(
        False, help="Only the updates for security: dnf --security, or "
                    "unattended-upgrades on Debian and Ubuntu. Alpine has "
                    "none of its own.")


@packages.command("apply-updates", effect="change", access="change", group="packages")
def apply_updates(params: ApplyUpdates):
    """Install every update on each host (dnf upgrade, apt-get upgrade,
apk upgrade), with no prompt; it keeps the configuration files that an
administrator changed. Reboot afterwards if the kernel changed."""
    def act(host, target, login):
        out = privileged.call(host, target, "upgrade-all",
                              "y" if params.security_only else "n",
                              timeout=PACKAGE_SECONDS)
        tail = [line for line in out.splitlines() if line.strip()][-3:]
        return ["security" if params.security_only else "all",
                "\n".join(tail)]
    return for_each_host(params, "Updating", act, ("updates", "output"),
                         change=True, refresh=PACKAGES)
