[Back to index](./index.html)
<h1>MAST for IBM DataPower Version {0}</h1>
<h2>Road Map</h2>

[TOC]

# Introduction

In this document we keep track of where MAST is heading: the next
steps, in order, and the known issues of this version. We give no
dates. Each step lists what it depends on, and the order can change
when we learn more. Please check back for updates, and tell us what
you need on the
[issue tracker](https://github.com/McIndi/mast3/issues).

# Direction

MAST does work that must be done the same way every time, on many
systems at once, with an audit trail of who did what and how it went.
IBM DataPower is the first kind of system that MAST manages, and it
will stay the one that we know best.

MAST 4.0 is a core and plugins, installable with `pip` or with the
self-contained installers, and a shared service for a team: users,
permissions, and appliance credentials that MAST stores. The next steps
fit MAST into the systems that an organization already has: its
identity provider, its secrets store and its audit tools. They also
open MAST to plugins written by others.

# Next Steps

1. **MAST 4.0.0**
    * A second release candidate (4.0.0-rc2) with the fixes from the
    review of the first.
    * A third (4.0.0-rc3) with status monitoring.
    * Status monitoring for every kind of target, in core: Linux hosts
    and DataPower appliances, and the kinds of other plugins. Each
    fleet is polled as often as you set in the web GUI (every minute in
    production and every 5 in development, or the other way around),
    with thresholds of its own. The history is kept and charted for up
    to 400 days, and the history that DataPower kept before comes with
    it.
    * A fourth (4.0.0-rc4): you see only the targets and fleets that
    you are allowed to see, and their status, on the web GUI, the
    command line and the API, which are documented. The page of each
    target and fleet says which permission gives each thing that one
    can do with it, and which groups grant it today; Run a command
    offers only what you may run.
    * Commands whose result is a download report a failure in their exit
    status.
2. **An audit trail of the service, and tools to write a plugin**
(4.1; needs step 1)
    * MAST records logins, failed logins, locks and unlocks, API
    tokens, and the changes to users, groups and permissions, next to
    the jobs and the uses of stored credentials that it records today.
    * One export of all of these events, from the command line and the
    API, as JSON Lines or CSV, for your audit and SIEM tools.
    * The events as they happen, to syslog (RFC 5424, over UDP, TCP or
    TLS) and to webhooks (HTTPS, signed, retried when the receiver
    cannot be reached).
    * A group `auditor` that reads, exports and checks the audit trail
    without being an admin.
    * Tools to write a plugin: `mast plugins new` makes one that passes
    its tests at once, `mast plugins check` checks one as its CI would,
    `mast.testing` is a test harness, and a list of the modules of core
    that a plugin may use. Plugin API 1 stays for all of 4.x: a plugin
    made for 4.0 loads on every 4.x release.
3. **Single sign-on with OpenID Connect** (needs step 2)
    * Log in to the web GUI with your identity provider (for example
    Microsoft Entra ID, Okta or Keycloak). The groups of the provider
    map to the groups of MAST, and so to their permissions.
    * A local admin can still log in when the provider cannot be
    reached.
    * Each login through the provider is in the audit trail.
    * You see only the targets and fleets that you are allowed to see,
    in every list, and the targets that you may work on are always
    among them.
4. **Alerts on the health of your targets** (needs step 2)
    * When a target turns to warning, critical or unreachable, or
    back, MAST sends an alert through the syslog and the webhooks of the
    audit trail, with what changed and its value.
    * Each fleet says which changes send an alert, and how long a
    change must last first, so that one slow poll does not alert.
5. **Later**, in an order that we decide from what you ask for:
    * The keys of the credential store in HashiCorp Vault (a `vault`
    key provider), then appliance credentials kept in Vault and read
    just before a command runs.
    * Sharing a fleet or a target with a group in one step: to view it,
    to operate it, or to manage it.
    * Single sign-on with SAML 2.0, for identity providers that speak
    only SAML.
    * An MCP server, so that an assistant can use MAST. It starts local
    and read-only. Appliance credentials stay in MAST and are never
    given to the assistant.

# MAST 5.0: A New Plugin Framework

MAST 5.0 will have a new plugin framework, designed from what we learn
with Plugin API 1 in 4.x: from the plugins of MAST, from the preview of
the tools to write a plugin, and from you.

We want to hear how you would like it designed before we write it:

* What do you want to manage with MAST, besides IBM DataPower?
* What was hard when you wrote or changed a plugin, and what was
missing?
* How should a plugin declare its commands, its kinds of target, its
pages and its data?
* How should plugins be tested, packaged, shared and upgraded?

Tell us on the
[issue tracker](https://github.com/McIndi/mast3/issues). We will
publish the design for comments before 5.0, and 4.x keeps Plugin API 1
until then, so you will have notice and time to move your plugins.

# Under Consideration

* Plugins for systems other than IBM DataPower.
* Reading the keys on a Linux host (only their public part leaves the
host), which needs `sudo`.

# Known Issues

* Commands whose result is a download or a table of their own
(`fetch-logs`, `check-connectivity` and others) do not report a failure
in their exit status yet.
* Five wrong passwords lock a user for 15 minutes, and anyone who can
reach the login page can type them, for an admin too. An admin unlocks
them (`mast users unlock`, or Admin -> Users). Keep the web GUI where
only the people who use it can reach it.

# History

* Version 1
    * A product that eases the common pains of administering IBM
    DataPower appliances, as a group.
    * A command line, a web GUI and a Python API for the same
    commands, with plugins for the web GUI.
    * Installers for Linux and Windows.
* Version 2
    * `mastd`: a daemon on Linux and a service on Windows, which hosts
    the web GUI and a cron-style scheduler.
    * The Anaconda Python distribution, one logging system for all of
    MAST, and contributed scripts in `contrib`.
    * Documentation made from the source code.
* Version 3.0
    * Python 3.
* Versions 3.13 and 3.14
    * An installer with its own Python from python-build-standalone,
    which replaces Anaconda.
    * Installers for Windows, Linux and macOS, built and published by
    GitHub Actions for each release.
    * SOMA spec files for current DataPower versions, and integration
    tests against a DataPower container.
* Version 3.15.2 - Complete
    * The job queue: every command is a job with its progress, its
    result and its status, run by workers or by the command itself.
    * A new command line: each command declares its parameters with a
    model, and the command line, the web form and the help are made
    from it.
    * An installer built from locked versions with `./mast-setup`,
    with Python 3.15.2 and no need for internet access.
* Version 3.15.2.1 - Complete
    * A web GUI that defends itself: CSRF tokens, a strict Content
    Security Policy, HSTS, and a session key made on the first start.
    * `mastd` stops without losing jobs, and a reliable scheduler.
    * Python 3.13 and newer, a check of the dependencies for known
    vulnerabilities, and a software bill of materials with each release.
    * Tests of the installed product, and an Operator's Guide.
* Version 4.0 - Release candidate
    * A core (`mcindi-mast`) and plugins for DataPower and Linux, on
    PyPI and in the installers and images, with Plugin API 1.
    * One command, `mast`, and targets and fleets of any kind.
    * Users, permission sets and groups, and appliance credentials
    stored by MAST.
    * A crypto inventory and probe of any kind of target that has a
    collector.
    * `mast setup import-v3` brings a 3.x installation into 4.0.
    * The Business Source License 1.1.

# Conclusion

This document is living and breathing. Please check back to see where
we are heading.
