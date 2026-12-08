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

MAST 4.0 is a core and plugins, and a shared service for a team: users and
permissions, single sign-on, stored credentials, monitoring and an audit
trail. The [Release Notes](./releasenotes.html) list what it has. The next
steps tell you when a target needs you, and fit MAST into more of the
systems that an organization already has. They also open MAST to plugins
written by others.

# Next Steps

1. **MAST 4.0.0**
    * Release candidate 4 has every feature of 4.0.0. After it, we only
    fix what we and you find.
    * Commands whose result is a download report a failure in their exit
    status.
    * A test of the import with a copy of a real 3.x installation.
2. **Alerts on the health of your targets**
    * When a target turns to warning, critical or unreachable, or
    back, MAST sends an alert through the syslog and the webhooks of the
    audit trail, with what changed and its value.
    * Each fleet says which changes send an alert, and how long a
    change must last first, so that one slow poll does not alert.
3. **Later**, in an order that we decide from what you ask for:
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
with Plugin API 1 in 4.x: from the plugins of MAST, from the tools to
write a plugin, and from you.

We want to hear how you would like it designed before we write it:

* What do you want to manage with MAST, besides IBM DataPower and Linux?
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

* Plugins for systems other than IBM DataPower and Linux.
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
    * A core and plugins for DataPower and Linux, with Plugin API 1, one
    command (`mast`) and a new web UI.
    * Users, permissions, single sign-on, stored credentials and an audit
    trail.
    * Status monitoring and a crypto inventory of every kind of target.
    * The Business Source License 1.1.

# Conclusion

This document is living and breathing. Please check back to see where
we are heading.
