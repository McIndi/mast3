[Back to index](./index.html)
<h1>MAST Version {0}</h1>
<h2>Getting Started Guide</h2>

[TOC]

# Introduction

This guide covers the first setup steps for MAST and examples for the
installed plugins. The shared setup applies whether you manage IBM
DataPower appliances, Linux hosts, or both. Before starting, choose a
bundle in the [Installation Guide](./installation.html#the-bundles).


NOTE: Throughout this document we will refer to $MAST_HOME, please be advised
that this will refer to the directory into which MAST was installed

# First thing first

While there are a few different ways in which MAST can be secured, the most
obvious one and the most necessary one is to use https for the mast web ui.

The web GUI uses TLS by default, and a fresh install has no certificate.
Until it has one, the web GUI does not start, and it says what to do.
Either set `key` and `cert` in the `[server]` section of
`$MAST_HOME/etc/local/server.conf` to the files of your private key and
certificate, or make a self-signed certificate with the script that comes
with MAST. Run it in `$MAST_HOME`:

    :::bash
    ./mast-python contrib/gen-cert.py

On Windows, run `mast-python.bat contrib\gen-cert.py`. The script puts the
certificate in `etc/crypto/cert/mast.crt` and the private key in
`etc/crypto/private/mast.key`, where the default `server.conf` expects
them. Only the owner can read the key. The certificate names this
computer, `localhost`, `127.0.0.1` and `::1`; add other names with
`--altName`, once for each name. It does not replace a key that is there
unless you give `--force`. `./mast-python contrib/gen-cert.py -h` lists the
other options, such as the fields of the subject.

Browsers warn about a self-signed certificate until you trust it. For a
server that other people use, a certificate from your certificate
authority is better.


Every page of the web GUI needs a login, and so does the command line.
Add the first admin in `$MAST_HOME` (on Windows, `mast.bat users`); it
asks for a password. The first admin is in the group `admin`, whose role
`mast-admin` runs every command of every plugin. Log in on the command
line:

    :::bash
    ./mast users add-first-admin -u NAME
    ./mast login -u NAME

Then open the web GUI and log in. The Operator's Guide explains the
permission sets and groups, service accounts for cron jobs and
scripts, and the other `mast users` commands, and has a short tour of the
web UI. The Installation Guide lists the steps of a first run, from the
certificate to a stored credential.

# Your appliances and fleets

MAST keeps the targets that it knows in its database: the registry. A
DataPower appliance is a target of the kind `datapower`. Give each one
a name that is easy to type, and the address to connect to:

    :::bash
    ./mast targets add -n dev_dp_1 -k datapower -A 10.0.1.1
    ./mast targets add -n dev_dp_2 -k datapower -A 10.0.1.2
    ./mast targets add -n prod_dp_1 -k datapower -A 10.2.1.1
    ./mast targets add -n prod_dp_2 -k datapower -A 10.2.1.2 -s soma_port=5551

The settings of an appliance are the attributes of its kind
(`./mast plugins kinds` lists them), given as `-s NAME=VALUE`. A port
that is not set is the standard port of DataPower (SOMA 5550, WebGUI
9090, SSH 22). Another setting that is not set (the SOMA spec file and
so on) takes the default of `[global]` in
`$MAST_HOME/etc/default/appliances.conf`, which you can change in
`$MAST_HOME/etc/local/appliances.conf`.

A fleet is a named group of targets of one kind. A command that is
given the name of a fleet acts on all of its targets:

    :::bash
    ./mast fleets add -n dev -k datapower -m dev_dp_1 -m dev_dp_2
    ./mast fleets add -n prod -k datapower -p -m prod_dp_1 -m prod_dp_2
    ./mast fleets add -n all -k datapower -m dev_dp_1 -m dev_dp_2 -m prod_dp_1 -m prod_dp_2

`-p` marks a production fleet. `./mast targets list` and
`./mast fleets list` show what is there; `update`, `remove`,
`set-members` and `fleets remove` change it. An admin can do the same
in the web UI, under Admin → Targets.

Commands run only on registered targets: add an appliance before you
give its name to a command.

If you come from MAST 3.x, import your appliances and environments
instead of adding them: see [Upgrading from MAST
3.x](./installation.html#upgrading-from-mast-3x).

# Configuring the Server

Since the MAST Web GUI is a hosted web app, it is possible to configure
certain options related to the server. The available options are well
documented within the file `$MAST_HOME/etc/default/server.conf` but some
of the most important ones are under the [server] stanza. Here you can set
the listening host and port as well as the private key and public certificate
also in this stanza you can specify secure which is corresponds to whether or
not to use TLS. Please see the documentation in server.conf.

# Configuring Logging

There are a few options you can use to configure the logging of MAST. Please
see the documentation in logging.conf on what the various options mean.

# Basic Usage

NOTE: We will be using the appliances and fleets we defined above
in order to make the examples more concise.

NOTE: The commands use a stored credential, `dev-admin`, for a user
of the dev appliances that may make changes. Store it once; MAST asks
for the password, so it is not in the history of your shell or in the
list of processes, as it would be with `-c username:password`:

    :::bash
    $ ./mast credentials add -n dev-admin -u USER -p change -b dev

NOTE: If the XML management interface of an appliance has a
self-signed certificate, or one that is not in the trust store of your
system, pin it once before you run these commands. `targets pin` shows
the certificate and asks you to confirm it:

    :::bash
    $ ./mast targets pin -n dev_dp_1
    $ ./mast targets pin -n dev_dp_2

A stored credential is sent only to an appliance whose certificate is
trusted or pinned. `-n` (no check of the host name) does not work with
`--credential`.

This documentation is also in the web UI: **Docs**, in the top bar.

We will cover some basic usage of MAST here, but for more details see the
[CLI Reference](./CLIReference.html) and the [API Reference](./APIReference.html). We
will go over some common use-case scenarios and complete them using the CLI.
Here are the scenarios we will cover:

* Add a user to all appliances, and force them to change their password on login
* Add a domain to a group of appliances
* Import a configuration ZIP file into a group of appliances

## Adding a User

Our use case is this:

A new developer has joined our team, and we need to add a user to the dev
DataPower appliances and associate this user with the developer group

In order to list the users we currently have on the appliances, we can
issue the following command:

    :::bash
    $ ./mast datapower list-users -a dev --credential dev-admin
    dev_dp_1
    ========
        user_1
        user_2
        user_3

    dev_dp_2
    ========
        user_1
        user_2
        user_3
        user_4

    Common
    ======
        user_1
        user_2
        user_3

We can see here that there is one user which only exists on the dev_dp_2
appliance. This may or may not be purposeful (and I've just included it here
to demonstrate how we would see something like that). For our task, however,
this is irrelevant. We need to add the new user to the dev appliances. We can
do that with the following command:

    :::bash
    $ ./mast datapower add-user -a dev --credential dev-admin -u new_user -p pa55word -g developer -s

This will add a user to both dev appliances and associate them with the
developer group. We can then verify that it was added by listing the users
just as we did above:

    :::bash
    $ ./mast datapower list-users -a dev --credential dev-admin
    dev_dp_1
    ========
        user_1
        user_2
        user_3
        new_user

    dev_dp_2
    ========
        user_1
        user_2
        user_3
        user_4
        new_user

    Common
    ======
        user_1
        user_2
        user_3
        new_user

The "-s" flag to the add-users command told MAST to save the configuration
after the user was added, so we could stop here, but we should probably
ensure that our new user needs to change their password on the next login. We
can do that with the following command:

    :::bash
    $ ./mast datapower force-change-password -a dev --credential dev-admin -U new_user

Now when the new user goes to log onto the appliance, they will be forced to
change their password. That concludes our first use case, now we will look at
adding a domain to a group of appliances.

## Adding a Domain

Our use case is this:

We have a new application which is starting out in the dev environment. We
would like a new domain where our developers can work on the configurations
and services which will make up this application.

So probably the first thing we should do is look at which domains exist on
our development appliances. We can do that with the following command:

    :::bash
    $ ./mast datapower list-domains -a dev --credential dev-admin
    dev_dp_1
    ========
        default
        domain_1
        domain_2

    dev_dp_2
    ========
        default
        domain_1
        domain_2
        domain_3

    Common
    ======
        default
        domain_1
        domain_2

We can see again that dev_dp_2 has one domain that doesn't exists on dev_dp_1,
but that's not our concern right now. We need to add a domain named new_domain
to both boxes. We can do that with the following command:

    :::bash
    $ ./mast datapower add-domain -a dev --credential dev-admin -d new_domain -s

This will add our domain and the "-s" flag will cause MAST to save the
configuration. Now all that is left to do is to list all the domains again,
just to be sure that it was added.

    :::bash
    $ ./mast datapower list-domains -a dev --credential dev-admin
    dev_dp_1
    ========
        default
        domain_1
        domain_2
        new_domain

    dev_dp_2
    ========
        default
        domain_1
        domain_2
        domain_3
        new_domain

    Common
    ======
        default
        domain_1
        domain_2
        new_domain

As we can see our new domain is now on both boxes. Next we will look at how to
import a configuration ZIP file into our new domain.

## Importing Configuration

So, we have our new developer and we created a new application domain for their
new project. Now our new developer is so eager to begin that they have already
created their first new service in preparation of the new application. It is our
task to import the configuration into our dev environment. We can do that with
this command:

    :::bash
    $ ./mast datapower import -a dev --credential dev-admin -D new_domain -f ~/Downloads/export.zip

Now, there is a reason that this command does not persist the changes and that
is to give the interested parties a chance to "check-out" the results. Once
that's done, you can save the configuration with the following command:

    :::bash
    $ ./mast datapower save -a dev --credential dev-admin -D new_domain

That's it, simple really, but this is all in dev. There are a lot more
restrictions about making changes in our qa and prod environments.

# A Linux host

With the Linux plugin, a Linux host is a target too. Add it, compare and
pin its SSH host key. The first admin has every Linux command already; to
let someone else read the host, give their group the role `mast-viewer`
for the plugin (`mast groups grant -n GROUP -s mast-viewer --provider linux`):

    :::bash
    $ ./mast targets add -n web1 -k linux -A web1.example.com
    $ ./mast targets pin -n web1 -e ssh
    $ ./mast credentials add -n web-reader -u USER -p collect -b web1
    $ ./mast linux get-status -a web1 --credential web-reader

"Linux hosts" in the [Operator's Guide](./operations.html#linux-hosts)
explains SSH keys, and the root helper that the commands that change a
host need.

# Jobs

Each command that we ran above was recorded as a job, with its progress,
its result and its status. You can list the newest jobs, and look at one
of them, with mast jobs. The start of the id of a job is enough:

    :::bash
    $ ./mast jobs list
    $ ./mast jobs show -j 3f2a

A command exits with status 1 if it failed on any of the appliances, so a
script can check `$?`. Ctrl-C cancels the job of
a command at its next step.

With a worker running (`./mast worker`, or the one that mastd hosts), a
long command can be left to the worker. `--detach` prints the id of the
job and returns at once:

    :::bash
    $ ./mast datapower normal-backup -a dev --credential dev-admin -D all-domains --detach
    $ ./mast jobs follow -j 3f2a

To run commands from a pipeline or from another host, see [Pipelines and
the API](./operations.html#pipelines-and-the-api) (`mast remote run`).

The [Installation Guide](./installation.html) explains how to set up the
job queue, including how to use a PostgreSQL database.

# Conclusion

That concludes our getting started guide. Please contact [support@mcindi.com](mailto:support@mcindi.com)
if you have additional questions about getting started.
