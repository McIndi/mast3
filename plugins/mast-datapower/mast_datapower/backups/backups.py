# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
mast backups:

A set of tools for automating routine backup/checkpoint
related tasks associated with IBM DataPower appliances.
"""
import os
import zipfile
from typing import Literal
from lxml import etree
from mast import backups
from mast.cli import Cli, Option, say
from time import time, sleep
from mast.timestamp import Timestamp
from mast.logging import make_logger, logged
from mast_datapower.plugin_utils.params import (
    ApplianceParams, BACKUPS_DIR, OUT_DIR, UPLOAD, configured, timeout_option)
from mast_datapower.plugin_utils.results import (
    ActionResults, ListResults, Report, SeeDownload, StatusResults)


class TimeoutError(Exception):
    pass


from mast_datapower.provider import cli as _provider  # noqa: E402

cli = _provider.section("backups")


@logged("mast_datapower.backups")
def _verify_zip(path):
    """Whether the file at `path` is a zip file whose members all read
    back with the right CRC. A damaged file can make zipfile raise
    almost anything (zlib.error, NotImplementedError for a version or a
    method that the damage made up, OSError for a bad offset): each of
    them means that the backup is corrupt."""
    try:
        with zipfile.ZipFile(path, "r") as archive:
            # testzip gives the name of the first bad member, or None
            return archive.testzip() is None
    except Exception:
        return False


@logged("mast_datapower.backups")
def _create_dir(base_dir, hostname, timestamp):
    directory = os.path.join(base_dir, hostname, timestamp)
    os.makedirs(directory)
    return directory


# ~#~#~#~#~#~#~#
# backups/checkpoints
# ===================
#
# These functions are meant to work with the backups and checkpoints of
# the specified appliances
#
# current commands
# ----------------
# normal-backup - Performs a normal backup of the specified domains on
#                 the specified appliances
# secure-backup - Performs a secure backup of the specified appliances
# verify-secure-backup - Verifies a secure backup based on the checksums of
#                        the files in backupmanifest.xml
# set-checkpoint - Sets a checkpoint in the given domain on the
#                  given appliances


def domains_in_backup(path, source_type="ZIP"):
    """The domains that the normal backup at `path` has, in its order:
    those of `<domains>` of its export.xml (in the zip, or the file
    itself for XML). Raises ValueError if it has no list of them."""
    try:
        if source_type == "ZIP":
            with zipfile.ZipFile(path) as archive:
                text = archive.read("export.xml")
        else:
            with open(path, "rb") as fin:
                text = fin.read()
        tree = etree.fromstring(text, etree.XMLParser(
            resolve_entities=False, no_network=True, huge_tree=True))
    except (OSError, KeyError, zipfile.BadZipFile, etree.XMLSyntaxError) \
            as exc:
        raise ValueError("Cannot read the domains of the backup {}: "
                         "{}".format(path, exc)) from exc
    found = [node.get("name") for node in tree.xpath(
        "/*[local-name()='datapower-configuration']"
        "/*[local-name()='domains']/*[local-name()='domain']")
        if node.get("name")]
    if not found:
        raise ValueError("The backup {} lists no domain: name the "
                         "domains to restore".format(path))
    return found


def _new_file(directory, stem, suffix, data):
    """Write `data` to a file of `directory` that no other has: `stem`
    and `suffix`, with -2, -3... before `suffix` if that one is taken
    (two restores in the same second have the same folder). Return its
    path."""
    number = 1
    while True:
        path = os.path.join(directory, stem + (
            "-{}".format(number) if number > 1 else "") + suffix)
        try:
            with open(path, "xb") as fout:
                fout.write(data)
            return path
        except FileExistsError:
            number += 1


def _restored_domains(path, source_type, wanted):
    """The domains to restore: `wanted`, with all-domains as every domain
    of the backup, each once."""
    domains = []
    for name in wanted:
        more = domains_in_backup(path, source_type) \
            if name == "all-domains" else [name]
        domains.extend(d for d in more if d not in domains)
    if not domains:
        raise ValueError("Name a domain to restore, or all-domains")
    return domains


class RestoreNormalBackup(ApplianceParams):
    file_in: str = Option(
        short="f", widget=UPLOAD,
        help="The backup file which will be restored. This must be in "
             "the format specified in source_type")
    Domain: list[str] = Option(
        ..., complete="datapower.domain", short="D", widget=configured("Domain"),
        help="The domains of the backup to restore, all in one request "
             "(all-domains restores every domain that the backup has)", single_line=True)
    source_type: Literal["ZIP", "XML"] = Option(
        "ZIP", short="s", help="The type of backup.")
    overwrite_files: bool = Option(
        True,
        help="Whether to overwrite the files of the appliance with those "
             "of the backup (yes by default: --no-overwrite-files keeps "
             "them)")
    overwrite_objects: bool = Option(
        True,
        help="Whether to overwrite the objects of the appliance with those "
             "of the backup (yes by default: --no-overwrite-objects keeps "
             "them)")
    rewrite_local_ip: bool = Option(
        True,
        help="Whether to rewrite the local IP addresses of the backup to "
             "those of this appliance (yes by default: "
             "--no-rewrite-local-ip keeps them)")
    deployment_policy: str | None = Option(
        None, short="d",
        help="The deployment policy to apply when restoring the backup")
    import_domain: bool = Option(
        True, help="Whether to make the domain if the appliance does not "
                   "have it (yes by default: --no-import-domain does not)")
    reset_domain: bool = Option(
        False, short="r", help="Whether to reset the domain")
    dry_run: bool = Option(
        False, help="Whether this should be a dry-run")
    out_dir: str = Option(
        "tmp", short="o", widget=OUT_DIR,
        help="The directory (local) where you would want all of the "
             "files generated by the restore to be placed")


@logged("mast_datapower.backups")
@cli.command('restore-normal-backup', effect="change", access="change", group='backups')
def restore_normal_backup(params: RestoreNormalBackup):
    """Restores a normal backup to the specified appliances and Domains."""
    logger = make_logger("mast.backups")
    t = Timestamp()
    env = params.environment()
    logger.info(
        "Attempting to restore normal backup on {} in {} domains".format(
            str(env.appliances), params.Domain))

    domains = _restored_domains(params.file_in, params.source_type,
                                params.Domain)
    say("Restoring the domains {}".format(", ".join(domains)))
    if "default" in domains:
        say("This restores the default domain too: its users, network and "
            "system settings.")
    kwargs = {
        "file_in": params.file_in,
        "source_type": params.source_type,
        "domain": domains,
        "overwrite_files": params.overwrite_files,
        "overwrite_objects": params.overwrite_objects,
        "rewrite_local_ip": params.rewrite_local_ip,
        "deployment_policy": params.deployment_policy,
        "import_domain": params.import_domain,
        "reset_domain": params.reset_domain,
        "dry_run": params.dry_run}

    resp = env.perform_action("restore_normal_backup", **kwargs)
    logger.debug("Responses received {}".format(str(resp)))

    out_dir = os.path.join(
        params.out_dir, "restore_normal_backup", t.timestamp)
    # Two restores in the same second write to the same folder
    os.makedirs(out_dir, exist_ok=True)

    # The domains in the name of the file, as normal-backup names them
    named = "_".join(domains)
    if len(named) > 100:
        named = "{}-domains".format(len(domains))
    for host, r in list(resp.items()):
        filename = _new_file(out_dir, "{}-{}-{}-results".format(
            t.timestamp, host, named), ".xml", r.pretty)
        say("Wrote the results for {} to {}".format(host, filename))
    return SeeDownload(resp, env)


class NormalBackup(ApplianceParams):
    Domain: list[str] = Option(complete="datapower.domain",
        default_factory=list, short="D", widget=configured("Domain"),
        help="The domains to backup (all-domains will backup all "
             "domains).", single_line=True)
    comment: str = Option(
        "", short="C", help="The comment to add to the backup")
    out_dir: str = Option(
        BACKUPS_DIR, short="o", widget=OUT_DIR,
        help="The directory (local) where you would like to store the "
             "backup")
    individual: bool = Option(
        False, short="i",
        help="If specified, backup each domain to its own file instead "
             "of all the domains to one file")
    stop_on_failure: bool = Option(
        False, short="s",
        help="Stop at the first appliance whose backup fails. By default "
             "the others are backed up all the same, one after the other, "
             "and the job is partial.")


@logged("mast_datapower.backups")
@cli.command('normal-backup', effect="read", access="sensitive", group='backups')
def get_normal_backup(params: NormalBackup):
    """Performs a normal backup of the specified domain."""
    logger = make_logger("mast.backups")
    t = Timestamp()
    env = params.environment()

    if not params.Domain:
        raise ValueError("Must provide one or more domains including 'all-domains'")

    # Fixes duplicate domains issue
    domains = list(set(params.Domain))

    # Each batch is (the domains for one backup file, their name in
    # the name of the file)
    if params.individual:
        batches = [(domain, domain) for domain in domains]
    else:
        batches = [(domains, "_".join(domains))]

    results, failed = {}, set()
    for batch, name in batches:
        logger.info(
            "Attempting to retrieve normal backup from "
            "{} in {} domain".format(str(env.appliances), batch))
        kwargs = {'domains': batch, 'comment': params.comment}
        # One appliance after the other (a backup can make a low-disk
        # appliance reload); one that fails does not leave the others
        # without a backup, unless stop_on_failure
        failures = None if params.stop_on_failure else {}
        _results = env.perform_async_action(
            'get_normal_backup', failures=failures, **kwargs)
        for hostname, exc in (failures or {}).items():
            key = hostname + "-" + name + "-normalBackup"
            problem = " ".join(str(exc).split())[:200]
            results[key] = "Failed: {}: {}".format(type(exc).__name__,
                                                   problem)
            failed.add(key)
            say("The backup of {} failed: {}. The others went on.".format(
                hostname, problem))
            logger.error("The backup of {} failed: {!r}".format(
                hostname, exc))
        logger.debug("backups retrieved, check file for contents")

        for hostname, backup in list(_results.items()):
            directory = os.path.join(
                params.out_dir,
                hostname,
                "NormalBackup",
                t.timestamp)
            os.makedirs(directory, exist_ok=True)
            filename = os.path.join(
                directory,
                '%s-%s-%s.zip' % (
                    t.timestamp,
                    hostname,
                    name))

            logger.debug(
                "Writing backup for {} to {}".format(
                    hostname, filename))
            with open(filename, 'wb') as fout:
                fout.write(backup)

            key = hostname + "-" + name + "-normalBackup"
            if _verify_zip(filename):
                logger.info(
                    "backup for {} in {} domain verified".format(
                        hostname, str(batch)))
                results[key] = "Verified"
                # The page of the appliance lists it, with Restore,
                # which restores the domains that it has
                taken = [batch] if isinstance(batch, str) else list(batch)
                backups.record(
                    hostname, filename, "datapower.normal-backup",
                    label="domains " + ", ".join(taken),
                    values={"Domain": ["all-domains"]
                            if "all-domains" in taken else taken})
            else:
                logger.info(
                    "backup for {} in {} domain corrupt".format(
                        hostname, str(batch)))
                results[key] = "Corrupt"
                failed.add(key)

    return StatusResults(results, env, failed=failed)


class SecureBackup(ApplianceParams):
    timeout: int = timeout_option(1200)
    out_dir: str = Option(
        BACKUPS_DIR, short="o", widget=OUT_DIR,
        help="The directory (local) to store the backup")
    CryptoCertificate: str = Option(
        "", short="C", widget=configured("CryptoCertificate"),
        help="The CryptoCertificate object to use to encrypt the backup")
    destination: str = Option(
        'local:/raid0', short="d",
        help="The base location (on the appliance) to store the backup")
    include_iscsi: bool = Option(
        False, short="i", help="Whether to include the iscsi filesystem")
    include_raid: bool = Option(
        False, short="I", help="Whether to include the RAID filesystem")
    remove: bool = Option(
        False, short="r",
        help="If specified the backup will be removed from the "
             "DataPower after it is retrieved and verified")
    quiesce_before: bool = Option(
        False, short="q",
        help="If specified, the appliance will be quiesced before "
             "performing the secure backup")
    unquiesce_after: bool = Option(
        False, short="u",
        help="If specified, the appliance will be unquiesced after "
             "performing the secure backup")
    quiesce_timeout: int = Option(
        60, short="Q",
        help="The timeout to wait before the appliance attempts to "
             "quiesce")


@logged("mast_datapower.backups")
@cli.command('secure-backup', effect="change", access="change", group='backups')
def get_secure_backup(params: SecureBackup):
    """Performs a secure backup of the specified domain."""
    logger = make_logger("mast.backups")
    env = params.environment()
    report = Report(env)

    if params.quiesce_before:
        resp = {}
        for appliance in env.each():
            logger.info(
                "Quiescing {} in preparation of Secure Backup".format(
                    appliance.hostname))
            resp[appliance.hostname] = appliance.QuiesceDP(
                timeout=params.quiesce_timeout)
            logger.debug(
                "Response received {}".format(resp[appliance.hostname]))
        report.add(ActionResults(resp, suffix="Quiesce_appliance"))
        sleep(params.quiesce_timeout)

    t = Timestamp()
    destination = '%s/%s' % (params.destination.rstrip("/"), t.timestamp)

    kwargs = {'Dir': destination, 'domain': 'default'}

    logger.info(
        "Creating directory {} on {} to store Secure Backup".format(
            destination, str(env.appliances)))
    resp = env.perform_async_action('CreateDir', **kwargs)
    logger.debug("Responses received {}".format(str(resp)))
    report.add(ActionResults(resp, suffix="CreateDir"))

    kwargs = {
        'cert': params.CryptoCertificate,
        'destination': destination,
        'include-iscsi': 'on' if params.include_iscsi else 'off',
        'include-raid': 'on' if params.include_raid else 'off'}
    logger.info(
        "Attempting to perform a Secure Backup on {}".format(
            str(env.appliances)))
    resp = env.perform_async_action('SecureBackup', **kwargs)
    logger.debug("Responses received: {}".format(str(resp)))
    report.add(ActionResults(resp, suffix="SecureBackup"))

    results = {}
    remove_results = {}
    for appliance in env.each():
        directory = os.path.join(
            params.out_dir,
            appliance.hostname,
            "SecureBackup",
            t.timestamp)

        start = time()
        while not appliance.file_exists(
                '{}/backupmanifest.xml'.format(
                    destination),
                'default'):
                sleep(5)
                if time() - start > params.timeout:
                    raise TimeoutError

        logger.info(
            "Attempting to retrieve Secure Backup from {}".format(
                appliance.hostname))
        appliance.copy_directory(
            destination,
            directory)

        _directory = os.path.join(
            directory, destination.replace(":", "").replace("///", "/"))

        try:
            logger.info(
                "Attempting to verify Secure Backup for {}".format(
                    appliance.hostname))
            if appliance.verify_local_backup(_directory):
                logger.info(
                    "Secure Backup integrity verified for {}".format(
                        appliance.hostname))
                results[appliance.hostname] = "Succeeded"
                if params.remove:
                    logger.info(
                        "Attempting to remove Secure Backup from appliance "
                        "{}".format(
                            appliance.hostname))
                    _resp = appliance.RemoveDir(
                        Dir=destination, domain='default')
                    logger.debug("Response received: {}".format(_resp))
                    remove_results[appliance.hostname] = _resp
            else:
                logger.warning(
                    "Secure Backup for {} Corrupt!".format(
                        appliance.hostname))
                results[appliance.hostname] = "Failed"
                appliance.log_error(
                    'Verification of backup in %s failed' % (_directory))
        except Exception:
            results[appliance.hostname] = "Failed"
            logger.exception(
                "An unhandled exception occurred during execution.")
        say('\t', appliance.hostname, " - ", results[appliance.hostname])
    report.add(
        StatusResults(results, suffix="verify-SecureBackup"), show=False)
    if remove_results:
        report.add(ActionResults(remove_results, suffix="RemoveDir"))

    if params.unquiesce_after:
        resp = {}
        for appliance in env.each():
            logger.info(
                "Attempting to unquiesce {}".format(
                    str(appliance.hostname)))
            resp[appliance.hostname] = appliance.UnquiesceDP()
            logger.debug(
                "Response received: {}".format(
                    resp[appliance.hostname]))
        report.add(ActionResults(resp, suffix="Unquiesce_appliance"))

    return report


class RestoreSecureBackup(ApplianceParams):
    timeout: int = timeout_option(1200)
    CryptoCertificate: str = Option(
        "", short="C", widget=configured("CryptoCertificate"),
        help="The CryptoCertificate object with which the secure "
             "backup was encrypted")
    location: str = Option(
        "", short="l",
        help="The location on the appliances where the SecureBackup "
             "resides (This means that you will have to upload the "
             "secure backup if you got it from MAST, external to the "
             "appliance)")
    validate_only: bool = Option(
        False, short="v",
        help="If specified then the appliances will only attempt to "
             "validate the backup instead of actually restoring it")


@logged("mast_datapower.backups")
@cli.command('restore-secure-backup', effect="change", access="change", group='backups')
def restore_secure_backup(params: RestoreSecureBackup):
    """Restores a secure backup to the specified appliances."""
    logger = make_logger("mast.backups")
    env = params.environment()
    logger.info(
        "Attempting to restore Secure Backup on {}".format(
            str(env.appliances)))

    kwargs = {"cred": params.CryptoCertificate,
              "source": params.location,
              "validate": "on" if params.validate_only else "off"}
    resp = env.perform_action("SecureRestore", **kwargs)
    logger.debug("Responses received: {}".format(str(resp)))
    return ActionResults(resp, env)


class ListCheckpoints(ApplianceParams):
    Domain: str = Option(
        ..., complete="datapower.domain", short="D", widget=configured("Domain"),
        help="The domain to list the checkpoints for", single_line=True)


@logged("mast_datapower.backups")
@cli.command('list-checkpoints', effect="read", access="read", group='checkpoints',
             exclusive=False)
def list_checkpoints(params: ListCheckpoints):
    """Lists the checkpoints which are currently in the
    specified domain"""
    logger = make_logger("mast.backups")
    env = params.environment()
    logger.info(
        "Attempting to list checkpoints for {} in {} domain".format(
            str(env.appliances), params.Domain))

    resp = env.perform_action("get_existing_checkpoints", domain=params.Domain)
    logger.debug("Responses received: {}".format(str(resp)))

    checkpoints = {}
    for host, d in list(resp.items()):
        checkpoints[host] = [
            " ".join((key, "-".join(value["date"]), ":".join(value["time"])))
            for key, value in list(d.items())]
    return ListResults(
        checkpoints, env, title="Checkpoints", suffix=params.Domain)


class Checkpoint(ApplianceParams):
    """The parameters of a command that works on one checkpoint."""
    Domain: str = Option(
        ..., complete="datapower.domain", short="D", widget=configured("Domain"),
        help="The domain of the checkpoint", single_line=True)
    checkpoint_name: str = Option(
        "", short="C", help="The name of the checkpoint")


@logged("mast_datapower.backups")
@cli.command('remove-checkpoint', effect="change", access="change", group='checkpoints')
def remove_checkpoint(params: Checkpoint):
    """Deletes a checkpoint from the specified domain"""
    logger = make_logger("mast.backups")
    env = params.environment()
    logger.info(
        "Attempting to remove checkpoint {} from {} in {} domain".format(
            params.checkpoint_name,
            str(env.appliances),
            params.Domain))

    resp = env.perform_action(
        "RemoveCheckpoint",
        ChkName=params.checkpoint_name, domain=params.Domain)
    logger.debug("Responses received: {}".format(str(resp)))
    return ActionResults(resp, env)


@logged("mast_datapower.backups")
@cli.command('rollback-checkpoint', effect="change", access="change", group='checkpoints')
def rollback_checkpoint(params: Checkpoint):
    """Roll back the specified domain to the named checkpoint."""
    logger = make_logger("mast.backups")
    env = params.environment()
    logger.info(
        "Attempting to rollback checkpoint {} on {} in {} domain".format(
            params.checkpoint_name,
            str(env.appliances),
            params.Domain))

    resp = env.perform_action(
        "RollbackCheckpoint",
        ChkName=params.checkpoint_name, domain=params.Domain)
    logger.debug("Responses received: {}".format(str(resp)))
    return ActionResults(resp, env)


class SetCheckpoint(ApplianceParams):
    Domain: list[str] = Option(complete="datapower.domain",
        default_factory=lambda: ['default'], short="D",
        widget=configured("Domain"),
        help="Domains to set checkpoints in. Use `all-domains` for "
             "every domain on the appliance. The default is the "
             "default domain.", single_line=True)
    comment: str = Option(
        '', short="C",
        help="The comment to use for the checkpoint (will also be used "
             "to build the checkpoint name)")
    remove_oldest: bool = Option(
        True,
        help="If specified, the oldest checkpoint will not be removed "
             "when the maximum number of checkpoints exist")


@logged("mast_datapower.backups")
@cli.command('set-checkpoint', effect="change", access="change", group='checkpoints')
def set_checkpoint(params: SetCheckpoint):
    """Sets a checkpoint in the given domains on the specified appliances"""
    logger = make_logger("mast.backups")
    env = params.environment()
    logger.info(
        "Attempting to set checkpoint on {} in {} domain(s)".format(
            str(env.appliances),
            str(params.Domain)))

    t = Timestamp()
    results = {}

    for appliance in env.each():
        say(appliance.hostname)
        _domains = params.Domain
        if "all-domains" in _domains:
            _domains = appliance.domains
        for domain in _domains:
            say("\t", domain)
            name = '{0}-{1}-{2}'.format(params.comment, domain, t.timestamp)
            logger.debug(
                "Attempting to set checkpoint {} on {} in {} domain".format(
                    name,
                    appliance,
                    domain))
            if params.remove_oldest:
                _max = appliance.max_checkpoints(domain)
                if len(appliance.get_existing_checkpoints(domain)) >= _max:
                    logger.info(
                        "Maximum number of checkpoints for domain "
                        "{} on {} reached. Removing oldest checkpoint.".format(
                            domain, appliance.hostname))
                    _resp = appliance.remove_oldest_checkpoint(domain)
                    logger.debug("Response received: {}".format(_resp))
            kwargs = {'domain': domain, 'ChkName': name}
            resp = appliance.SaveCheckpoint(**kwargs)
            logger.debug("Response received: {}".format(resp))
            say("\t\tSuccessful" if resp else "\t\tFailed")
            key = "{}-{}-set_checkpoint".format(appliance.hostname, domain)
            results[key] = "Succeeded" if resp else "Failed"

    report = Report(env)
    report.add(StatusResults(results), show=False)
    return report
#
# ~#~#~#~#~#~#~#
