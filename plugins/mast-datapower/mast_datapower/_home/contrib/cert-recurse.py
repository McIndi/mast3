import os
import sys
import json
from cryptography import x509
from lxml import etree
from mast.cli import Cli
from mast.cli import Params, Option
from mast.util import _s, _b
from datetime import datetime
from dateutil import tz
from collections import defaultdict
from mast.logging import make_logger
import mast_datapower.datapower as datapower

# The forms that these scripts printed before (with pyOpenSSL)
_SAN_PREFIX = {"DNSName": "DNS", "IPAddress": "IP Address",
               "RFC822Name": "email", "UniformResourceIdentifier": "URI"}


def _name(name):
    """A subject or an issuer as CN=x;O=y."""
    return ";".join("{}={}".format(a.rfc4514_attribute_name, a.value)
                    for a in name)


def _sans(cert):
    """The subject alternative names as DNS:a, IP Address:b."""
    try:
        found = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ""
    return ", ".join("{}:{}".format(
        _SAN_PREFIX.get(type(n).__name__, type(n).__name__), n.value)
        for n in found)


def _asn1_time(when):
    """A time in the ASN.1 form: 20260101000000Z."""
    return when.strftime("%Y%m%d%H%M%SZ")


def insert_newlines(string, every=64):
    return '\n'.join(string[i:i+every] for i in range(0, len(string), every))

def tree():
    return defaultdict(tree)

class Main(Params):
    appliances: list[str] = Option(
        default_factory=list, short="a",
        help='The hostname(s), ip address(es), environment name(s) or '
             'alias(es) of the appliances you would like to affect.')
    credentials: list[str] = Option(
        default_factory=list, short="c", secret=True,
        help='The credentials to use for authenticating to the '
             'appliances, in the form `username:password`. Give either '
             'one set to use for all appliances or one set for each '
             'appliance.')
    timeout: int = Option(
        120, short="t",
        help='The timeout in seconds to wait for a response from an '
             'appliance for any single request.')
    no_check_hostname: bool = Option(
        False, short="n",
        help='If specified SSL verification will be turned off when '
             'sending commands to the appliances.')
    domains: list[str] = Option(default_factory=list, short="d")
    out_file: str = Option("tmp/cert-audit.json", short="o")
    delay: float = Option(0.5, short="D")
    date_time_format: str = Option("%A, %B %d, %Y, %X")
    localtime: bool = Option(False, short="l")
    limit: int = Option(30, short="L")


def main(params: Main):
    appliances = params.appliances
    credentials = params.credentials
    timeout = params.timeout
    no_check_hostname = params.no_check_hostname
    domains = params.domains
    out_file = params.out_file
    delay = params.delay
    date_time_format = params.date_time_format
    localtime = params.localtime
    limit = params.limit
    logger = make_logger("cert-recurse")
    if out_file is None:
        logger.error("Must specify out file")
        sys.exit(2)
    if not os.path.exists(os.path.dirname(out_file)):
        os.makedirs(os.path.dirname(out_file))
    check_hostname = not no_check_hostname
    env = datapower.Environment(
        appliances,
        credentials,
        timeout,
        check_hostname=check_hostname)

    out = tree()
    for appliance in env.appliances:
        hostname = appliance.hostname
        print(hostname)
        logger.info("Checking appliance {}".format(appliance.hostname))
        _domains = domains
        if "all-domains" in domains:
            _domains = appliance.domains
        for domain in _domains:
            print(("\t{}".format(domain)))
            logger.info("In domain {}".format(domain))
            config = etree.fromstring(str(appliance.get_config(domain=domain)))
            certs = [x for x in config.xpath(".//CryptoCertificate")]

            # Filter out disabled objects because the results won't change,
            # but we will perform less network traffic
            certs = [x for x in certs if x.find("mAdminState").text == "enabled"]

            for cert in certs:
                logger.info("Exporting cert {}".format(cert))
                filename = cert.find("Filename").text
                name = cert.get("name")
                print(("\t\tCryptoCertificate: {}".format(name)))
                _filename = name

                appliance.CryptoExport(
                    domain=domain,
                    ObjectType="cert",
                    ObjectName=name,
                    OutputFilename=_filename)
                logger.info("Finished exporting cert {}".format(cert))
                try:
                    logger.info(
                        "Retrieving file {}".format(
                            "temporary:///{}".format(_filename)))
                    cert_file = appliance.getfile(
                        domain,
                        "temporary:///{}".format(_filename))
                    logger.info(
                        "Finished retrieving file {}".format(
                            "temporary:///{}".format(_filename)))
                    logger.info(
                        "Attempting to delete file {}".format(
                            "temporary:///{}".format(_filename)))
                    appliance.DeleteFile(
                        domain=domain,
                        File="temporary:///{}".format(_filename))
                    logger.info(
                        "Finished deleting file {}".format(
                            "temporary:///{}".format(_filename)))
                except Exception:
                    logger.exception("An unhandled exception has occurred")
                    cert_node = out[hostname][domain]["CryptoCertificate"] = {
                        "name": cert.get("name"),
                        "error": "COULD NOT EXPORT"
                    }
                    continue
                cert_export = etree.fromstring(_b(cert_file))
                _contents = insert_newlines(cert_export.find("certificate").text)
                certificate = \
                    "-----BEGIN CERTIFICATE-----\n" +\
                    _contents +\
                    "\n-----END CERTIFICATE-----\n"
                _cert = x509.load_pem_x509_certificate(_b(certificate))
                subject = "'{}'".format(_name(_cert.subject))
                issuer = "'{}'".format(_name(_cert.issuer))
                serial_number = _cert.serial_number
                sans = _sans(_cert)
                try:
                    signature_algorithm = _cert.signature_algorithm_oid._name
                except AttributeError:
                    signature_algorithm = ""
                local_tz = tz.tzlocal()
                utc_tz = tz.tzutc()
                notBefore_utc = _cert.not_valid_before_utc
                notBefore_local = notBefore_utc.astimezone(local_tz)

                notAfter_utc = _cert.not_valid_after_utc
                notAfter_local = notAfter_utc.astimezone(local_tz)
                if localtime:
                    notAfter = notAfter_local.strftime(date_time_format)
                    notBefore = notBefore_local.strftime(date_time_format)
                else:
                    notAfter = notAfter_utc.strftime(date_time_format)
                    notBefore = notBefore_utc.strftime(date_time_format)

                has_expired = notAfter_utc < datetime.now(utc_tz)
                if has_expired:
                    time_since_expiration = datetime.utcnow().replace(tzinfo=utc_tz) - notAfter_utc
                    time_since_expiration = time_since_expiration.days
                    time_until_expiration = 0
                else:
                    time_until_expiration = notAfter_utc - datetime.utcnow().replace(tzinfo=utc_tz)
                    time_until_expiration = time_until_expiration.days
                    time_since_expiration = 0

                if time_until_expiration <= limit:
                    cert_node = out[hostname][domain]["CryptoCertificate: {}".format(name)]
                    cert_node["serial_number"] = str(serial_number)
                    cert_node["subject"] = subject
                    cert_node["sans"] = sans
                    cert_node["signature_algorithm"] = _s(signature_algorithm)
                    cert_node["notBefore"] = notBefore
                    cert_node["notAfter"] = notAfter
                    cert_node["issuer"] = issuer
                    cert_node["has_expired"] = has_expired
                    cert_node["time_since_expiration"] = time_since_expiration
                    cert_node["time_until_expiration"] = time_until_expiration
                    recurse_config(config, cert, cert_node)
    with open(out_file, "w") as fp:
        json.dump(out, fp, indent=4)

def recurse_tree(tree):
    ret = {}
    for k, v in tree.items():
        if isinstance(v, defaultdict):
            ret.update(dict(v))
            recurse_tree(v)
        else:
            print(v)
    return ret

def recurse_config(config, cert, cert_node, level=1):
    klass = cert.tag
    name = cert.get("name")
    for match in config.xpath(".//*[local-name()='config']/*[.//*/@class='{}' and .//*/text()='{}']".format(klass, name)):
        print(("{}{}: {}".format("\t"*(2+level), match.tag, match.get("name"))))
        _node = cert_node["{}: {}".format(match.tag, match.get("name"))]
        recurse_config(config, match, _node, level=level+1)

if __name__ == "__main__":
    cli = Cli(main=main)
    try:
        cli.run()
    except SystemExit:
        pass
    except Exception:
        make_logger("error").exception("An unhandled exception has occurred")
        raise
