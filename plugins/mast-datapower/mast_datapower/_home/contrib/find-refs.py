import os
import sys
import json
from lxml import etree
from collections import defaultdict
from mast.logging import make_logger
import mast_datapower.datapower as datapower
from mast import __version__
from mast.cli import Cli
from mast.cli import Params, Option
from itertools import islice, cycle

def splice(right, left):
    return islice(
        list(zip(
            cycle(right),
            cycle(left),
        )),
        0,
        max(
            len(right),
            len(left),
        )
    )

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
    object_classes: list[str] = Option(default_factory=list, short="O")
    object_names: list[str] = Option(default_factory=list)


def main(params: Main):
    appliances = params.appliances
    credentials = params.credentials
    timeout = params.timeout
    no_check_hostname = params.no_check_hostname
    domains = params.domains
    out_file = params.out_file
    object_classes = params.object_classes
    object_names = params.object_names
    logger = make_logger("find_refs")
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
            for object_class, object_name in splice(object_classes, object_names):
                obj = config.xpath(".//{}[@name='{}']".format(object_class, object_name))
                if not obj:
                    print(("\t\t{}: {} Not Found".format(object_class, object_name)))
                    continue
                print(("\t\t{}: {}".format(object_class, object_name)))
                node = out[hostname][domain]["{}: {}".format(object_class, object_name)]
                recurse_config(config, object_class, object_name, node)
    with open(out_file, "wb") as fp:
        json.dump(out, fp, indent=4)

def recurse_config(config, object_class, object_name, node, level=1):
    for match in config.xpath(".//*[local-name()='config']/*[.//*/@class='{}' and .//*/text()='{}']".format(object_class, object_name)):
        print(("{}{}: {}".format("\t"*(2+level), match.tag, match.get("name"))))
        klass, name = match.tag, match.get("name")
        _node = node["{}: {}".format(klass, name)]
        recurse_config(config, klass, name, _node, level=level+1)

if __name__ == "__main__":
    cli = Cli(main=main)
    try:
        cli.run()
    except SystemExit:
        pass
    except Exception:
        make_logger("error").exception("An unhandled exception has occurred")
        raise
