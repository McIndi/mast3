# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Seed the lab's targets with crypto artifacts for the crypto inventory,
the probe and the posture: `lab.sh seed-crypto` runs it with the
Python of the lab home. Run it again to replace everything it made.

Each target gets a different mix of good and bad: a chain of the lab's
CA, certificates that expire soon or expired, weak keys (RSA 1024) and
SHA-1 signatures, legacy TLS profiles, keys that every user can read,
and on linux2 a certificate with an ML-DSA (post-quantum) key.

The certificates and keys are made with openssl in a throwaway
container of the lab's Linux image (Alpine, OpenSSL 3.5), because the
OpenSSL of a newer host refuses SHA-1 signatures. Nothing here is
secret: the keys are made for the lab and are replaced on each run.

    seed_crypto.py --image IMAGE --datapower NAME=SOMA_PORT ...
                   --linux NAME=CONTAINER ...

DataPower: the domain `lab-crypto` is made again on each appliance,
through SOMA with the appliances' admin/admin. Linux: the files are
written into /etc/ssl/lab (and /etc/ssl/lab-locked on linux2) with
podman exec, and NGINX serves the host's web certificate on 8443.
lab.sh then sets cert_sources and tls_endpoints on the hosts.
"""
import argparse
import base64
import datetime
import os
import re
import subprocess
import sys
import tempfile

DOMAIN = "lab-crypto"
DP_CREDENTIALS = "admin:admin"
MGMT = "http://www.datapower.com/schemas/management"
# A key with a legacy plaintext password on dp1 (the inventory must not
# keep it), and the password of the lab's password alias
PLAINTEXT_PASSWORD = "Lab-Plain-Key-Pass-1"
ALIAS_PASSWORD = "Lab-Alias-Pass-1"
LINUX_DIR = "/etc/ssl/lab"
LOCKED_DIR = "/etc/ssl/lab-locked"

EC256 = "ec -pkeyopt ec_paramgen_curve:P-256"
EC384 = "ec -pkeyopt ec_paramgen_curve:P-384"

# name, key, days from now that it starts and ends, CN, digest, signer
# (issuing: the lab's issuing CA; self: self-signed). The CAs are made
# first by GENERATE. The SHA-1 leaves are signed by the issuing CA: the
# posture leaves the signature of a self-signed certificate alone.
CERTIFICATES = [
    ("dp1-web", "rsa:2048", -1, 365, "dp1.lab.test", "sha256", "issuing"),
    ("dp1-soon", EC256, -340, 20, "soon.dp1.lab.test", "sha256", "issuing"),
    ("dp1-old", "rsa:2048", -400, -30, "old.dp1.lab.test", "sha256",
     "issuing"),
    ("dp1-weak", "rsa:1024", -100, 300, "legacy.dp1.lab.test", "sha1",
     "issuing"),
    ("dp2-web", EC256, -1, 90, "dp2.lab.test", "sha256", "issuing"),
    ("dp2-soon", "rsa:3072", -320, 45, "soon.dp2.lab.test", "sha256",
     "issuing"),
    ("dp2-partner-ca", "rsa:1024", -2000, 900, "Legacy Partner CA", "sha1",
     "self"),
    ("dp2-unused", "rsa:2048", -1, 365, "unused.dp2.lab.test", "sha256",
     "issuing"),
    ("linux1-web", "rsa:2048", -1, 365, "linux1.lab.test", "sha256",
     "issuing"),
    ("linux1-soon", EC256, -355, 10, "soon.linux1.lab.test", "sha256",
     "issuing"),
    ("linux1-old", "rsa:2048", -400, -5, "old.linux1.lab.test", "sha256",
     "issuing"),
    ("linux1-weak", "rsa:1024", -100, 300, "weak.linux1.lab.test", "sha1",
     "issuing"),
    ("linux2-web", EC384, -1, 180, "linux2.lab.test", "sha384", "issuing"),
    ("linux2-pqc", "ML-DSA-65", -1, 365, "pqc.linux2.lab.test", "", "self"),
    ("linux2-legacy", "rsa:1024", -800, 200, "legacy.linux2.lab.test",
     "sha1", "issuing"),
    ("linux2-hidden", "rsa:2048", -1, 365, "hidden.linux2.lab.test",
     "sha256", "issuing"),
]

# The shell script that makes the files in /out of the container
GENERATE = r"""
set -eu
cd /out
ca_ext() { printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n'; }
leaf_ext() { printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:%s\n' "$1"; }
# The root (EC P-384, 10 years) and the issuing CA (RSA 3072, 5 years)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout root.key -out root.crt -sha384 -days 3650 \
  -subj "/O=MAST Lab/CN=MAST Lab Root CA" \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -new -newkey rsa:3072 -nodes -keyout issuing.key \
  -out issuing.csr -subj "/O=MAST Lab/CN=MAST Lab Issuing CA" 2>/dev/null
ca_ext > issuing.ext
openssl x509 -req -in issuing.csr -CA root.crt -CAkey root.key \
  -set_serial 0x$(openssl rand -hex 8) -sha384 -days 1825 \
  -extfile issuing.ext -out issuing.crt 2>/dev/null
while read -r name key start end cn digest signer; do
  [ -n "$name" ] || continue
  key=$(echo "$key" | tr '~' ' '); cn=$(echo "$cn" | tr '~' ' ')
  md=""; [ "$digest" = "-" ] || md="-$digest"
  if [ "$signer" = self ]; then
    # shellcheck disable=SC2086
    openssl req -x509 -newkey $key -nodes -keyout "$name.key" \
      -out "$name.crt" $md -not_before "$start" -not_after "$end" \
      -subj "/O=MAST Lab/CN=$cn" -addext "subjectAltName=DNS:$cn" \
      2>/dev/null
  else
    # shellcheck disable=SC2086
    openssl req -new -newkey $key -nodes -keyout "$name.key" \
      -out "$name.csr" -subj "/O=MAST Lab/CN=$cn" 2>/dev/null
    leaf_ext "$cn" > "$name.ext"
    openssl x509 -req -in "$name.csr" -CA issuing.crt -CAkey issuing.key \
      -set_serial 0x$(openssl rand -hex 8) $md -not_before "$start" \
      -not_after "$end" -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  fi
done < list
# dp1's old key, encrypted with a plaintext password on the appliance
openssl pkey -in dp1-old.key -traditional -aes256 \
  -passout "pass:$PLAINTEXT_PASSWORD" -out dp1-old-enc.key
# linux2's legacy certificate in DER
openssl x509 -in linux2-legacy.crt -outform DER -out linux2-legacy.der
rm -f ./*.csr ./*.ext ./*.srl list
"""


def run(*args, data=None):
    done = subprocess.run(args, input=data, capture_output=True)
    if done.returncode:
        sys.exit("{} failed: {}".format(" ".join(args[:4]),
                                        done.stderr.decode(errors="replace")))
    return done.stdout


def stamp(days):
    when = datetime.datetime.now(datetime.timezone.utc) + \
        datetime.timedelta(days=days)
    return when.strftime("%Y%m%d%H%M%SZ")


def generate(image, out):
    """Make every file in `out`, with openssl in a container of `image`;
    return a dict of name: bytes."""
    with open(os.path.join(out, "list"), "w") as handle:
        # A key spec or CN with a space is kept with ~ in the list
        for name, key, start, end, cn, digest, signer in CERTIFICATES:
            handle.write(" ".join([name, key.replace(" ", "~"), stamp(start),
                                   stamp(end), cn.replace(" ", "~"),
                                   digest or "-", signer]) + "\n")
    run("podman", "run", "--rm", "-i", "--userns=keep-id",
        "-e", "PLAINTEXT_PASSWORD=" + PLAINTEXT_PASSWORD,
        "-v", out + ":/out:Z", image, "sh", "-s", data=GENERATE.encode())
    files = {}
    for name in os.listdir(out):
        with open(os.path.join(out, name), "rb") as handle:
            files[name] = handle.read()
    return files


# DataPower -----------------------------------------------------------

def _cert(name, filename, ignore_expiration=False):
    return ('<CryptoCertificate name="{}"><Filename>cert:///{}</Filename>'
            '{}</CryptoCertificate>').format(
                name, filename,
                "<IgnoreExpiration>on</IgnoreExpiration>"
                if ignore_expiration else "")


def _key(name, filename, password=None):
    extra = ("<Password>{}</Password><PasswordAlias>off</PasswordAlias>"
             .format(password)) if password else ""
    return ('<CryptoKey name="{}"><Filename>cert:///{}</Filename>{}'
            '</CryptoKey>').format(name, filename, extra)


def _idcred(name, key, cert, ca=None):
    return ('<CryptoIdentCred name="{}"><Key class="CryptoKey">{}</Key>'
            '<Certificate class="CryptoCertificate">{}</Certificate>{}'
            '</CryptoIdentCred>').format(
                name, key, cert,
                '<CA class="CryptoCertificate">{}</CA>'.format(ca)
                if ca else "")


def _valcred(name, *certs):
    return '<CryptoValCred name="{}">{}</CryptoValCred>'.format(
        name, "".join('<Certificate class="CryptoCertificate">{}'
                      '</Certificate>'.format(c) for c in certs))


def _protocols(*on):
    return "<Protocols>{}</Protocols>".format("".join(
        "<{0}>{1}</{0}>".format(p, "on" if p in on else "off")
        for p in ("SSLv3", "TLSv1d0", "TLSv1d1", "TLSv1d2", "TLSv1d3")))


MODERN = ("AES_256_GCM_SHA384", "CHACHA20_POLY1305_SHA256",
          "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
          "ECDHE_RSA_WITH_AES_256_GCM_SHA384")
LEGACY = ("RSA_WITH_AES_128_CBC_SHA", "RSA_WITH_3DES_EDE_CBC_SHA",
          "ECDHE_RSA_WITH_AES_128_CBC_SHA")


def _ciphers(ciphers):
    return "".join("<Ciphers>{}</Ciphers>".format(c) for c in ciphers)


def _server_profile(name, idcred, protocols, ciphers):
    return ('<SSLServerProfile name="{}">{}{}<Idcred class="CryptoIdentCred">'
            '{}</Idcred></SSLServerProfile>').format(
                name, _protocols(*protocols), _ciphers(ciphers), idcred)


def _client_profile(name, valcred, protocols, ciphers):
    return ('<SSLClientProfile name="{}">{}{}<Valcred class="CryptoValCred">'
            '{}</Valcred></SSLClientProfile>').format(
                name, _protocols(*protocols), _ciphers(ciphers), valcred)


def _https(name, port, profile):
    return ('<HTTPSSourceProtocolHandler name="{}"><mAdminState>enabled'
            '</mAdminState><LocalAddress>0.0.0.0</LocalAddress><LocalPort>{}'
            '</LocalPort><SSLServerConfigType>server</SSLServerConfigType>'
            '<SSLServer class="SSLServerProfile">{}</SSLServer>'
            '</HTTPSSourceProtocolHandler>').format(name, port, profile)


def datapower_plan(name):
    """`(files, objects)` of an appliance: the files (name in cert:///,
    generated file) and the SOMA bodies of its objects, in order."""
    common_files = [("lab-root-ca.crt", "root.crt"),
                    ("lab-issuing-ca.crt", "issuing.crt")]
    common = [_cert("lab-root-ca", "lab-root-ca.crt"),
              _cert("lab-issuing-ca", "lab-issuing-ca.crt"),
              _valcred("lab-valcred", "lab-root-ca", "lab-issuing-ca"),
              '<PasswordAlias name="lab-alias"><Password>{}</Password>'
              '</PasswordAlias>'.format(ALIAS_PASSWORD),
              _client_profile("lab-client", "lab-valcred",
                              ("TLSv1d2", "TLSv1d3"), MODERN)]
    web = [_key("web-key", "web.key"), _cert("web-cert", "web.crt"),
           _idcred("web-idcred", "web-key", "web-cert", "lab-issuing-ca"),
           _server_profile("web-server", "web-idcred",
                           ("TLSv1d2", "TLSv1d3"), MODERN),
           _https("web-https", 18443, "web-server"),
           # A service, for the Services view of MAST: a loopback XML
           # firewall
           '<XMLFirewallService name="lab-echo"><mAdminState>enabled'
           '</mAdminState><LocalAddress>0.0.0.0</LocalAddress>'
           '<LocalPort>18080</LocalPort><Type>loopback-proxy</Type>'
           '<XMLManager class="XMLManager">default</XMLManager>'
           '<StylePolicy class="XMLFirewallStylePolicy">default'
           '</StylePolicy></XMLFirewallService>',
           _key("soon-key", "soon.key"), _cert("soon-cert", "soon.crt")]
    if name == "dp1":
        files = common_files + [
            ("web.crt", "dp1-web.crt"), ("web.key", "dp1-web.key"),
            ("soon.crt", "dp1-soon.crt"), ("soon.key", "dp1-soon.key"),
            ("old.crt", "dp1-old.crt"), ("old.key", "dp1-old-enc.key"),
            ("legacy.crt", "dp1-weak.crt"), ("legacy.key", "dp1-weak.key")]
        objects = common + web + [
            # Expired, kept up with IgnoreExpiration; its key has a
            # legacy plaintext password
            _cert("old-cert", "old.crt", ignore_expiration=True),
            _key("old-key", "old.key", PLAINTEXT_PASSWORD),
            # RSA 1024 and SHA-1, served with TLS 1.0 and 1.1 only
            _key("legacy-key", "legacy.key"),
            _cert("legacy-cert", "legacy.crt"),
            _idcred("legacy-idcred", "legacy-key", "legacy-cert"),
            _server_profile("legacy-server", "legacy-idcred",
                            ("TLSv1d0", "TLSv1d1"), LEGACY),
            _https("legacy-https", 18444, "legacy-server")]
    else:
        files = common_files + [
            ("web.crt", "dp2-web.crt"), ("web.key", "dp2-web.key"),
            ("soon.crt", "dp2-soon.crt"), ("soon.key", "dp2-soon.key"),
            ("partner-ca.crt", "dp2-partner-ca.crt"),
            # In the file store only: no object uses it
            ("unused.crt", "dp2-unused.crt")]
        objects = common + web + [
            # A partner's SHA-1 CA, trusted by a TLS 1.1 client
            _cert("partner-ca", "partner-ca.crt"),
            _valcred("partner-valcred", "partner-ca"),
            _client_profile("partner-client", "partner-valcred",
                            ("TLSv1d1", "TLSv1d2"), LEGACY + MODERN[2:])]
    return files, objects


def _send(dp, body):
    from lxml import etree
    dp.domain = DOMAIN
    dp.request.clear()
    request = dp.request.request
    request.set("domain", DOMAIN)
    request.append(etree.fromstring(
        '<man:set-config xmlns:man="{0}">{1}</man:set-config>'.format(
            MGMT, body)))
    text = dp.send_request()
    text = getattr(text, "text", text)
    if isinstance(text, bytes):
        text = text.decode()
    if not re.search(r"<dp:result>\s*OK\s*</dp:result>", str(text)):
        raise RuntimeError("{}: {}".format(body[:60], str(text)[:600]))


def save_datapower(dp):
    """Save the domain, and then the default domain: its configuration
    has the list of domains, and without it a restart of the appliance
    loses the domain."""
    for domain in (DOMAIN, "default"):
        dp.domain = domain
        if not dp.SaveConfig(domain=domain):
            raise RuntimeError("could not save the domain " + domain)


def seed_datapower(name, port, generated):
    from mast_datapower.datapower import DataPower
    dp = DataPower("127.0.0.1", DP_CREDENTIALS, port=port,
                   check_hostname=False)
    if DOMAIN in dp.domains:
        dp.del_domain(DOMAIN)
    if not dp.add_domain(DOMAIN):
        raise RuntimeError("could not make the domain " + DOMAIN)
    files, objects = datapower_plan(name)
    for target, source in files:
        dp._set_file(base64.b64encode(generated[source]).decode(),
                     "cert:///" + target, DOMAIN)
    for body in objects:
        _send(dp, body)
    save_datapower(dp)
    print("{}: domain {}, {} files, {} objects".format(
        name, DOMAIN, len(files), len(objects)))


# Linux ---------------------------------------------------------------

NGINX = """server {{
    listen 8443 ssl default_server;
    server_name {cn};
    ssl_certificate {dir}/web.crt;
    ssl_certificate_key {dir}/web.key;
    return 200 "{cn}\\n";
}}
"""


def linux_plan(name):
    """`(files, cn)`: the files of a host (path, generated file or
    bytes, mode, owner) and the name that its NGINX serves."""
    bundle = ("root.crt", "issuing.crt")
    if name == "linux1":
        files = [
            ("ca-bundle.pem", bundle, "0644", "root:root"),
            ("web.crt", "linux1-web.crt", "0644", "root:root"),
            ("web.key", "linux1-web.key", "0640", "root:nginx"),
            ("soon.crt", "linux1-soon.crt", "0644", "root:root"),
            ("soon.key", "linux1-soon.key", "0600", "root:root"),
            ("old.crt", "linux1-old.crt", "0644", "root:root"),
            ("weak.crt", "linux1-weak.crt", "0644", "root:root"),
            # Unsafe: every user can read it
            ("weak.key", "linux1-weak.key", "0644", "root:root")]
        return [(LINUX_DIR + "/" + f, *rest) for f, *rest in files], \
            "linux1.lab.test"
    files = [
        (LINUX_DIR + "/ca-bundle.pem", bundle, "0644", "root:root"),
        (LINUX_DIR + "/web.crt", "linux2-web.crt", "0644", "root:root"),
        (LINUX_DIR + "/web.key", "linux2-web.key", "0640", "root:nginx"),
        (LINUX_DIR + "/pqc.crt", "linux2-pqc.crt", "0644", "root:root"),
        (LINUX_DIR + "/pqc.key", "linux2-pqc.key", "0600", "root:root"),
        (LINUX_DIR + "/legacy.der", "linux2-legacy.der", "0644",
         "root:root"),
        # A directory that the user of MAST cannot read
        (LOCKED_DIR + "/hidden.crt", "linux2-hidden.crt", "0600",
         "root:root")]
    return files, "linux2.lab.test"


def seed_linux(name, container, generated):
    files, cn = linux_plan(name)

    def root(command, data=None):
        return run("podman", "exec", "-i", container, "sh", "-c", command,
                   data=data)

    root("rm -rf {0} {1} && mkdir -p {0} && chmod 0755 {0}".format(
        LINUX_DIR, LOCKED_DIR))
    for path, source, mode, owner in files:
        data = b"".join(generated[s] for s in source) \
            if isinstance(source, tuple) else generated[source]
        root("mkdir -p $(dirname {0}) && cat > {0} && chmod {1} {0} && "
             "chown {2} {0}".format(path, mode, owner), data=data)
    if name == "linux2":
        root("chmod 0700 " + LOCKED_DIR)
    root("cat > /etc/nginx/http.d/lab.conf",
         data=NGINX.format(cn=cn, dir=LINUX_DIR).encode())
    root("nginx -t -q && (pgrep nginx >/dev/null && nginx -s reload || "
         "nginx)")
    print("{}: {} files in {}, NGINX serves {}".format(
        name, len(files), LINUX_DIR, cn))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--image", required=True,
                        help="the lab's Linux image (it has openssl)")
    parser.add_argument("--datapower", action="append", default=[],
                        metavar="NAME=SOMA_PORT")
    parser.add_argument("--linux", action="append", default=[],
                        metavar="NAME=CONTAINER")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mast-lab-crypto-") as out:
        generated = generate(args.image, out)
    for item in args.datapower:
        name, port = item.split("=", 1)
        seed_datapower(name, int(port), generated)
    for item in args.linux:
        name, container = item.split("=", 1)
        seed_linux(name, container, generated)


if __name__ == "__main__":
    main()
