# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
A Linux host for the integration tests of the Linux plugin: an Alpine
container with OpenSSH and NGINX (`linux/Containerfile`), all open
source, built and started with podman or docker
(`MAST_TEST_CONTAINER_RUNTIME`, as for DataPower).

`LinuxContainer.start()` builds the image (once; its tag is the hash of
its files), runs it with SSH (2222) and NGINX (8443) on ports of
127.0.0.1, and waits for SSH. The tests log in as `mast`, a user with
no privilege, with `PASSWORD`; `put` and `root` write the fixtures as
root, with `exec` in the container.
"""
import hashlib
import os
import socket
import subprocess
import time
import uuid

from mast.testsuite.integration.container import (
    ContainerUnavailable, find_runtime)

__all__ = ["LinuxContainer", "PASSWORD", "USERNAME"]

USERNAME = "mast"
PASSWORD = "Lab-Linux-2026x"
_HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "linux")


def _image_tag():
    digest = hashlib.sha256()
    for name in sorted(os.listdir(_HERE)):
        with open(os.path.join(_HERE, name), "rb") as handle:
            digest.update(name.encode() + b"\0" + handle.read())
    return "mast-test-linux:" + digest.hexdigest()[:12]


class LinuxContainer(object):
    """One running Linux host. Use `start()` and `stop()`."""

    def __init__(self):
        self.runtime = find_runtime()
        self.image = _image_tag()
        self.name = "mast-test-linux-" + uuid.uuid4().hex[:8]
        self.ssh_port = self.tls_port = None

    def _run(self, *args, check=True, input=None, timeout=600):
        done = subprocess.run([self.runtime] + list(args),
                              capture_output=True, input=input,
                              timeout=timeout)
        if check and done.returncode != 0:
            raise ContainerUnavailable("{} {} failed: {}".format(
                os.path.basename(self.runtime), args[0],
                done.stderr.decode("utf-8", "replace").strip()[-500:]))
        return done

    def start(self):
        if self._run("image", "exists", self.image,
                     check=False).returncode != 0:
            self._run("build", "-q", "-t", self.image, _HERE)
        self._run("run", "-d", "--name", self.name,
                  "-e", "MAST_PASSWORD=" + PASSWORD,
                  "-p", "127.0.0.1::2222", "-p", "127.0.0.1::8443",
                  self.image)
        try:
            self.ssh_port = self._port(2222)
            self.tls_port = self._port(8443)
            self._wait_for_ssh()
        except Exception:
            self.stop()
            raise

    def _port(self, inside):
        out = self._run("port", self.name, "{}/tcp".format(inside)).stdout
        return int(out.decode().strip().splitlines()[0].rsplit(":", 1)[1])

    def _wait_for_ssh(self, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.ssh_port),
                                              timeout=2) as sock:
                    if sock.recv(4).startswith(b"SSH-"):
                        return
            except OSError:
                pass
            time.sleep(0.5)
        raise ContainerUnavailable("SSH did not start in the container")

    def root(self, command):
        """Run `command` (a shell command line of the test) as root in
        the container; return its output. Raises if it fails."""
        done = self._run("exec", self.name, "sh", "-c", command,
                         timeout=120)
        return done.stdout.decode("utf-8", "replace")

    def put(self, path, data, mode="0644", owner="root:root"):
        """Write `data` to `path` in the container, as root."""
        self._run("exec", "-i", self.name, "sh", "-c",
                  "mkdir -p $(dirname {0}) && cat > {0} && chmod {1} {0} "
                  "&& chown {2} {0}".format(path, mode, owner),
                  input=data, timeout=120)

    def host_key(self):
        """The ED25519 host key of the container, as a pin."""
        return " ".join(self.root(
            "cat /etc/ssh/ssh_host_ed25519_key.pub").split()[:2])

    def stop(self):
        self._run("rm", "-f", self.name, check=False, timeout=120)
