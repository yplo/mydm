# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only, Windows host: runs a command while lab ports of the Podman machine are forwarded to this
PC over SSH, for when WSL's own forwarding of new ports has stopped (docs/LAB-SETUP.md).

    python server/deploy/lab-tunnel.py <port,port,...> <command> [arguments]

The command may start the lab itself: the tunnel opens once every port is listened on in the Podman
machine, because `lab.sh up` first checks that the ports are free on this PC. The tunnel ends with the
command, through its own handle and nothing else, and the command's exit code is passed on.
`MYDM_WSL` names another distribution, like for `lab.sh`.
"""
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

# --cd /: started from a folder WSL can't open at the moment, every call would print an error.
MACHINE = ["wsl.exe", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--cd", "/", "--"]
SSH = r"C:\Program Files\Git\usr\bin\ssh.exe"
KEY = Path.home() / ".local/share/containers/podman/machine/machine"


def machine(*command):
    return subprocess.run(MACHINE + list(command), capture_output=True, text=True).stdout


def found(pattern, text, what):
    match = re.search(pattern, text)
    if not match:
        sys.exit(f"lab-tunnel: {what} not found; is the Podman machine running?")
    return match[1]


def main():
    if len(sys.argv) < 3 or not re.fullmatch(r"\d+(,\d+)*", sys.argv[1]):
        sys.exit(__doc__)
    ports = sys.argv[1].split(",")
    address = found(r"inet ([\d.]+)/", machine("ip", "-4", "-o", "addr", "show", "eth0"), "the machine's address")
    ssh_port = found(r":(\d+)\s.*sshd", machine("ss", "-ltnp"), "the machine's SSH port")
    ssh = [SSH, "-i", KEY.as_posix(), "-p", ssh_port, "-N"]
    # The machine makes a new host key when it is rebuilt, and is only reached on this PC.
    for option in ("BatchMode=yes", "StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "LogLevel=ERROR",
                   "ExitOnForwardFailure=yes", "ServerAliveInterval=30"):
        ssh += ["-o", option]
    for port in ports:
        ssh += ["-L", f"127.0.0.1:{port}:127.0.0.1:{port}"]

    tunnel = None
    stop = threading.Event()

    def forward():
        nonlocal tunnel
        while not stop.is_set():
            listening = machine("ss", "-ltn")
            if all(re.search(rf":{port}\s", listening) for port in ports):
                tunnel = subprocess.Popen(ssh + [f"user@{address}"], stdin=subprocess.DEVNULL)
                time.sleep(4)
                up = tunnel.poll() is None
                print("tunnel up" if up else "no tunnel (the ports may be forwarded already)", flush=True)
                return
            stop.wait(3)

    waiter = threading.Thread(target=forward)
    waiter.start()
    try:
        code = subprocess.run(sys.argv[2:]).returncode
    finally:
        stop.set()
        waiter.join()
        if tunnel and tunnel.poll() is None:
            tunnel.terminate()
    sys.exit(code)


if __name__ == "__main__":
    main()
