# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the console's Windows one-liner with an unsigned, a signed and a badly signed agent MSI
(docs/design/one-line-enrollment-scripts-for-windows-and-linux.md, "Unsigned agent packages"),
against the branch test server of `lab.sh up unsignedmsi`.

    python server/deploy/lab-win-unsigned-msi-test.py <vm ip> <unsigned.msi> <signed.msi> <signer.cer>

The two MSIs are the same agent; the signed one is signed with a certificate the VM doesn't trust
until the test puts <signer.cer> into its Root store. The command is exactly what the console
offers: the script over plain HTTP with its hash checked, enrollment over TLS pinned to the lab's
root, both through an SSH reverse tunnel. The test installs a real agent on the VM: take a snapshot
first and revert to it afterwards. Prints PASS / FAIL lines and a total.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
KEY = os.path.join(os.path.abspath(os.path.join(ROOT, "..", "mydm")), ".lab", "vm_ed25519")
API_PORT, DEVICE_PORT, TLS_PORT = 21540, 21541, 21543
SETTING = "enrollment.allow_unsigned_windows_agent"

ip, unsigned, signed, cer = sys.argv[1:5]
der = open(cer, "rb").read()
if der.startswith(b"-----"):
    der = base64.b64decode(b"".join(der.split(b"\n")[1:]).split(b"-----")[0])
admin = open(os.path.join(ROOT, ".lab-unsignedmsi", "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
AGENT = "& 'C:\\Program Files\\MyDM\\mydm-agent.exe'"
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed, failed = passed + bool(cond), failed + (not cond)
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, stdin=None):
    """Output of a PowerShell command on the VM; `stdin` bytes go to it unchanged."""
    r = subprocess.run(SSH + [cmd], input=stdin, capture_output=True, timeout=900)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def api(path, body=None, method=None, ctype="application/json"):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{API_PORT}/api/v1{path}", data=data,
                                 method=method or ("POST" if body is not None else "GET"),
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read() or b"null")


def release(data):
    """Make this MSI the current Windows agent. Both MSIs have one version, and a version keeps the
    file it was first stored with, so the row goes first."""
    subprocess.run(["wsl.exe", "-d", "podman-machine-default", "-u", "root", "--exec", "podman", "exec", "mdm-db",
                    "psql", "-U", "mdm", "-d", "mdm_unsignedmsi_lab", "-qc",
                    "DELETE FROM agent_releases WHERE flavour = 'msi-x86_64'"], check=True, stdin=subprocess.DEVNULL)
    r = api("/agent-releases/desktop", data, ctype="application/octet-stream")
    assert r["sha256"] == hashlib.sha256(data).hexdigest(), r


def allow(on):
    api("/settings", {"values": {SETTING: on}}, "PATCH")


def command():
    """A new one-liner, as the console asks for it: the command and what the console says about it."""
    r = api("/enrollment/one-liners", {"platform": "windows"})
    return r["commands"]["windows_powershell"], r["windows_agent"]


def run(line):
    """The command as a person pastes it into an elevated Windows PowerShell 5.1."""
    # Single quotes: the SSH session's own PowerShell must not fill in $LASTEXITCODE.
    out = vm("powershell -NoProfile -Command 'iex ([Console]::In.ReadToEnd()); exit $LASTEXITCODE'; 'exit=' + $LASTEXITCODE",
             line.encode())
    return " ".join(out.split())


def installed():
    return vm("[string](Test-Path 'C:\\Program Files\\MyDM\\mydm-agent.exe')") == "True"


def uninstall():
    vm("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
       "Where-Object { $_.DisplayName -like 'MyDM Agent*' -and $_.PSChildName -like '{*' } | ForEach-Object { "
       "Start-Process msiexec.exe -ArgumentList '/x', $_.PSChildName, '/qn', '/norestart' -Wait }; "
       "Remove-Item 'C:\\ProgramData\\MyDM' -Recurse -Force -ErrorAction SilentlyContinue")


def active():
    return {d["id"] for d in api("/devices")["items"] if d["platform"] == "windows" and d["status"] == "active"}


def flip(data):
    """The signed MSI with one byte of its largest content changed: signature present, not valid."""
    b = bytearray(data)
    b[len(b) // 2] ^= 1
    return bytes(b)


tunnel = subprocess.Popen(SSH[:-1] + ["-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}",
                                      "-R", f"{TLS_PORT}:127.0.0.1:{TLS_PORT}", f"lab@{ip}"])
try:
    time.sleep(3)
    # A VM that was off for days starts installing Windows updates, which stalls a slow disk.
    vm("foreach ($s in 'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'TrustedInstaller') { Set-Service $s -StartupType Disabled -ErrorAction SilentlyContinue; "
       "Stop-Service $s -Force -ErrorAction SilentlyContinue }")
    uninstall()
    # Not trusted at first, also on a VM that trusts the lab's signing certificate already.
    thumb = hashlib.sha1(der).hexdigest().upper()
    print("  ", vm("foreach ($s in 'Root', 'TrustedPublisher', 'CA') { $st = New-Object Security.Cryptography.X509Certificates.X509Store $s, 'LocalMachine'; "
                   f"$st.Open('ReadWrite'); $st.Certificates | Where-Object Thumbprint -eq '{thumb}' | ForEach-Object {{ $st.Remove($_); \"not trusted any more: $s\" }}; "
                   "$st.Close() }"), flush=True)
    print("  ", vm("$PSVersionTable.PSVersion.ToString() + ' on ' + (Get-CimInstance Win32_OperatingSystem).Caption"), flush=True)
    ok(not installed(), "no agent on the VM")
    plain, good = open(unsigned, "rb").read(), open(signed, "rb").read()

    print("1. Unsigned MSI, setting off (the default)")
    release(plain)
    allow(False)
    line, w = command()
    ok(w == {"unsigned": ["msi-x86_64"], "unsigned_allowed": False, "refused": True}, f"the server says the command stops: {w}")
    out = run(line)
    print("  ", out[:700], flush=True)
    ok("is not signed and this server does not allow that" in out and "exit=1" in out, "the script refuses it and says why")
    ok(not installed(), "nothing was installed")

    print("2. Unsigned MSI, allowed by the Owner")
    allow(True)
    stale = run(line)
    ok("hash mismatch" in stale and not installed(), "the command from before the change no longer runs")
    line, w = command()
    ok(w["unsigned_allowed"] and not w["refused"], f"the server says it installs: {w}")
    before = active()
    out = run(line)
    print("  ", out[:900], flush=True)
    ok("WARNING: the agent MSI has no Authenticode signature" in out, "the script warns")
    ok("exit=0" in out and installed(), "the agent is installed")
    ok(active() - before, "the computer is enrolled over pinned TLS")
    print("  ", vm(f"{AGENT} status 2>&1 | Select-Object -First 4 | Out-String"), flush=True)
    uninstall()

    ok(not installed(), "removed again")

    print("3. Badly signed MSIs, with unsigned ones still allowed")
    release(good)
    out = run(command()[0])
    print("  ", out[-400:], flush=True)
    ok("signature is not valid" in out and not installed(), "a signature from an untrusted publisher is refused")
    uninstall()
    vm("$f = \"$env:TEMP\\signer.cer\"; [IO.File]::WriteAllBytes($f, [Convert]::FromBase64String([Console]::In.ReadToEnd())); "
       "Import-Certificate $f -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null",
       base64.b64encode(der))
    release(flip(good))
    out = run(command()[0])
    print("  ", out[-400:], flush=True)
    ok("signature is not valid (HashMismatch)" in out and not installed(), "a changed file with a trusted signature is refused")

    print("4. Signed MSI from a trusted publisher, setting off")
    allow(False)
    release(good)
    line, w = command()
    ok(w == {"unsigned": [], "unsigned_allowed": False, "refused": False}, f"the server has nothing to say: {w}")
    out = run(line)
    print("  ", out[:700], flush=True)
    ok("signed by" in out and "WARNING" not in out and "exit=0" in out and installed(), "installed without a warning")
    uninstall()
finally:
    tunnel.terminate()
print(f"{passed} of {passed + failed} passed")
sys.exit(1 if failed else 0)
