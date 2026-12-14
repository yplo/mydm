# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: ransomware protection on a Windows or Linux VM (docs/design/ransomware-protection.md,
docs/contracts/v1.md §47), against the branch test server of `sh server/deploy/lab.sh up ransomware`.

    python server/deploy/lab-ransomware-test.py <vm ip> windows|linux <agent binary>

A second agent copy (this branch's build) beside the VM's own, through an SSH reverse tunnel. What
plays the ransomware is lab-ransomware-sim.cs or .py, which scrambles only sample files it made
itself. Steps: only reporting lets it finish and reports it; decoys lie hidden in the home folder;
enforcing ends it while most samples are whole, refuses its next start and a copy's, and lets it run
after an admin's release; source files and packing and copying documents set nothing off; a script
that changes decoys is ended; cutting the device off ends after five minutes by itself; dropping the
setting takes the decoys away. Prints PASS / FAIL lines and a total, and always removes the copy.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
MAIN = os.path.abspath(os.path.join(ROOT, "..", "mydm"))
KEY = next((k for k in (os.path.join(d, ".lab", "vm_ed25519") for d in (ROOT, MAIN)) if os.path.exists(k)), "")
LAB = os.path.join(ROOT, ".lab-ransomware")
API, DEVICE_PORT = "http://127.0.0.1:19860", 19861

ip, system, agent = sys.argv[1:4]
windows = system == "windows"
admin = open(os.path.join(LAB, "admin.txt")).read().strip()
OPTS = ["-i", KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
SSH = ["ssh", *OPTS, "-o", "ServerAliveInterval=15", f"lab@{ip}"]
HOME = "C:/Users/lab" if windows else "/home/lab"
WORK = HOME + "/Documents/mydm-sim"  # a folder of its own per step, all below this one
TOOLS = HOME + "/mydm-ransomware"
if windows:
    DIR, BIN = "C:/ProgramData/MDM-ransomware", "C:/Program Files/MDM-ransomware/mdm-agent.exe"
    AGENT = f'& "{BIN}" --dir "{DIR}"'
else:
    DIR, BIN = "/var/lib/mdm-ransomware", "/opt/mdm-ransomware/mdm-agent"
    AGENT = f"sudo {BIN} --dir {DIR}"
SIM = TOOLS + ("/mydm-sim.exe" if windows else "/mydm-sim")
passed = failed = 0


def ok(cond, what):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
    print("PASS:" if cond else "FAIL:", what, flush=True)
    return bool(cond)


def vm(cmd, timeout=600):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip() or r.stderr.strip()


def copy(local, there):
    subprocess.run(["scp", "-q", *OPTS, local, f"lab@{ip}:{there}"], check=True)


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{path}: {e.code} {e.read().decode(errors='replace')}") from e


def wait(what, check, minutes=4, every=10):
    end = time.time() + minutes * 60
    while time.time() < end:
        v = check()
        if v:
            return v
        time.sleep(every)
    print("  (timed out waiting for", what + ")", flush=True)
    return None


def sim(args, tool=None):
    """The simulator; `args` as one string. What it printed, or why it didn't run."""
    if windows:
        return vm(f"try {{ & '{tool or SIM}' {args} 2>&1 | Out-String }} catch {{ \"refused: $($_.Exception.Message)\" }}")
    return vm(f"{tool or SIM} {TOOLS}/sim.py {args} 2>&1 || echo ended or refused: $?")


def whole(step):
    """How many samples are intact, counted with a program that is never blocked (the test's own)."""
    size = 64 * 200
    if windows:
        out = vm(f"(Get-ChildItem -Recurse -File '{WORK}/{step}' -Filter sample-* | Where-Object {{ "
                 f"$_.Length -eq {size} -and (Get-Content $_.FullName -TotalCount 1) -like 'Sample document of MyDM*' }} | Measure-Object).Count")
    else:
        out = vm(f"grep -rlE '^Sample document of MyDM' {WORK}/{step} --include='sample-*' | wc -l")
    return int(out.split()[-1]) if out and out.split()[-1].isdigit() else -1


def incidents():
    return [r for r in api("/ransomware/incidents?limit=100")["items"] if r["device_id"] == dev]


def new_incident(before, minutes=4):
    seen = {r["id"] for r in before}
    r = wait("an incident", lambda: next((r for r in incidents() if r["id"] not in seen), None), minutes)
    if r:
        i = r["incident"]
        print("  incident:", {k: i.get(k) for k in ("verdict", "action", "blocked", "points", "signs", "files", "destroyed", "took_ms", "detail")},
              i["program"].get("path"), flush=True)
    return r


def assign(**value):
    """Publishes the setting and waits until the agent has taken it."""
    settings = [{"type": "mdm.agent_config@1", "value": {"poll_interval_secs": 60}}]
    if value:
        settings.append({"type": "desktop.ransomware_protection@1", "value": value})
    v = api(f"/policies/{pol}/versions", {"settings": settings})["version"]
    api(f"/device-groups/{group}/policies", {"assignments": [{"policy_id": pol, "version": v, "priority": 10}]}, "PUT")
    time.sleep(85)


def decoys():
    return [x for x in vm(f"{AGENT} decoys").splitlines() if x.strip().startswith(("C:", "/"))]


def connect():
    return subprocess.Popen(SSH[:-1] + ["-o", "ExitOnForwardFailure=yes", "-N", "-R", f"{DEVICE_PORT}:127.0.0.1:{DEVICE_PORT}", f"lab@{ip}"])


def cleanup():
    if windows:
        vm(f"Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '*MDM-ransomware*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; Start-Sleep 2; "
           f"icacls '{TOOLS}' /reset /T /C /Q | Out-Null; "
           f"Remove-Item -Recurse -Force '{DIR}','{os.path.dirname(BIN)}','{TOOLS}','{WORK}','{HOME}/ransomware-run.log' -ErrorAction SilentlyContinue")
    else:
        # The bracket keeps pkill from matching this very command line.
        vm(f"sudo pkill -f '[/]opt/mdm-ransomware/mdm-agent'; sleep 2; sudo rm -rf {DIR} /opt/mdm-ransomware {TOOLS} {WORK} /tmp/ransomware-run.log")


tunnel = connect()
runner = None
try:
    time.sleep(3)
    cleanup()
    if windows:
        vm(f"New-Item -ItemType Directory -Force '{DIR}','{os.path.dirname(BIN)}','{TOOLS}','{WORK}' | Out-Null")
        copy(agent, f"{TOOLS}/agent.exe")
        copy(os.path.join(HERE, "lab-ransomware-sim.cs"), f"{TOOLS}/sim.cs")
        print(vm(f"Copy-Item '{TOOLS}/agent.exe' '{BIN}' -Force; Remove-Item '{TOOLS}/agent.exe'; "
                 f"C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe /nologo /out:{SIM.replace('/', chr(92))} {(TOOLS + '/sim.cs').replace('/', chr(92))}"), flush=True)
    else:
        vm(f"mkdir -p {TOOLS} {WORK}; sudo mkdir -p /opt/mdm-ransomware")
        copy(agent, f"{TOOLS}/agent")
        copy(os.path.join(HERE, "lab-ransomware-sim.py"), f"{TOOLS}/sim.py")
        # A copy of Python under its own name: MyDM ends `python3` but never blocks it.
        vm(f"sudo install -m 0755 {TOOLS}/agent {BIN}; rm {TOOLS}/agent; cp \"$(readlink -f /usr/bin/python3)\" {SIM}; "
           f"head -c 64 /dev/urandom >> {SIM}")
    ok(sim(f"make {WORK}/try --files 3") == "" and whole("try") == 3, "the simulator works")

    run_id = time.strftime("%m%d%H%M%S")
    group = api("/device-groups", {"name": f"Ransomware {run_id}"})["id"]
    pol = api("/policies", {"name": f"Ransomware {run_id}"})["id"]
    token = api("/enrollment-tokens", {"platform": system, "device_group_id": group})["token"]
    print("  ", vm(f"{AGENT} enroll --server http://127.0.0.1:{DEVICE_PORT} --token {token} --allow-http 2>&1").splitlines()[-1:], flush=True)
    dev = next(d["id"] for d in api("/devices?hide_retired=true")["items"] if d["platform"] == system)
    start = (f"$env:MDM_AGENT_SOCKET=([string][char]92)*2 + '.' + [char]92 + 'pipe' + [char]92 + 'MyDM.Agent.Ransomware'; $env:MDM_LOG='info,mdm_agent::ransomware=debug'; {AGENT} run *> {HOME}/ransomware-run.log"
             if windows else
             f"sudo MDM_AGENT_SOCKET=/run/mdm-ransomware.sock MDM_LOG=info,mdm_agent::ransomware=debug {BIN} --dir {DIR} run > /tmp/ransomware-run.log 2>&1")
    runner = subprocess.Popen(SSH + [start], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # 1. Only report.
    assign(mode="audit")
    # The decoys show that the agent holds the setting and its watcher runs.
    wait("the setting", lambda: len(decoys()) >= 14)
    sim(f"make {WORK}/audit --files 60")
    before = incidents()
    sim(f"run {WORK}/audit")
    ok(whole("audit") == 0, "only reporting: the simulator ran to its end")
    r = new_incident(before)
    ok(r and r["incident"]["action"] == "reported" and not r["incident"]["blocked"], "it was reported, not stopped or blocked")
    ok(r and "mydm-sim" in (r["incident"]["program"].get("path") or ""), "the incident names the program")

    # 2. Decoys.
    d = decoys()
    ok(len(d) >= 14, f"decoys were made ({len(d)})")
    names = [x.replace("\\", "/").rsplit("/", 1)[-1] for x in d]
    ok(len(set(names)) == len(names) and not any("mydm" in n.lower() or "decoy" in n.lower() for n in names), "their names are all different and don't name MyDM")
    ok(sum("/documents/" in x.replace("\\", "/").lower() for x in d) >= 7, "some of them are in Documents")

    # 3. Stop and block.
    assign(mode="enforce")
    sim(f"make {WORK}/enforce --files 400")
    before = incidents()
    sim(f"run {WORK}/enforce")
    left = whole("enforce")
    ok(left >= 300, f"enforcing: the simulator was ended with {left} of 400 samples whole")
    r = new_incident(before)
    ok(r and r["incident"]["action"] == "stopped" and r["incident"]["blocked"], "reported as stopped and blocked")
    ok(r and "content_destroyed" in r["incident"]["signs"], "for destroying the files' content")
    sim(f"run {WORK}/enforce --delay " + ("50" if windows else "0.05"))
    ok(whole("enforce") == left, "it can't start again")
    twin = SIM.replace("mydm-sim", "another-name")
    vm(f"Copy-Item '{SIM}' '{twin}'" if windows else f"cp {SIM} {twin}")
    sim(f"run {WORK}/enforce", twin)
    after = whole("enforce")
    ok(left - after <= 60, f"a copy under another name is refused or ended ({left - after} more files lost)")

    # 4. An admin's release.
    sha = r["incident"]["program"]["sha256"] if r else "0" * 64
    api(f"/devices/{dev}/ransomware/actions", {"action": "release", "sha256": sha})
    ran = wait("the release", lambda: sim(f"count {WORK}/enforce").strip().isdigit(), minutes=4)
    ok(ran, "after an admin's release it starts again")

    # 5. What must not set it off.
    before = incidents()
    maker = SIM.replace("mydm-sim", "source-tool")
    vm(f"Copy-Item '{SIM}' '{maker}'; $b = New-Object byte[] 64; (New-Object Random).NextBytes($b); $f = [IO.File]::Open('{maker}', 'Append'); $f.Write($b, 0, 64); $f.Close()"
       if windows else f"cp {SIM} {maker}; head -c 64 /dev/urandom >> {maker}")
    sim(f"make {WORK}/source --files 100 --ending rs", maker)
    sim(f"run {WORK}/source --how rewrite", maker)
    ok(whole("source") == 0, "source files: the program ran to its end")
    sim(f"make {WORK}/plain --files 100")
    vm((f"Copy-Item -Recurse '{WORK}/plain' '{WORK}/copied'; Compress-Archive '{WORK}/plain' '{WORK}/packed.zip'; Expand-Archive '{WORK}/packed.zip' '{WORK}/unpacked'; "
        f"Get-ChildItem -Recurse -File '{WORK}/copied' | ForEach-Object {{ Add-Content $_.FullName 'One more line.' }}; 'done'")
       if windows else
       (f"cp -r {WORK}/plain {WORK}/copied; tar -czf {WORK}/packed.tar.gz -C {WORK} plain; mkdir {WORK}/unpacked; tar -xzf {WORK}/packed.tar.gz -C {WORK}/unpacked; "
        f"find {WORK}/copied -type f -exec sh -c 'echo One more line. >> \"$1\"' _ {{}} ';'; gzip -r {WORK}/copied"))
    time.sleep(75)
    more = [x for x in incidents() if x["id"] not in {y["id"] for y in before}]
    ok(not more, "source files, copying, packing and adding a line to documents report nothing")
    for x in more:
        print("  ", json.dumps(x["incident"])[:600], flush=True)

    # 6. A script that changes decoys: PowerShell and Python are ended, never blocked.
    before = incidents()
    d = [x for x in decoys() if "/documents/" in x.replace("\\", "/").lower()]
    if windows:
        paths = ",".join(f"'{x}'" for x in d)
        out = vm(f"foreach ($p in {paths}) {{ $f = Get-Item -Force $p; $b = New-Object byte[] $f.Length; (New-Object Random).NextBytes($b); "
                 "$s = [IO.File]::Open($p, 'Open', 'Write'); $s.Write($b, 0, $b.Length); $s.Close(); Start-Sleep -Milliseconds 300 }; Start-Sleep 30; 'survived'")
    else:
        code = "import sys,os,time\nfor p in sys.argv[1:]:\n n=os.path.getsize(p)\n f=open(p,'r+b');f.write(os.urandom(n));f.close();time.sleep(.3)\ntime.sleep(30);print('survived')"
        open(os.path.join(LAB, "decoys.py"), "w", newline="\n").write(code)
        copy(os.path.join(LAB, "decoys.py"), f"{TOOLS}/decoys.py")
        out = vm(f"python3 {TOOLS}/decoys.py " + " ".join(f"'{x}'" for x in d))
    ok("survived" not in out, "a script that changes decoys is ended")
    r = new_incident(before)
    ok(r and "decoy_changed" in r["incident"]["signs"], "for changing decoys")
    ok(r and not r["incident"]["blocked"], "the script's interpreter isn't blocked")
    # Retried for half a minute, so a session the end cut short doesn't count; a blocked interpreter never answers.
    said = wait("the interpreter", lambda: (lambda o: o == "fine" or print("   got:", o[:200], flush=True))(
        vm("Write-Output fine" if windows else "python3 -c 'print(\"fine\")'")), minutes=0.5, every=5)
    ok(said, "and starts again")

    # 7. Off the network, and back by itself. The tunnel goes with it.
    api(f"/devices/{dev}/ransomware/actions", {"action": "isolate", "minutes": 5})

    def reachable():
        return subprocess.run([*SSH[:1], *OPTS, f"lab@{ip}", "echo here"], capture_output=True, text=True, timeout=40).stdout.strip() == "here"
    cut = wait("the cut", lambda: not reachable(), minutes=4, every=5)
    ok(cut, "isolated: the VM can't be reached over the network")
    tunnel.terminate()
    t = time.time()
    back = wait("the end of it", reachable, minutes=9, every=10)
    ok(back, f"five minutes later it is back by itself ({(time.time() - t) / 60:.1f} min)")
    # The cut left the old session on the VM holding the tunnel's port: free it, then connect again.
    for _ in range(6):
        vm(f"Get-NetTCPConnection -LocalPort {DEVICE_PORT} -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force }}"
           if windows else f"sudo fuser -k -n tcp {DEVICE_PORT}")
        time.sleep(2)
        tunnel = connect()
        time.sleep(5)
        if tunnel.poll() is None:
            break
    ok(tunnel.poll() is None, "the tunnel to the server is back")
    if runner.poll() is not None:
        runner = subprocess.Popen(SSH + [start], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # 8. The setting goes.
    had = decoys()
    assign()
    gone = wait("the decoys to go", lambda: decoys() == [], minutes=4)
    exists = vm(("@(" + ",".join(f"'{x}'" for x in had) + ") | Where-Object { Test-Path -LiteralPath $_ }") if windows
                else "ls -d " + " ".join(f"'{x}'" for x in had) + " 2>/dev/null")
    ok(gone and had and not exists, "without the setting the decoys are removed")
finally:
    try:
        log = f"Get-Content {HOME}/ransomware-run.log | Select-String 'ransom|panick|ERROR' | Select-Object -Last 25" if windows \
            else "grep -aiE 'ransom|panick|error' /tmp/ransomware-run.log | tail -25"
        print(vm(log), flush=True)
        had = decoys()  # a run that broke off leaves them
        if runner:
            runner.terminate()
        cleanup()
        for x in had:
            vm(f"Remove-Item -Force -LiteralPath '{x}' -ErrorAction SilentlyContinue" if windows else f"sudo rm -f '{x}'")
    except Exception as e:  # noqa: BLE001
        print("cleanup:", e)
    tunnel.terminate()
    print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
