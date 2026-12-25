# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: eBPF enforcement on Linux (docs/design/linux-bpf-lsm-spike.md, inventory section
`kernel_security`) on real KVM machines, with the agent built with the `ebpf` feature.

    python server/deploy/lab-ebpf-test.py build      # BPF object and binaries, in containers
    python server/deploy/lab-ebpf-test.py [rocky ubuntu]
    python server/deploy/lab-ebpf-test.py --down

Uses the machines, server and helpers of lab-usb-test.py with its own names (containers
mydm-ebpf-lab and mydm-ebpf-qemu, database mdm_ebpf_lab, ports 18960 to 18962), so both can be left
side by side. Run `build` through scripts/with-build-lock.ps1, and a machine run too (it starts a VM).

Rocky 10 has `bpf` in its LSM list; Ubuntu 24.04 hasn't. Checks on each:

1. the agent reports `kernel_security`: on Rocky `bpf_lsm` active and the exec control by eBPF; on
   Ubuntu inactive, with fanotify doing the job (auto falls back quietly);
2. a block list entry by hash refuses that program, and another program still runs;
3. Ubuntu only: `ebpf_boot` puts `bpf` in `lsm=` for the next restart; after the restart (the
   agent's own, or ours if it waits for business hours) BPF LSM is active and the program is still
   refused, now by eBPF;
4. USB read-only: the stick's disk is read-only, and even after root turns it writable with
   `blockdev --setrw` a write fails (eBPF's part; udev alone can't stop root);
5. the setting dropped: the program runs again; on Ubuntu the `lsm=` change is taken out again.
"""
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("lab_usb", os.path.join(HERE, "lab-usb-test.py"))
U = importlib.util.module_from_spec(spec)
spec.loader.exec_module(U)

# Own names, so a USB run kept with KEEP=1 is left alone.
U.LAB = os.path.join(U.ROOT, ".lab-ebpf")
U.API = "http://127.0.0.1:18960"
U.DB = "mdm_ebpf_lab"
U.CT = "mydm-ebpf-lab"
U.QEMU = "mydm-ebpf-qemu"
# The target volume of the eBPF check build: its dependencies are built already.
U.VOL = "mydm-ebpf-linux-target"
U.SSH_PORT = 18962
U.OS = {k: v for k, v in U.OS.items()}
API_PORT, DEVICE_PORT = 18960, 18961
APPCTL = "desktop.app_control@1"
USB = "desktop.usb_control@1"
ok, run, wsl, api = U.ok, U.run, U.wsl, U.api


def build():
    root = U.wslpath(U.ROOT)
    print(wsl(f"cd {root} && sh agent/mdm-ebpf/build.sh 2>&1 | tail -3", timeout=3600))
    print(wsl(f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-e MDM_EBPF_OBJECT=/src/agent/dist/mdm-ebpf.o -v {root}:/src -v mydm-ebpf-cargo:/usr/local/cargo/registry "
              f"-v {U.VOL}:/target -w /src/server docker.io/library/rust:1-bookworm "
              "sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool --bins 2>&1 | tail -3; "
              "cargo build --locked -p mdm-agent --features mdm-agent/ebpf --bins 2>&1 | tail -3'", timeout=10800))


def inventory(dev):
    inv = api(f"/devices/{dev}/inventory") or {}
    sections = inv.get("sections") if isinstance(inv.get("sections"), dict) else inv
    ks = sections.get("kernel_security") if isinstance(sections, dict) else None
    return ks.get("data", ks) if isinstance(ks, dict) else {}


def control(ks, name):
    return next((c for c in ks.get("controls") or [] if c.get("name") == name), {})


def refused(m, prog):
    """Runs a program; True when the kernel refused to start it."""
    out = m.sh(f"{prog}; echo rc=$?")
    return "rc=0" not in out, out.splitlines()[-1] if out else ""


def machine_run(name, gateway):
    print(f"--- {name}", flush=True)
    m = U.Machine(name)
    group = api("/device-groups", {"name": f"eBPF {name}"})["id"]
    policy = api("/policies", {"name": f"eBPF {name}"})["id"]

    def assign(settings):
        v = api(f"/policies/{policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{group}/policies",
            {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")

    run(U.QEMU, f"scp -q -P {U.SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                "/target/debug/mdm-agent root@127.0.0.1:/opt/mdm-agent")
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
    m.sh("umask 077; cat > /root/token", stdin=t + "\n")
    out = m.sh(f"{U.AGENT} enroll --server http://{gateway}:{DEVICE_PORT} --token-file /root/token --allow-http 2>&1; "
               "rm -f /root/token")
    dev = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
    ok(dev is not None, f"{name}: enrolled")
    if dev is None:
        raise RuntimeError(out[-300:])
    m.service(True)

    # A program of its own: /usr/bin/true with a byte more, so its hash is nobody else's.
    m.sh("cp /usr/bin/true /opt/blockme && printf x >> /opt/blockme && chmod 755 /opt/blockme")
    digest = m.sh("sha256sum /opt/blockme | cut -d' ' -f1")
    # Entries reach a policy only from a published app list (the server fills `entries`).
    lst = api("/app-lists", {"name": f"eBPF {name}", "platform": "linux", "kind": "block"})
    e = api(f"/app-lists/{lst['id']}/entries", {"name": "blockme", "match": {"kind": "hash", "sha256": digest}})
    pub = api(f"/app-lists/{lst['id']}/publish", {})
    ok("http_error" not in e and "http_error" not in pub, f"{name}: block list published ({e} {pub})")

    def appctl(**linux):
        return {"type": APPCTL, "value": {"mode": "enforce", "list_kind": "block", "lists": [{"id": lst["id"]}],
                                          "enforcement": {"linux": "auto"}, "linux": linux}}

    lsms = m.sh("cat /sys/kernel/security/lsm")
    has_bpf = "bpf" in lsms.split(",")

    # 1 and 2
    assign([appctl()])
    m.round()
    m.round()
    ks = inventory(dev)
    exec_c = control(ks, "app_control_exec")
    if has_bpf:
        ok(ks.get("bpf_lsm") == "active", f"{name}: BPF LSM active ({ks.get('bpf_lsm')}, {ks.get('detail')})")
        ok(exec_c.get("mechanism") == "ebpf", f"{name}: the block list runs in eBPF ({exec_c})")
    else:
        ok(ks.get("bpf_lsm") in ("inactive", "unavailable"), f"{name}: BPF LSM not active ({ks.get('bpf_lsm')}: {ks.get('detail')})")
        ok(exec_c.get("mechanism") == "fanotify", f"{name}: auto falls back to fanotify ({exec_c})")
    r, how = refused(m, "/opt/blockme")
    ok(r, f"{name}: the listed program is refused ({how})")
    ok(not refused(m, "/usr/bin/true")[0], f"{name}: another program still runs")

    # 3. Ubuntu: BPF LSM at the next restart
    if not has_bpf:
        assign([appctl(ebpf_boot=True)])
        boot = m.sh("cat /proc/sys/kernel/random/boot_id")
        m.round()
        grub = m.sh("cat /etc/default/grub.d/*mydm* 2>/dev/null; grep -h lsm= /etc/default/grub 2>/dev/null")
        ok("bpf" in grub, f"{name}: lsm= with bpf written for the next start ({grub[-160:]!r})")
        by_agent = False
        for _ in range(36):
            time.sleep(5)
            now = m.sh("cat /proc/sys/kernel/random/boot_id")
            if len(now) == 36 and now != boot:
                by_agent = True
                break
        print(f"   restart {'by the agent' if by_agent else 'not yet by the agent (business hours): restarting by hand'}")
        if not by_agent:
            m.sh("systemctl reboot", timeout=30)
            time.sleep(15)
        m.wait()
        ok("bpf" in m.sh("cat /sys/kernel/security/lsm").split(","), f"{name}: bpf in the LSM list after the restart")
        m.service(True)
        m.round()
        m.round()
        ks = inventory(dev)
        ok(ks.get("bpf_lsm") == "active", f"{name}: BPF LSM active now ({ks.get('bpf_lsm')}, {ks.get('detail')})")
        ok(control(ks, "app_control_exec").get("mechanism") == "ebpf", f"{name}: the block list runs in eBPF now")
        r, how = refused(m, "/opt/blockme")
        ok(r, f"{name}: the listed program is still refused ({how})")
        has_bpf = True

    # 4. USB read-only, even against root
    assign([appctl(ebpf_boot=not ("bpf" in lsms.split(","))), {"type": USB, "value": {"mode": "enforce", "storage": "read_only"}}])
    m.round()
    m.plug(1, U.SERIAL1)
    ok(m.wait_disks([U.SERIAL1]), f"{name}: read-only: the stick is let in")
    m.round()
    disk = m.sh("lsblk -dnpo NAME,TRAN | awk '$2==\"usb\"{print $1}'")
    ok(m.sh(f"blockdev --getro {disk}") == "1", f"{name}: read-only: its disk is read-only")
    m.sh(f"blockdev --setrw {disk}")
    wrote = "ok" in m.sh(f"dd if=/dev/zero of={disk} bs=512 count=1 oflag=direct 2>/dev/null && echo ok")
    ok(not wrote, f"{name}: read-only: a write fails even after root's blockdev --setrw")
    ks = inventory(dev)
    ok(control(ks, "usb_write_block").get("mechanism") == "ebpf", f"{name}: the USB write block runs in eBPF ({control(ks, 'usb_write_block')})")
    m.unplug(1)

    # 5. dropped
    assign([])
    m.round()
    m.round()
    ok(not refused(m, "/opt/blockme")[0], f"{name}: dropped: the program runs again")
    if not ("bpf" in lsms.split(",")):
        grub = m.sh("cat /etc/default/grub.d/*mydm* 2>/dev/null; grep -h lsm= /etc/default/grub 2>/dev/null")
        ok("bpf" not in grub, f"{name}: dropped: the lsm= change taken out again ({grub[-160:]!r})")
    m.service(False)


def main():
    args = sys.argv[1:]
    if args == ["--down"]:
        U.down()
        return
    if args == ["build"]:
        build()
        return
    if any(a not in U.OS for a in args):
        sys.exit(__doc__)
    os.makedirs(U.LAB, exist_ok=True)
    admin = os.path.join(U.LAB, "admin.txt")
    if not os.path.exists(admin):
        with open(admin, "w") as f:
            f.write(os.urandom(32).hex())
    U.ADMIN = open(admin).read().strip()
    gateway = "10.0.2.2"
    try:
        U.down()
        for f in ("root-1.json", "root-ca.json"):
            if os.path.exists(os.path.join(U.LAB, f)):
                os.remove(os.path.join(U.LAB, f))
        wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {U.DB} OWNER mdm'")
        wsl(f"podman run -d --name {U.CT} --network host -v {U.VOL}:/target:ro -v {U.wslpath(U.ROOT)}:/src "
            "docker.io/library/debian:bookworm sleep infinity")
        run(U.CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
                  "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
        wsl(f"podman run -d --name {U.QEMU} --network host --device /dev/kvm -v {U.VOL}:/target:ro "
            f"-v {U.wslpath(U.IMAGES)}:/images:ro docker.io/library/debian:bookworm sleep infinity")
        run(U.QEMU, "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "
                    "qemu-system-x86 qemu-utils ovmf genisoimage openssh-client socat procps >/dev/null 2>&1; mkdir -p /root/.ssh")
        import base64
        kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{U.DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
        run(U.CT, f"{env} MDM_API_LISTEN=127.0.0.1:{API_PORT} MDM_ADMIN_TOKENS={U.ADMIN} MDM_DEFAULT_FEEDS=none "
                  f"MDM_APP_UPDATES_TICK_SECS=0 MDM_PUBLIC_URL=http://{gateway}:{DEVICE_PORT} nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
        run(U.CT, f"{env} MDM_DEVICE_LISTEN=127.0.0.1:{DEVICE_PORT} nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
        up = False
        for _ in range(60):
            up = "v1" in run(U.CT, f"curl -fsS {U.API}/api/versions")
            if up:
                break
            time.sleep(2)
        ok(up, "branch test server up")
        print("  ", run(U.CT, f"cd /src && API={U.API} ADMIN={U.ADMIN} LAB=.lab-ebpf KEYTOOL=/opt/st/mdm-keytool "
                              "sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
        for name in args or ["rocky", "ubuntu"]:
            try:
                machine_run(name, gateway)
            except Exception as e:  # noqa: BLE001
                ok(False, f"{name}: stopped by {e!r}")
    finally:
        if "KEEP" not in os.environ:
            U.down()
        print(f"{U.passed}/{U.passed + U.failed} passed", flush=True)
        sys.exit(1 if U.failed else 0)


if __name__ == "__main__":
    main()
