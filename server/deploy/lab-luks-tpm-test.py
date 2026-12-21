# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: the TPM unlock of an encrypted Linux system drive (mdm.disk_encryption@1, contract
§22) together with the two disk encryption recipes of automatic setup (mdm.device_setup@1,
§48: `systemd-cryptsetup` and `tpm2-tools`), on a KVM machine with a software TPM 2.0.

    python server/deploy/lab-luks-tpm-test.py build            # in rust:1-bookworm
    python server/deploy/lab-luks-tpm-test.py [ubuntu rocky]
    python server/deploy/lab-luks-tpm-test.py --down

The server (mdm-api 18900, mdm-device 18901, database mdm_lukstpm_lab) runs in one container on the
Podman machine's network, QEMU and swtpm in another one that gets /dev/kvm and nothing else of the
host. The machines (UEFI, OVMF without Secure Boot) start from the Ubuntu 26.04 and Rocky 10 cloud
images in E:/VirtualMachines/mydm-lab/images (IMAGES overrides). A cloud image has no encrypted
drive, so the script first moves the root file system onto a LUKS2 volume on a second disk, the
way an installer lays it out (EFI and /boot plain, the root encrypted, opened by /etc/crypttab in a
dracut start-up image), and types the passphrase on the serial port at every start until the TPM
unlock is in place. Run `build` through scripts/with-build-lock.ps1. Checks on each:

1. the machine starts from the encrypted root after the passphrase, has a TPM, and lacks the
   packages the recipes install (Ubuntu: `systemd-cryptsetup` is taken out again after the first
   encrypted start, so that recipe has something to do; Rocky 10 has both already: systemd brings
   `systemd-cryptenroll` and its dracut requires `tpm2-tools`, so there the recipes stay idle);
2. mode `report`: nothing is installed and the readiness report names the missing recipes;
3. mode `auto`: the packages are installed in one round, and the agent asks for the drive's
   passphrase only (TPM without a PIN), through the local socket as the tray does;
4. a wrong passphrase is refused; the right one enrols the TPM (systemd-tpm2 token, `tpm2-device=auto`
   in /etc/crypttab, dracut's tpm2-tss module in the start-up image) and escrows a recovery key in
   its own key slot;
5. after a restart the drive opens with the TPM, nothing is typed, and the setting is compliant;
   the passphrase still opens the drive;
6. the setting dropped: tpm2-tools and systemd-cryptsetup stay while the drive opens with the TPM,
   the start-up image still builds and the machine still starts with the TPM.

Prints PASS / FAIL lines and a total; removes its containers and database at the end (KEEP=1 not).
"""
import base64
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LAB = os.path.join(ROOT, ".lab-lukstpm")
IMAGES = os.environ.get("IMAGES", "E:/VirtualMachines/mydm-lab/images")
API = "http://127.0.0.1:18900"
DB = "mdm_lukstpm_lab"
CT = "mydm-lukstpm"
QEMU = "mydm-lukstpm-qemu"
VOL = "mydm-lukstpm-target"
D = "/var/lib/lukstpm-agent"
AGENT = f"/opt/mdm-agent --dir {D}"
SOCK = "/run/mdm/agent.sock"
SSH_PORT = 18902
# Lab passphrase of the test drive, made fresh for every run.
PASS = base64.b32encode(os.urandom(15)).decode().lower()
OS = {
    "ubuntu": "ubuntu-26.04-server-cloudimg-amd64.img",
    "rocky": "Rocky-10-GenericCloud-Base.latest.x86_64.qcow2",
}
SETTING = "mdm.disk_encryption@1"
ENCRYPT = {"type": SETTING, "value": {"require_encryption": True, "require_tpm": True, "startup_unlock": "tpm",
                                      "escrow_recovery_key": True}}
passed = failed = 0


def ok(cond, what):
    global passed, failed
    passed += bool(cond)
    failed += not cond
    print(("PASS: " if cond else "FAIL: ") + what, flush=True)


def wsl(cmd, timeout=900, stdin=None):
    # Bytes in, so Windows doesn't turn the scripts' line ends into CR LF on the way to sh.
    r = subprocess.run(["wsl", "-d", "podman-machine-default", "-u", "root", "-e", "sh", "-c", cmd],
                       capture_output=True, timeout=timeout, input=stdin.encode() if stdin is not None else None)
    return (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r\n", "\n").strip()


def run(ct, cmd, timeout=900, stdin=None):
    return wsl(f"podman exec -i {ct} sh -c {shlex.quote(cmd)}", timeout, stdin if stdin is not None else "")


def wslpath(p):
    p = os.path.abspath(p).replace("\\", "/")
    return "/mnt/" + p[0].lower() + p[2:]


def build():
    print(wsl(f"nice -n 10 podman run --rm -e CARGO_BUILD_JOBS=2 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/target "
              f"-v {wslpath(ROOT)}:/src -v mydm-cargo:/usr/local/cargo/registry -v {VOL}:/target "
              f"-w /src/server docker.io/library/rust:1-bookworm "
              f"sh -c 'cargo build --locked -p mdm-api -p mdm-device -p mdm-keytool -p mdm-agent --bins 2>&1 | tail -5'",
              timeout=10800))


def down():
    wsl(f"podman rm -f {CT} {QEMU} >/dev/null 2>&1; "
        f"podman exec mdm-db psql -U mdm -d mdm -c 'DROP DATABASE IF EXISTS {DB} WITH (FORCE)'")


def api(path, body=None, method=None):
    req = urllib.request.Request(API + "/api/v1" + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read().decode(errors="replace")[:300]}


def line(out, kind=SETTING.split("@")[0]):
    return next((ln.strip() for ln in out.splitlines() if kind in ln), out[-200:])


# Runs in the machine as root, from its plain cloud image root: puts the root file system on a
# LUKS2 volume on /dev/vdb, opened through /etc/crypttab by a dracut start-up image. The
# passphrase is in /root/pp (no newline), removed at the end. $1 is the distribution family.
ENCRYPT_ROOT = r"""set -eu
fam=$1
findmnt -n /boot >/dev/null || { echo "no separate /boot: this layout is not supported"; exit 1; }
if [ "$fam" = debian ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q >/dev/null
  # An encrypted Ubuntu install has these; systemd-cryptsetup opens crypttab in a systemd initrd.
  apt-get install -y -q --no-install-recommends cryptsetup-bin systemd-cryptsetup dracut rsync >/dev/null
else
  dnf -y -q install cryptsetup rsync dracut >/dev/null
fi
sfdisk -q /dev/vdb <<EOF
label: gpt
type=linux
EOF
udevadm settle
cryptsetup luksFormat -q --type luks2 --key-file=/root/pp /dev/vdb1
uuid=$(cryptsetup luksUUID /dev/vdb1)
if [ "$fam" = debian ]; then name=dm_crypt-0; else name=luks-$uuid; fi
cryptsetup open --key-file=/root/pp /dev/vdb1 "$name"
fs=$(findmnt -n -o FSTYPE /)
if [ "$fs" = xfs ]; then mkfs.xfs -q "/dev/mapper/$name"; else mkfs.ext4 -q "/dev/mapper/$name"; fi
fsuuid=$(blkid -s UUID -o value "/dev/mapper/$name")
mount "/dev/mapper/$name" /mnt
rsync -aAXH --one-file-system --exclude=/root/pp / /mnt/
awk -v u="UUID=$fsuuid" '$2 == "/" && $1 !~ /^#/ {$1 = u} {print}' /etc/fstab > /mnt/etc/fstab
if [ "$fam" = debian ]; then
  echo "$name UUID=$uuid none luks,discard" > /mnt/etc/crypttab
else
  echo "$name UUID=$uuid none discard" > /mnt/etc/crypttab
fi
chmod 600 /mnt/etc/crypttab
printf 'add_dracutmodules+=" crypt "\n' > /mnt/etc/dracut.conf.d/10-lab-crypt.conf
for d in dev proc sys run boot; do mount --bind /$d /mnt/$d; done
if findmnt -n /boot/efi >/dev/null; then mount --bind /boot/efi /mnt/boot/efi; fi
for k in $(ls /mnt/lib/modules); do
  if [ "$fam" = debian ]; then chroot /mnt dracut -q -f /boot/initrd.img-$k $k; else chroot /mnt dracut -q -f --kver $k; fi
done
if [ "$fam" = debian ]; then
  # The cloud image first starts without an initrd, from the root partition's PARTUUID.
  rm -f /mnt/etc/default/grub.d/40-force-partuuid.cfg
  chroot /mnt update-grub 2>&1 | tail -1
else
  chroot /mnt grubby --update-kernel=ALL --remove-args=root --args="root=UUID=$fsuuid rd.luks.uuid=$uuid"
  if [ -f /mnt/etc/kernel/cmdline ]; then
    sed -i "s|root=[^ ]*|root=UUID=$fsuuid rd.luks.uuid=$uuid|" /mnt/etc/kernel/cmdline
  fi
  touch /mnt/.autorelabel
fi
grep -rhs -m1 -o "root=[^ ]*" /boot/grub/grub.cfg /boot/loader/entries/*.conf | head -1
for d in boot/efi boot run sys proc dev; do umount /mnt/$d 2>/dev/null || true; done
umount /mnt
cryptsetup close "$name"
rm -f /root/pp
echo encrypted
"""

CLIENT = r"""import json,socket,sys
req=json.loads(sys.stdin.read())
s=socket.socket(socket.AF_UNIX);s.connect('%s');s.sendall(json.dumps(req).encode()+b'\n')
b=b''
while not b.endswith(b'\n'):
  c=s.recv(65536)
  if not c: break
  b+=c
print(b.decode().strip())""" % SOCK


class Machine:
    def __init__(self, name):
        self.name = name
        self.fam = "debian" if name == "ubuntu" else "rhel"
        image = OS[name]
        run(QEMU, "pkill qemu-system; pkill swtpm; sleep 1; rm -rf /vm; mkdir -p /vm/seed /vm/tpm")
        print(run(QEMU, f"qemu-img convert -O qcow2 /images/{image} /vm/disk.qcow2 && qemu-img resize -q /vm/disk.qcow2 12G && "
                        "qemu-img create -q -f qcow2 /vm/root.qcow2 12G; ls -la /vm/disk.qcow2", 1800))
        run(QEMU, "test -f /root/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519")
        key = run(QEMU, "cat /root/.ssh/id_ed25519.pub")
        user = f"#cloud-config\ndisable_root: false\nusers:\n  - name: root\n    ssh_authorized_keys: ['{key}']\n"
        run(QEMU, "cat > /vm/seed/user-data", stdin=user)
        run(QEMU, f"printf 'instance-id: {name}\\nlocal-hostname: vm-{name}\\n' > /vm/seed/meta-data; "
                  "cd /vm/seed && genisoimage -quiet -output /vm/seed.iso -volid cidata -joliet -rock user-data meta-data; "
                  "cp /usr/share/OVMF/OVMF_VARS_4M.fd /vm/vars.fd")
        # A TPM 2.0 that lives as long as the container: a restart of the machine keeps it.
        out = run(QEMU, "swtpm socket --tpm2 --tpmstate dir=/vm/tpm --ctrl type=unixio,path=/vm/swtpm.sock "
                        "--daemon --log file=/vm/swtpm.log")
        out += run(QEMU, "qemu-system-x86_64 -daemonize -pidfile /vm/pid -machine q35,accel=kvm -cpu host -smp 2 -m 2048 "
                         "-display none -vga std "
                         "-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd "
                         "-drive if=pflash,format=raw,file=/vm/vars.fd "
                         "-chardev socket,id=chrtpm,path=/vm/swtpm.sock -tpmdev emulator,id=tpm0,chardev=chrtpm "
                         "-device tpm-tis,tpmdev=tpm0 "
                         "-drive file=/vm/disk.qcow2,if=virtio -drive file=/vm/root.qcow2,if=virtio "
                         "-drive file=/vm/seed.iso,if=virtio,format=raw,readonly=on "
                         f"-netdev user,id=n0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22 -device virtio-net-pci,netdev=n0 "
                         "-chardev socket,id=s0,path=/vm/serial.sock,server=on,wait=off,logfile=/vm/serial.log -serial chardev:s0")
        if out:
            print("  ", out[-300:])
        self.typed = 0
        self.wait()

    def sh(self, cmd, timeout=900, stdin=None):
        return run(QEMU, f"ssh -q -p {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "
                         f"root@127.0.0.1 {shlex.quote(cmd)}", timeout, stdin)

    def port(self):
        return run(QEMU, "tr -d '\\000' < /vm/serial.log")

    def asked(self):
        """Times the start-up image asked for the passphrase since the log was cleared."""
        return self.port().count("passphrase for")

    def wait(self, boot=None, type_passphrase=False, seconds=420):
        """Wait for SSH in a new boot. With type_passphrase, answer the start-up image's prompt
        on the serial port, as a person at the console would."""
        end = time.time() + seconds
        while time.time() < end:
            if type_passphrase and self.asked() > self.typed:
                run(QEMU, "socat -t2 - UNIX-CONNECT:/vm/serial.sock", stdin=PASS + "\r")
                self.typed += 1
            b = self.sh("cat /proc/sys/kernel/random/boot_id")
            if len(b) == 36 and b != boot:
                self.sh("cloud-init status --wait >/dev/null 2>&1; systemctl is-system-running --wait >/dev/null 2>&1")
                return True
            time.sleep(3)
        return False

    def reboot(self, type_passphrase=False):
        """Restart with an empty port log; True when the machine is back."""
        boot = self.sh("cat /proc/sys/kernel/random/boot_id")
        run(QEMU, ": > /vm/serial.log")
        self.typed = 0
        self.sh("sync; systemctl reboot")
        time.sleep(5)
        return self.wait(boot, type_passphrase)

    def encrypt(self):
        self.sh("umask 077; cat > /root/pp", stdin=PASS)
        out = self.sh(f"sh -s {self.fam}", 1800, stdin=ENCRYPT_ROOT)
        print("  ", " | ".join(out.splitlines()[-3:]))
        if "encrypted" not in out.splitlines():
            raise RuntimeError("moving the root onto LUKS failed: " + out[-600:])
        # The plain root on the first disk must not be found by its label again.
        self.sh("old=$(blkid -L cloudimg-rootfs) && e2label $old cloudimg-old; true")
        # On Rocky SELinux relabels the copied root on its first start and restarts by itself
        # first: the wait answers both prompts.
        if not self.reboot(type_passphrase=True):
            raise RuntimeError("the encrypted root did not start; its port said: " + self.port()[-800:])

    def root(self):
        """(LUKS device under /, its header as JSON)."""
        dev = self.sh("lsblk -nrpso NAME,TYPE,FSTYPE $(findmnt -no SOURCE /) | awk '$3 == \"crypto_LUKS\" {print $1; exit}'")
        meta = self.sh(f"cryptsetup luksDump --dump-json-metadata {dev} 2>/dev/null")
        try:
            return dev, json.loads(meta)
        except ValueError:
            return dev, {}

    def opens(self, secret):
        dev, _ = self.root()
        return "yes" in self.sh(f"cryptsetup open --test-passphrase --key-file=- {dev} 2>/dev/null && echo yes || echo no",
                                stdin=secret).split()

    def has(self, path):
        return self.sh(f"test -e {path} && echo yes || echo no") == "yes"

    def sync(self):
        return self.sh(f"NO_COLOR=1 {AGENT} sync 2>&1")

    def sock(self, req):
        out = self.sh("python3 /opt/call.py", stdin=json.dumps(dict(req, v=1)))
        try:
            return json.loads(out.splitlines()[-1])
        except (ValueError, IndexError):
            return {"result": "client", "message": out[-300:]}

    def service(self, on):
        if on:
            self.sh(f"systemd-run --unit=mydm-lab-agent -E NO_COLOR=1 {AGENT} run >/dev/null 2>&1")
            for _ in range(30):
                if self.has(SOCK):
                    return
                time.sleep(1)
        else:
            self.sh("systemctl stop mydm-lab-agent 2>/dev/null; systemctl reset-failed mydm-lab-agent 2>/dev/null; true")


def tokens(meta):
    return sorted(t.get("type", "") for t in (meta.get("tokens") or {}).values())


def machine_run(name, gateway):
    print(f"--- {name}", flush=True)
    m = Machine(name)
    m.encrypt()
    dev, meta = m.root()
    ok(dev.startswith("/dev/vdb") and meta.get("keyslots"), f"{name}: starts from the LUKS2 root ({dev}) after the passphrase")
    ok(m.has("/sys/class/tpm/tpm0"), f"{name}: has a TPM")
    if m.fam == "debian":
        # A systemd initrd needs it to open the drive: the start-up image made above keeps it,
        # but the system no longer has it, so the recipe has something to do.
        m.sh("DEBIAN_FRONTEND=noninteractive apt-get remove -y -q systemd-cryptsetup >/dev/null 2>&1; "
             "apt-get remove -y -q tpm2-tools >/dev/null 2>&1; true")
    want = ["tpm2-tools", "systemd-cryptsetup"] if m.fam == "debian" else []
    if want:
        ok(not m.has("/usr/bin/tpm2") and not m.has("/usr/bin/systemd-cryptenroll"),
           f"{name}: starts without {' and '.join(want)}")
    else:
        # Rocky 10's dracut requires `(tpm2-tools if tpm2-tss)` and systemd has
        # systemd-cryptenroll: neither recipe has anything to do (removing tpm2-tools takes
        # dracut with it).
        ok(m.has("/usr/bin/tpm2") and m.has("/usr/bin/systemd-cryptenroll") and m.has("/usr/bin/dracut"),
           f"{name}: has tpm2-tools (with dracut) and systemd-cryptenroll already")

    run(QEMU, f"scp -q -P {SSH_PORT} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
              "/target/debug/mdm-agent root@127.0.0.1:/opt/mdm-agent")
    m.sh("cat > /opt/call.py", stdin=CLIENT)
    group = api("/device-groups", {"name": f"LUKS {name}"})["id"]
    policy = api("/policies", {"name": f"LUKS {name}"})["id"]

    def assign(settings):
        v = api(f"/policies/{policy}/versions", {"settings": settings})
        if "http_error" in v:
            raise RuntimeError(f"publishing: {v}")
        api(f"/device-groups/{group}/policies",
            {"assignments": [{"policy_id": policy, "version": v["version"], "priority": 10}]}, "PUT")

    def setup(mode):
        return {"type": "mdm.device_setup@1", "value": {"mode": mode}}

    # 2. report
    assign([ENCRYPT, setup("report")])
    t = api("/enrollment-tokens", {"platform": "linux", "device_group_id": group})["token"]
    m.sh("umask 077; cat > /root/token", stdin=t + "\n")
    out = m.sh(f"{AGENT} enroll --server http://{gateway}:18901 --token-file /root/token --allow-http 2>&1; rm -f /root/token")
    out += m.sync()
    dev_id = next((d["id"] for d in api("/devices?hide_retired=true")["items"] if d.get("device_group_id") == group), None)
    ok(dev_id is not None, f"{name}: enrolled")
    if dev_id is None:
        raise RuntimeError(out[-300:])

    def recipes():
        r = api(f"/devices/{dev_id}/readiness")
        s = next((s for s in r.get("settings", []) if s.get("type") == SETTING), {})
        return s.get("state"), {o.get("recipe"): o.get("recipe_state") for o in s.get("outcomes", []) if o.get("recipe")}

    print("  ", line(out))
    st, rs = recipes()
    ok((not want or not m.has("/usr/bin/tpm2")) and all(rs.get(r) == "missing" for r in want),
       f"{name}: report installs nothing, readiness names what is missing ({st}, {rs})")

    # 3. auto
    assign([ENCRYPT, setup("auto")])
    out = m.sync()
    print("  ", line(out))
    print("  ", line(out, "mdm.device_setup"))
    ok(m.has("/usr/bin/tpm2") and m.has("/usr/bin/systemd-cryptenroll"),
       f"{name}: {' and '.join(want) or 'nothing'} installed in one round")
    st, rs = recipes()
    ok(all(v in ("ready", "not_needed") for v in rs.values()) and all(rs.get(r) == "ready" for r in want),
       f"{name}: readiness says the recipes are ready ({st}, {rs})")
    m.service(True)
    status = m.sock({"op": "status"}).get("status") or {}
    ask = status.get("startup_pin") or {}
    ok(ask.get("passphrase") is True and ask.get("pin") is False,
       f"{name}: the tray is asked for the drive's passphrase only ({ask})")

    # 4. passphrase
    r = m.sock({"op": "set_startup_pin", "passphrase": "not-" + PASS})
    ok(r.get("result") != "ok" and not r.get("startup_pin_set"), f"{name}: a wrong passphrase is refused ({r.get('message', r)})")
    r = m.sock({"op": "set_startup_pin", "passphrase": PASS})
    ok(r.get("startup_pin_set") is True, f"{name}: the right passphrase is taken ({r.get('message', r.get('result'))})")
    # The round enrols the token, then rebuilds the start-up image (about a minute): wait for
    # both before the service is stopped.
    done = False
    for _ in range(60):
        done = "TPM unlock enrolled" in m.sh("journalctl -u mydm-lab-agent -o cat --no-pager")
        if done:
            break
        time.sleep(5)
    ok(done, f"{name}: the round that enrols the TPM ends")
    _, meta = m.root()
    ok("systemd-tpm2" in tokens(meta), f"{name}: TPM unlock enrolled ({tokens(meta)})")
    tab = m.sh("cat /etc/crypttab")
    ok("tpm2-device=auto" in tab, f"{name}: /etc/crypttab names the TPM ({tab})")
    image = m.sh("f=/boot/initrd.img-$(uname -r); [ -e $f ] || f=/boot/initramfs-$(uname -r).img; "
                 "lsinitrd $f 2>/dev/null | grep -c -e 'libtss2-esys' -e 'libcryptsetup-token-systemd-tpm2'")
    ok(image.isdigit() and int(image) >= 2, f"{name}: the start-up image has the TPM libraries ({image})")
    account = None
    for _ in range(24):
        accounts = (api(f"/devices/{dev_id}/credentials") or {}).get("accounts") or []
        account = next((a for a in accounts if str(a.get("account", "")).startswith("luks:")
                        and a.get("current_counter") is not None), None)
        if account:
            break
        time.sleep(5)
    ok(account is not None, f"{name}: a recovery key is in the vault ({account and account.get('account')})")
    _, meta = m.root()
    # The passphrase, the recovery key and the TPM: three key slots (viewing the recovery key
    # needs a console account's second factor, so it isn't tried here).
    ok(len(meta.get("keyslots") or {}) == 3, f"{name}: the drive has three key slots ({sorted((meta.get('keyslots') or {}).keys())})")
    m.service(False)
    print("   agent:", m.sh("journalctl -u mydm-lab-agent -o cat --no-pager | grep -i -e luks -e tpm -e 'disk enc' | tail -4"))

    # 5. restart with the TPM
    back = m.reboot(type_passphrase=False)
    ok(back and m.asked() == 0, f"{name}: starts with the TPM, nothing typed")
    if not back:
        print("   port:", m.port()[-800:])
        m.wait(None, type_passphrase=True)
    out = m.sync()
    ok("Compliant" in line(out), f"{name}: compliant ({line(out)})")
    ok(m.opens(PASS), f"{name}: the passphrase still opens the drive")

    # 6. dropped
    assign([setup("auto")])
    out = m.sync()
    print("  ", line(out, "mdm.device_setup"))
    left = [p for p in ("/usr/bin/tpm2", "/usr/bin/systemd-cryptenroll") if m.has(p)]
    print("   left on the machine:", left, m.sh("ls /etc/dracut.conf.d"))
    build_out = m.sh("out=$(dracut -f 2>&1); echo rc=$?; echo \"$out\" | tail -3")
    ok(build_out.startswith("rc=0"), f"{name}: the start-up image still builds once the setting is gone ({build_out})")
    ok(m.has("/usr/bin/tpm2") and m.has("/usr/bin/systemd-cryptenroll"),
       f"{name}: the packages stay while the drive opens with the TPM ({left})")
    back = m.reboot(type_passphrase=True)
    ok(back and m.asked() == 0, f"{name}: and the machine still starts with the TPM (asked {m.asked()} times)")
    if not back:
        print("   port:", m.port()[-800:])


args = sys.argv[1:]
if args == ["--down"]:
    down()
    sys.exit(0)
if args == ["build"]:
    build()
    sys.exit(0)
if any(a not in OS for a in args):
    sys.exit(__doc__)
os.makedirs(LAB, exist_ok=True)
if not os.path.exists(os.path.join(LAB, "admin.txt")):
    with open(os.path.join(LAB, "admin.txt"), "w") as f:
        f.write(os.urandom(32).hex())
ADMIN = open(os.path.join(LAB, "admin.txt")).read().strip()
try:
    down()
    for f in ("root-1.json", "root-ca.json"):
        if os.path.exists(os.path.join(LAB, f)):
            os.remove(os.path.join(LAB, f))
    wsl(f"podman exec mdm-db psql -U mdm -d mdm -c 'CREATE DATABASE {DB} OWNER mdm'")
    # QEMU's user network reaches the Podman machine's loopback as 10.0.2.2.
    gateway = "10.0.2.2"
    wsl(f"podman run -d --name {CT} --network host -v {VOL}:/target:ro -v {wslpath(ROOT)}:/src "
        "docker.io/library/debian:bookworm sleep infinity")
    run(CT, "apt-get update -q >/dev/null && apt-get install -y -q curl >/dev/null 2>&1; mkdir -p /opt/st /tmp/content; "
            "for b in mdm-api mdm-device mdm-keytool; do cp /target/debug/$b /opt/st/; done")
    wsl(f"podman run -d --name {QEMU} --network host --device /dev/kvm -v {VOL}:/target:ro -v {wslpath(IMAGES)}:/images:ro "
        "docker.io/library/debian:trixie sleep infinity")
    run(QEMU, "apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "
              "qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools genisoimage openssh-client socat procps >/dev/null 2>&1; "
              "mkdir -p /root/.ssh")
    kek = "kek-1:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    env = f"MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/{DB} MDM_KEK={kek} MDM_CONTENT_DIR=/tmp/content RUST_LOG=info"
    run(CT, f"{env} MDM_API_LISTEN=127.0.0.1:18900 MDM_ADMIN_TOKENS={ADMIN} MDM_DEFAULT_FEEDS=none MDM_APP_UPDATES_TICK_SECS=0 "
            f"MDM_PUBLIC_URL=http://{gateway}:18901 nohup /opt/st/mdm-api > /tmp/api.log 2>&1 &")
    run(CT, f"{env} MDM_DEVICE_LISTEN=127.0.0.1:18901 nohup /opt/st/mdm-device > /tmp/device.log 2>&1 &")
    up = False
    for _ in range(60):
        up = "v1" in run(CT, f"curl -fsS {API}/api/versions")
        if up:
            break
        time.sleep(2)
    ok(up, "branch test server up")
    print("  ", run(CT, f"cd /src && API={API} ADMIN={ADMIN} LAB=.lab-lukstpm KEYTOOL=/opt/st/mdm-keytool sh server/deploy/lab-setup.sh 2>&1 | tail -1"))
    for name in args or list(OS):
        try:
            machine_run(name, gateway)
        except Exception as e:  # noqa: BLE001 - a lab run reports and goes on
            ok(False, f"{name}: {e}")
finally:
    if os.environ.get("KEEP") != "1":
        down()
    print(f"{passed} passed, {failed} failed", flush=True)
sys.exit(1 if failed else 0)
