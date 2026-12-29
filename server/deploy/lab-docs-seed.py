#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: give the demo-mode lab server a fleet worth screenshotting for the user guides in docs/.

Enrolls fictional devices through the public device API (no agent runs), modelled on real hardware
and current OS releases (MODELS; owner, 6 Dec 2026: "update the lab setup to use more accurate
fictional devices"): Windows, Linux, FreeBSD and Android, each with an inventory (hardware, OS,
network, apps, security tools, containers, Windows devices for the driver lookups), and assigns them
to the demo groups and device users. Everything else (apps, policies, scripts, web apps, a site, app
lists) comes from demo mode (MDM_DEMO=1), which never adds devices. Names and serials are made up;
addresses are from the documentation ranges (192.0.2.0/24, 2001:db8::/32, MAC 00:00:5E:00:53:xx).

Against the lab container on a demo database (TODO.md "Screenshots for every feature"):
    python server/deploy/lab-docs-seed.py
API (default http://127.0.0.1:8080/api/v1), DEVICE_API (http://127.0.0.1:8081/device/v1) and LAB
(the folder with admin.txt: this checkout's .lab, else the main checkout's) can be overridden.
"""
import datetime
import json
import os
import sys
import urllib.error
import urllib.request
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.environ.get("LAB") or next(
    (d for d in (os.path.join(ROOT, ".lab"), os.path.join(ROOT, "..", "mydm", ".lab")) if os.path.isfile(os.path.join(d, "admin.txt"))),
    os.path.join(ROOT, ".lab"),
)
API = os.environ.get("API", "http://127.0.0.1:8080/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:8081/device/v1")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
NOW = datetime.datetime.now(datetime.timezone.utc)


def iso(days=0, hours=0):
    return (NOW - datetime.timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def req(method, url, body=None, bearer=TOKEN, ok_codes=(200, 201, 202, 204)):
    h = {"Authorization": "Bearer " + bearer} if bearer else {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r) as resp:
            t = resp.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        msg = e.read().decode(errors="replace")
        raise SystemExit(f"{method} {url}: {e.code} {msg}")


def api(method, path, body=None):
    return req(method, API + path, body)


def soft(method, path, body=None):
    """An admin call whose failure only skips that part of the seed."""
    try:
        return api(method, path, body)
    except SystemExit as e:
        print("skipped:", e)
        return None


WIN_APPS = [
    ("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov"),
    ("Adobe Acrobat Reader (64-bit)", "24.005.20320", "Adobe"),
    ("Cisco Secure Client - AnyConnect VPN", "5.1.6.103", "Cisco Systems, Inc."),
    ("Google Chrome", "131.0.6778.86", "Google LLC"),
    ("Microsoft 365 Apps for enterprise - en-us", "16.0.18129.20158", "Microsoft Corporation"),
    ("Microsoft Edge", "131.0.2903.70", "Microsoft Corporation"),
    ("Microsoft OneDrive", "24.226.1110.0004", "Microsoft Corporation"),
    ("Microsoft Teams", "24295.605.3225.8804", "Microsoft Corporation"),
    ("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.42.34433", "14.42.34433.0", "Microsoft Corporation"),
    ("Mozilla Firefox (x64 en-US)", "133.0", "Mozilla"),
    ("Notepad++ (64-bit x64)", "8.7.1", "Notepad++ Team"),
    ("VLC media player", "3.0.21", "VideoLAN"),
    ("Zoom Workplace (64-bit)", "6.2.11", "Zoom Video Communications, Inc."),
    ("MyDM Agent", "26.12.26", "MyDM contributors"),
]
WIN_EXTRA = {
    "FIN": [
        ("Microsoft Power BI Desktop (x64)", "2.138.1452.0", "Microsoft Corporation"),
        ("SAP GUI for Windows 8.00 Patchlevel 9", "8.00.9", "SAP SE"),
        ("KeePassXC", "2.7.9", "KeePassXC Team"),
    ],
    "ENG": [
        ("Microsoft Visual Studio Code", "1.95.3", "Microsoft Corporation"),
        ("Git", "2.47.1", "The Git Development Community"),
        ("Python 3.12.8 (64-bit)", "3.12.8150.0", "Python Software Foundation"),
        ("Node.js", "22.12.0", "Node.js Foundation"),
        ("Podman Desktop", "1.14.2", "Red Hat"),
        ("PuTTY release 0.82 (64-bit)", "0.82.0.0", "Simon Tatham"),
        ("WinMerge 2.16.44.0 x64", "2.16.44.0", "Thingamahoochie Software"),
        ("FreeCAD 1.0.0", "1.0.0", "FreeCAD Team"),
        ("LibreOffice 24.8.3.2", "24.8.3.2", "The Document Foundation"),
    ],
    "SALES": [
        ("Slack (Machine - MSI)", "4.41.105", "Slack Technologies Inc."),
        ("Grammarly for Windows", "1.2.112.1557", "Grammarly"),
        ("Greenshot 1.2.10.6", "1.2.10.6", "Greenshot"),
    ],
    "LOBBY": [],
}
LINUX_APPS = [
    ("bash", "5.2.21-2ubuntu4", "Ubuntu Developers"),
    ("chromium", "131.0.6778.85-0ubuntu0.24.04.1", "Ubuntu Developers"),
    ("curl", "8.5.0-2ubuntu10.5", "Ubuntu Developers"),
    ("firefox", "1:1snap1-0ubuntu5", "Ubuntu Developers"),
    ("flatpak", "1.14.6-1ubuntu0.1", "Ubuntu Developers"),
    ("gnome-shell", "46.0-0ubuntu6~24.04.4", "Ubuntu Developers"),
    ("htop", "3.3.0-4build1", "Ubuntu Developers"),
    ("keepassxc", "2.7.6+dfsg.1-1build3", "Ubuntu MOTU Developers"),
    ("libreoffice-writer", "4:24.2.7-0ubuntu0.24.04.1", "Ubuntu Developers"),
    ("mydm-agent", "26.12.26", "MyDM contributors"),
    ("mydm-agent-desktop", "26.12.26", "MyDM contributors"),
    ("network-manager", "1.46.0-1ubuntu2.2", "Ubuntu Developers"),
    ("openssh-server", "1:9.6p1-3ubuntu13.5", "Ubuntu Developers"),
    ("thunderbird", "2:1snap1-0ubuntu3", "Ubuntu Developers"),
    ("vlc", "3.0.20-3build6", "Ubuntu MOTU Developers"),
]
LINUX_DEV = [
    ("build-essential", "12.10ubuntu1", "Ubuntu Developers"),
    ("code", "1.95.3-1731513102", "Microsoft Corporation"),
    ("geany", "2.0-1", "Ubuntu MOTU Developers"),
    ("git", "1:2.43.0-1ubuntu7.1", "Ubuntu Developers"),
    ("golang-go", "2:1.22~2build1", "Ubuntu Developers"),
    ("meld", "3.22.2-1", "Ubuntu MOTU Developers"),
    ("nodejs", "18.19.1+dfsg-6ubuntu5", "Ubuntu Developers"),
    ("podman", "4.9.3+ds1-1ubuntu0.2", "Ubuntu Developers"),
    ("python3", "3.12.3-0ubuntu2", "Ubuntu Developers"),
    ("rustc", "1.75.0+dfsg0ubuntu1-0ubuntu7", "Ubuntu Developers"),
]
ROCKY_APPS = [
    ("bash", "5.1.8-9.el9", "Rocky Enterprise Software Foundation"),
    ("container-selinux", "2.232.1-1.el9_5", "Rocky Enterprise Software Foundation"),
    ("firewalld", "1.3.4-7.el9", "Rocky Enterprise Software Foundation"),
    ("htop", "3.3.0-1.el9", "Fedora Project"),
    ("mydm-agent", "26.12.26-1", "MyDM contributors"),
    ("nginx", "1.20.1-20.el9_5.1", "Rocky Enterprise Software Foundation"),
    ("openssh-server", "8.7p1-43.el9", "Rocky Enterprise Software Foundation"),
    ("podman", "5.2.2-11.el9_5", "Rocky Enterprise Software Foundation"),
    ("postgresql", "13.18-1.el9_5", "Rocky Enterprise Software Foundation"),
    ("python3", "3.9.21-1.el9_5", "Rocky Enterprise Software Foundation"),
    ("tmux", "3.2a-5.el9", "Rocky Enterprise Software Foundation"),
    ("vim-enhanced", "8.2.2637-21.el9", "Rocky Enterprise Software Foundation"),
]
ANDROID_APPS = [
    ("com.adobe.reader", "Adobe Acrobat Reader", "24.11.0.36248"),
    ("com.android.chrome", "Chrome", "131.0.6778.81"),
    ("com.google.android.apps.authenticator2", "Google Authenticator", "7.0"),
    ("com.microsoft.office.outlook", "Microsoft Outlook", "4.2446.0"),
    ("com.microsoft.teams", "Microsoft Teams", "1416/1.0.0.2024224301"),
    ("com.microsoft.skydrive", "OneDrive", "7.17.2"),
    ("com.slack", "Slack", "24.11.20.0"),
    ("com.zoom.videomeetings", "Zoom Workplace", "6.2.10.24860"),
    ("org.mozilla.firefox", "Firefox", "133.0"),
    ("org.fdroid.fdroid", "F-Droid", "1.20.0"),
    ("org.videolan.vlc", "VLC", "3.6.0"),
    ("net.yplo.mydm.agent", "MyDM", "26.12.26"),
]


# Hardware as the real models ship it (vendor, model, CPU as the OS names it, logical processors,
# memory GiB, disk as the OS sees it in GiB, serial number in the vendor's format). Serials are made
# up; MAC addresses come from the documentation range 00:00:5E:00:53:00/24 (RFC 7042).
MODELS = {
    "latitude-7450": ("Dell Inc.", "Latitude 7450", "Intel(R) Core(TM) Ultra 7 165U", 14, 16, 476),
    "z2-mini-g9": ("HP", "HP Z2 Mini G9 Workstation Desktop PC", "12th Gen Intel(R) Core(TM) i7-12700", 20, 64, 953),
    "x1-carbon-g12": ("LENOVO", "21KCCTO1WW", "Intel(R) Core(TM) Ultra 7 155U", 14, 32, 953),
    "eliteone-800-g8": ("HP", "HP EliteOne 800 G8 24 All-in-One PC", "11th Gen Intel(R) Core(TM) i5-11500", 12, 8, 238),
    "t14-g5-amd": ("LENOVO", "21MC0016US", "AMD Ryzen 7 PRO 8840U w/ Radeon 780M Graphics", 16, 32, 953),
    "optiplex-7020": ("Dell Inc.", "OptiPlex Micro 7020", "Intel(R) Core(TM) i5-14500T", 20, 16, 476),
    "vmware-vm": ("VMware, Inc.", "VMware20,1", "Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz", 4, 8, 99),
    "supermicro-e300": ("Supermicro", "SYS-E300-9D-8CN8TP", "Intel(R) Xeon(R) D-2146NT CPU @ 2.30GHz", 16, 64, 447),
}


def mac(n):
    return "00:00:5e:00:53:%02x" % (n % 256)


def apps(kind, rows):
    return [{"app_key": f"{kind}:{n}", "name": n, "version": v, "publisher": p, "source": "os"} for n, v, p in rows]


def defender(days):
    return {
        "product_key": "microsoft-defender",
        "name": "Microsoft Defender Antivirus",
        "vendor": "Microsoft",
        "categories": ["antimalware"],
        "version": "4.18.24090.11",
        "running": True,
        "enabled": True,
        "signatures": {"version": "1.421.312.0", "updated_at": iso(days), "up_to_date": days < 3},
        "sources": ["security_center", "defender"],
    }


def windows(name, serial, model, ip, days_sig=0, build="26200.7462", edition="Windows 11 Pro"):
    vendor, product, cpu, threads, ram, disk = MODELS[model]
    n = int(ip.split(".")[-1])
    return {
        "hardware": {
            "manufacturer": vendor,
            "model": product,
            "serial": serial,
            "cpu": cpu,
            "cpu_count": threads,
            "arch": "x86_64",
            "memory_bytes": ram << 30,
            "storage_bytes": disk << 30,
            "disks": [{"mount": "C:\\", "fs": "NTFS", "total_bytes": (disk - 1) << 30, "free_bytes": int(disk * 0.55) << 30, "removable": False}],
        },
        "os": {
            "platform": "windows",
            "hostname": name,
            "name": "Windows",
            "version": f"{edition} 25H2 (26200)",
            "os_version": f"10.0.{build}",
            "kernel": build.split(".")[0],
            "boot_time": int((NOW - datetime.timedelta(days=2)).timestamp()),
        },
        "network": {
            "interfaces": [
                {"name": "Ethernet", "mac": mac(n), "addresses": [ip + "/24", f"2001:db8:10::{n}/64"]}
            ]
        },
        "apps": apps("win", WIN_APPS + WIN_EXTRA.get(name.split("-")[0], [])),
        "security_tools": [defender(days_sig)],
        "security": {"firewall": True, "tpm_present": True, "secure_boot": True, "encryption": {"C:": "bitlocker_on"}},
        "pnp_devices": {
            "devices": [
                {
                    "instance_id": "PCI\\VEN_8086&DEV_7D45&SUBSYS_0B1A1028&REV_08\\3&11583659&0&10",
                    "name": "Intel(R) Arc(TM) Graphics",
                    "class": "Display",
                    "hardware_ids": ["PCI\\VEN_8086&DEV_7D45&SUBSYS_0B1A1028&REV_08", "PCI\\VEN_8086&DEV_7D45"],
                    "driver": {"inf": "oem12.inf", "provider": "Intel Corporation", "version": "31.0.101.5186", "date": "2024-01-11", "signer": "Microsoft Windows Hardware Compatibility Publisher"},
                },
                {
                    "instance_id": "PCI\\VEN_8086&DEV_272B&SUBSYS_00F48086&REV_1A\\4&2C0F5E1&0&00E3",
                    "name": "Intel(R) Wi-Fi 7 BE200 320MHz",
                    "class": "Net",
                    "hardware_ids": ["PCI\\VEN_8086&DEV_272B"],
                    "driver": {"inf": "oem7.inf", "provider": "Intel", "version": "23.60.0.10", "date": "2024-05-02", "signer": "Microsoft Windows Hardware Compatibility Publisher"},
                },
            ]
        },
        "mdm": {"agent_version": "26.12.26", "agent": "rust", "management_mode": "agent", "capabilities": ["unenroll_keep_settings", "update_agent_command"]},
    }


def linux(name, serial, model, distro, version, kernel, ip, containers=False):
    rows = ROCKY_APPS if distro == "Rocky" else LINUX_APPS + (LINUX_DEV if name.startswith("eng") else [])
    vendor, product, cpu, threads, ram, disk = MODELS[model]
    n = int(ip.split(".")[-1])
    nic = "ens192" if model == "vmware-vm" else "enp1s0f0" if vendor == "LENOVO" else "eno1"
    fs = "xfs" if distro == "Rocky" else "ext4"
    inv = {
        "hardware": {
            "manufacturer": vendor,
            "model": product,
            "serial": serial,
            "cpu": cpu,
            "cpu_count": threads,
            "arch": "x86_64",
            "memory_bytes": ram << 30,
            "storage_bytes": disk << 30,
            "disks": [
                {"mount": "/", "fs": fs, "total_bytes": (disk - 2) << 30, "free_bytes": int(disk * 0.6) << 30, "removable": False},
                {"mount": "/boot/efi", "fs": "vfat", "total_bytes": 1 << 30, "free_bytes": 1000 << 20, "removable": False},
            ],
        },
        "os": {
            "platform": "linux",
            "hostname": name,
            "name": distro,
            "version": version,
            "os_version": version.split(" ")[0],
            "kernel": kernel,
            "distribution": distro.lower(),
            "boot_time": int((NOW - datetime.timedelta(days=6)).timestamp()),
        },
        "network": {"interfaces": [{"name": nic, "mac": mac(n), "addresses": [ip + "/24", f"2001:db8:20::{n}/64"]}]},
        "apps": apps("rpm" if distro == "Rocky" else "deb", rows),
        "security_tools": [
            {
                "product_key": "clamav",
                "name": "ClamAV",
                "vendor": "Cisco Talos",
                "categories": ["antimalware"],
                "version": "1.0.7",
                "running": True,
                "enabled": True,
                "signatures": {"version": "27478", "updated_at": iso(1)},
                "sources": ["systemd", "package"],
            }
        ],
        "security": {"firewall": True, "tpm_present": model != "vmware-vm", "secure_boot": name != "eng-build-03", "encryption": {"/": "luks2"} if model != "vmware-vm" else {}, "selinux": "enforcing" if distro == "Rocky" else None},
        "mdm": {"agent_version": "26.12.26", "agent": "rust", "management_mode": "agent", "capabilities": ["unenroll_keep_settings", "update_agent_command", "network_boot_once"]},
        # The build server can start from the network by itself; Secure Boot stops the others.
        "network_boot": {"firmware": "uefi", "secure_boot": name != "eng-build-03", "entry": {"number": "0003", "name": "UEFI PXEv4", "ip": 4, "mac": mac(n)}},
    }
    if containers:
        inv["containers"] = {
            "engines": [{"key": "podman:root", "kind": "podman", "version": "4.9.3", "mode": "service", "rootless": False, "running": True, "os": "linux", "arch": "amd64", "storage_driver": "overlay"}],
            "containers": [
                {"engine": "podman:root", "name": "web", "image": "docker.io/library/nginx:1.27", "state": "running", "ports": ["0.0.0.0:8080->80/tcp"], "created": iso(12)},
                {"engine": "podman:root", "name": "db", "image": "docker.io/library/postgres:17", "state": "running", "ports": [], "created": iso(12)},
            ],
            "images": [
                {"engine": "podman:root", "id": "sha256:3b25b682ea82", "tags": ["docker.io/library/nginx:1.27"], "size_bytes": 196 << 20, "created": iso(30)},
                {"engine": "podman:root", "id": "sha256:810c5a6e9b4c", "tags": ["docker.io/library/postgres:17"], "size_bytes": 453 << 20, "created": iso(25)},
            ],
        }
    return inv


def freebsd(name, serial, ip):
    vendor, product, cpu, threads, ram, disk = MODELS["supermicro-e300"]
    n = int(ip.split(".")[-1])
    return {
        "hardware": {"manufacturer": vendor, "model": product, "serial": serial, "cpu": cpu, "cpu_count": threads, "arch": "x86_64", "memory_bytes": ram << 30, "storage_bytes": disk << 30, "disks": [{"mount": "/", "fs": "zfs", "total_bytes": 430 << 30, "free_bytes": 401 << 30, "removable": False}]},
        "os": {"platform": "freebsd", "hostname": name, "name": "FreeBSD", "version": "FreeBSD 14.3-RELEASE-p6", "os_version": "14.3", "kernel": "14.3-RELEASE-p6", "freebsd_version": {"kernel": "14.3-RELEASE-p6", "userland": "14.3-RELEASE-p6"}},
        "network": {"interfaces": [{"name": "ixl0", "mac": mac(n), "addresses": [ip + "/24", f"2001:db8:30::{n}/64"]}]},
        "apps": apps("pkg", [("pkg", "1.21.3", "pkg@FreeBSD.org"), ("nginx", "1.26.2_3", "joneum@FreeBSD.org"), ("mydm-agent", "26.12.26", "MyDM contributors")]),
        "security": {"firewall": True, "securelevel": "1"},
        "mdm": {"agent_version": "26.12.26", "agent": "rust", "management_mode": "agent"},
    }


def android(name, serial, model, version, mode, ram_gb=8, storage_gb=128, patch="2026-11-05"):
    inv = {
        "hardware": {"manufacturer": model[0], "model": model[1], "arch": "arm64-v8a", "memory_bytes": ram_gb << 30, "storage_bytes": storage_gb << 30},
        "os": {"platform": "android", "name": "Android", "version": version, "os_version": version.split(" ")[-1], "security_patch": patch},
        "apps": [{"app_key": "android:" + k, "name": n, "version": v, "source": "work"} for k, n, v in ANDROID_APPS],
        "security": {"encryption": "encrypted", "screen_lock": True},
        "mdm": {"agent_version": "26.12.26", "agent": "android", "management_mode": mode},
    }
    if serial:
        inv["hardware"]["serial"] = serial
    return inv


def main():
    groups = {g["name"]: g["id"] for g in api("GET", "/device-groups")}
    print("groups:", ", ".join(groups))
    # Demo mode adds its device users once the region is known (setup.rs demo_region): set it if
    # nobody has (REGION, default SG) and wait for them.
    region = [x for x in api("GET", "/settings")["settings"] if x["key"] == "locale.region"]
    if region and region[0]["value"] == "":
        soft("PATCH", "/settings", {"values": {"locale.region": os.environ.get("REGION", "SG")}})
    for _ in range(40):
        people = api("GET", "/end-users")["items"]
        if any((u.get("employee_id") or "").startswith("DEMO-") for u in people):
            break
        time.sleep(3)
    users = {u.get("employee_id"): u["id"] for u in people if u.get("employee_id")}

    def group(*names):
        for n in names:
            for g, i in groups.items():
                if n.lower() in g.lower():
                    return i
        return next(iter(groups.values()))

    fleet = [
        ("windows", "FIN-LT-014", "7HQK2Y3", group("Windows devices", "Windows"), windows("FIN-LT-014", "7HQK2Y3", "latitude-7450", "192.0.2.14")),
        ("windows", "ENG-WS-022", "CZC2381ZQK", group("Windows devices", "Windows"), windows("ENG-WS-022", "CZC2381ZQK", "z2-mini-g9", "192.0.2.22", edition="Windows 11 Enterprise")),
        ("windows", "SALES-LT-031", "PF4WK7QZ", group("Windows devices", "Windows"), windows("SALES-LT-031", "PF4WK7QZ", "x1-carbon-g12", "192.0.2.31", days_sig=9, build="26200.7019")),
        ("windows", "HR-DT-008", "9JDM2Z3", group("Windows devices", "Windows"), windows("HR-DT-008", "9JDM2Z3", "optiplex-7020", "192.0.2.8")),
        ("windows", "LOBBY-KIOSK-01", "8CC1452MTV", group("Windows kiosk", "Windows"), windows("LOBBY-KIOSK-01", "8CC1452MTV", "eliteone-800-g8", "192.0.2.51", edition="Windows 11 Enterprise")),
        ("linux", "eng-build-03", "PF5BX2K9", group("Linux devices", "Linux"), linux("eng-build-03", "PF5BX2K9", "t14-g5-amd", "Ubuntu", "24.04.3 LTS (Noble Numbat)", "6.14.0-37-generic", "192.0.2.103", containers=True)),
        ("linux", "eng-lt-07", "PF5C7RTM", group("Linux devices", "Linux"), linux("eng-lt-07", "PF5C7RTM", "t14-g5-amd", "Ubuntu", "24.04.3 LTS (Noble Numbat)", "6.14.0-37-generic", "192.0.2.107")),
        ("linux", "web-rocky-01", "VMware-56 4d 2a 7e 91 0c 3f 18-b2 64 5d e0 9a 71 c3 4f", group("Linux devices", "Linux"), linux("web-rocky-01", "VMware-56 4d 2a 7e 91 0c 3f 18-b2 64 5d e0 9a 71 c3 4f", "vmware-vm", "Rocky", "9.6 (Blue Onyx)", "5.14.0-570.58.1.el9_6.x86_64", "192.0.2.121", containers=True)),
        ("freebsd", "gw-fbsd-01", "S418273X5C10322", group("FreeBSD", "Linux"), freebsd("gw-fbsd-01", "S418273X5C10322", "192.0.2.1")),
        ("android", "Pixel 9", "4C091FDJH00T2K", group("Android devices", "Android"), android("Pixel 9", "4C091FDJH00T2K", ("Google", "Pixel 9"), "Android 16", "fully_managed", ram_gb=12)),
        ("android", "Galaxy Tab S10 FE", "R52Y40LMQ8E", group("Android devices", "Android"), android("Galaxy Tab S10 FE", "R52Y40LMQ8E", ("samsung", "SM-X520"), "Android 16", "cope_work_profile", patch="2026-10-01")),
        ("android", "Personal phone", None, group("Android devices", "Android"), android("Personal phone", None, ("motorola", "moto g85 5G"), "Android 15", "byod_work_profile", ram_gb=8, storage_gb=256, patch="2026-09-01")),
    ]
    # Each device's person, from the demo's device users by employee ID (setup.rs DEMO_DEPARTMENTS:
    # 01 Finance, 02 Engineering, 03 Sales, 04 IT, 05 HR, 06 Engineering, 07 Operations, 08
    # Marketing); the kiosk, the build server, the web server and the gateway have none.
    owners = {
        "FIN-LT-014": "DEMO-01",
        "ENG-WS-022": "DEMO-02",
        "SALES-LT-031": "DEMO-03",
        "HR-DT-008": "DEMO-05",
        "eng-lt-07": "DEMO-06",
        "Pixel 9": "DEMO-04",
        "Galaxy Tab S10 FE": "DEMO-07",
        "Personal phone": "DEMO-08",
    }
    creds = {}
    for platform, host, serial, gid, inv in fleet:
        body = {"platform": platform, "device_group_id": gid, "max_uses": 1, "ttl_hours": 1, "description": "docs seed"}
        if platform == "android":
            body["management_mode"] = inv["mdm"]["management_mode"]
        tok = api("POST", "/enrollment-tokens", body)
        secret = tok.get("token") or tok.get("secret")
        enroll = {
            "token": secret,
            "platform": platform,
            "hostname": host,
            "serial": serial,
            "os_version": inv["os"].get("os_version"),
            "agent_version": "26.12.26",
            "inventory": {"observed_at": iso(), "sections": inv},
        }
        if platform == "android":
            enroll["management_mode"] = inv["mdm"]["management_mode"]
        r = req("POST", DEV + "/enroll", enroll, bearer=None)
        did, cred = r["device_id"], r["device_credential"]
        creds[host] = {"id": did, "credential": cred}
        req("POST", DEV + "/checkin", {}, bearer=cred)
        if host in owners and owners[host] in users:
            soft("PATCH", f"/devices/{did}", {"primary_user_id": users[owners[host]]})
        print("enrolled", platform, host, did)

    with open(os.path.join(LAB, "fleet.json"), "w") as f:
        json.dump(creds, f, indent=1)

    print("seeded; device credentials in", os.path.join(LAB, "fleet.json"))


if __name__ == "__main__":
    sys.exit(main())
