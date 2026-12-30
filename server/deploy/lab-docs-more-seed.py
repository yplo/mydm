#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: made-up data for the pages the other docs seeds leave empty.

Run after lab-docs-seed.py (it uses the device credentials in `fleet.json`): policy reports, Windows
and Linux services, games, locations, USB devices, ransomware incidents, user groups, settings sync,
network boot and banned addresses, all sent as devices and admins would where the API allows it and
written into the lab's own database where a real machine would be needed (boot sessions, sealed sync
items, bans, last-seen dates). Names, serials and addresses are made up.
    LAB=<folder> API=… DEVICE_API=… DB=mdm_docs_lab python server/deploy/lab-docs-more-seed.py [part …]
Parts (default all but the last two): names inventory locations usb people sync netboot bans reports
drivers firmware ports idle, ransomware (just before its pictures: open incidents put a warning on every page) and
ransomware_closed; apps, office_apps and rpm_app
(the Apps pages; staging needs a few minutes to fetch the new versions afterwards).
"""
import datetime
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
import uuid

LAB = os.environ["LAB"]
API = os.environ.get("API", "http://127.0.0.1:24940/api/v1")
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:24941/device/v1")
DB = os.environ.get("DB", "mdm_docs_lab")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
FLEET = json.load(open(os.path.join(LAB, "fleet.json")))
NOW = datetime.datetime.now(datetime.timezone.utc)
TENANT = "00000000-0000-0000-0000-000000000001"


def ago(**kw):
    return (NOW - datetime.timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def req(method, url, body=None, bearer=TOKEN):
    r = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method=method,
                               headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json"})
    try:
        t = urllib.request.urlopen(r, timeout=60).read()
        return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        print(f"  {method} {url.split('/v1', 1)[1]}: {e.code} {e.read()[:300]!r}")
        return {}


def adm(method, path, body=None):
    return req(method, API + path, body)


def dev(host, method, path, body):
    return req(method, DEV + path, body, FLEET[host]["credential"])


def items(path):
    v = adm("GET", path)
    return v.get("items", v) if isinstance(v, dict) else v


def sql(q):
    subprocess.run(["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--", "podman", "exec", "-i", os.environ.get("MYDM_DB_CONTAINER", "mydm-docs-db"),
                    "psql", "-q", "-U", "mdm", "-d", DB, "-v", "ON_ERROR_STOP=1"], input=q.encode(), check=True)


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def names():
    """Devices keep the names of the seed (demo mode names them after person and model)."""
    adm("PUT", "/naming-rules", {"template": "{hostname}"})
    rule = next(r for r in items("/naming-rules") if not r["device_group_id"])
    adm("POST", f"/naming-rules/{rule['id']}/apply", {})


TROUBLE = {
    "SALES-LT-031": {"desktop.screen_lock@1": ("failed", "a local policy keeps the lock time at 30 minutes")},
    "eng-lt-07": {"desktop.firewall@1": ("pending", "waits for a restart")},
}


def reports():
    """Each device reports the policy it holds: applied, but for two of them."""
    for host, d in FLEET.items():
        e = adm("GET", f"/devices/{d['id']}/effective-policy")
        if not e.get("settings"):
            continue
        rows = []
        for s in e["settings"]:
            state, detail = TROUBLE.get(host, {}).get(s["type"], ("compliant", None))
            rows.append({"type": s["type"], "id": s["id"], "scope": s["scope"], "state": state, "detail": detail})
        dev(host, "POST", "/reports", {"merged_policy_sha256": e["sha256"], "settings": rows, "events": []})
        dev(host, "POST", "/checkin", {})


def svc(name, label, startup="automatic", state="running", account="LocalSystem", path=None, findings=()):
    return {"name": name, "display_name": label, "kind": "own_process", "startup": startup, "state": state, "account": account,
            "binary_path": path or r"C:\Windows\System32\svchost.exe -k netsvcs -p", "signer": "Microsoft Windows", "findings": list(findings)}


WINDOWS_SERVICES = [
    svc("Spooler", "Print Spooler", path=r"C:\Windows\System32\spoolsv.exe"),
    svc("RemoteRegistry", "Remote Registry", "disabled", "stopped", r"NT AUTHORITY\LocalService"),
    svc("WinRM", "Windows Remote Management (WS-Management)", "manual", "stopped", r"NT AUTHORITY\NetworkService"),
    svc("LanmanServer", "Server"),
    svc("LanmanWorkstation", "Workstation", account=r"NT AUTHORITY\NetworkService"),
    svc("wuauserv", "Windows Update", "manual"),
    svc("BITS", "Background Intelligent Transfer Service", "automatic_delayed"),
    svc("mpssvc", "Windows Defender Firewall", account=r"NT Authority\LocalService"),
    svc("WinDefend", "Microsoft Defender Antivirus Service", path=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"),
    svc("SSDPSRV", "SSDP Discovery", "manual", "running", r"NT AUTHORITY\LocalService"),
    svc("upnphost", "UPnP Device Host", "manual", "stopped", r"NT AUTHORITY\LocalService"),
    svc("XblAuthManager", "Xbox Live Auth Manager", "manual", "stopped"),
    svc("MapsBroker", "Downloaded Maps Manager", "automatic_delayed", "stopped", r"NT AUTHORITY\NetworkService"),
    svc("MyDMAgent", "MyDM Device Management Agent", path=r"C:\Program Files\MyDM\mydm-agent.exe run"),
]
UNITS = [
    {"name": n, "description": d, "kind": k, "startup": s, "state": st}
    for n, d, k, s, st in [
        ("avahi-daemon.service", "Avahi mDNS/DNS-SD Stack", "service", "enabled", "active"),
        ("avahi-daemon.socket", "Avahi mDNS/DNS-SD Stack Activation Socket", "socket", "enabled", "active"),
        ("cups.service", "CUPS Scheduler", "service", "enabled", "active"),
        ("cups.socket", "CUPS Scheduler", "socket", "enabled", "active"),
        ("bluetooth.service", "Bluetooth service", "service", "enabled", "active"),
        ("ssh.service", "OpenBSD Secure Shell server", "service", "enabled", "active"),
        ("rpcbind.service", "RPC bind portmap service", "service", "disabled", "inactive"),
        ("mydm-agent.service", "MyDM Device Management Agent", "service", "enabled", "active"),
    ]
]


def game(launcher, gid, name, gb, path=None):
    return {"launcher": launcher, "id": gid, "name": name, "size_bytes": int(gb * (1 << 30)), "path": path or rf"C:\Program Files (x86)\Steam\steamapps\common\{name}"}


# Free games, so the picture names nothing somebody would have to own.
SUPERTUX = game("steam", "1572920", "SuperTux", 0.4)
OPENTTD = game("steam", "1536610", "OpenTTD", 0.1)
WESNOTH = game("steam", "599390", "Battle for Wesnoth", 0.9)


def inventory():
    adm("PATCH", "/settings", {"values": {"inventory.games": True}})
    steam = {"id": "steam", "state": "read", "app_key": "win:Steam"}
    for host, games in {"FIN-LT-014": [], "ENG-WS-022": [OPENTTD, WESNOTH], "SALES-LT-031": [SUPERTUX, WESNOTH], "HR-DT-008": [OPENTTD], "LOBBY-KIOSK-01": []}.items():
        services = [dict(s) for s in WINDOWS_SERVICES]
        if host == "ENG-WS-022":
            services.append(svc("AcmeLicense", "Acme License Server", path=r"C:\Program Files\Acme Tools\License Server\lmgrd.exe", findings=["unquoted_path"]) | {"signer": None})
        if host == "LOBBY-KIOSK-01":
            services[0] |= {"startup": "disabled", "state": "stopped"}
        dev(host, "POST", "/inventory", {"sections": {
            "services": {"items": services},
            "agent_protection": {"recovery": "on", "service_sid": "on", "folder_acls": "on", "service_lock": "on", "watchdog": "on"},
            "games": {"launchers": [steam] if games else [], "games": games},
        }})
    for host in ("eng-build-03", "eng-lt-07", "web-rocky-01"):
        dev(host, "POST", "/inventory", {"sections": {"systemd_units": {"items": UNITS}, "games": {"launchers": [], "games": []}}})


def locations():
    """Public places in Singapore, nobody's home."""
    for s in ({"name": "Harbourfront office", "lat": 1.2653, "lon": 103.8200, "ssids": ["Example-Office"]},
              {"name": "Changi depot", "lat": 1.3570, "lon": 103.9880, "ssids": ["Example-Depot"]}):
        adm("POST", "/location-sites", s)
    sql(f"UPDATE devices SET management_mode = 'fully_managed' WHERE id = '{FLEET['Pixel 9']['id']}';")
    path = [(1.3570, 103.9880), (1.3530, 103.9450), (1.3190, 103.8930), (1.3005, 103.8558), (1.2839, 103.8515), (1.2790, 103.8370), (1.2653, 103.8200)]
    dev("Pixel 9", "POST", "/locations", {"locations": [
        {"at": ago(minutes=(len(path) - i) * 30), "trigger": "scheduled", "lat": lat, "lon": lon, "accuracy_m": 14.0, "source": "gps", "battery_percent": 92 - 4 * i}
        for i, (lat, lon) in enumerate(path)]})
    group = next(g["id"] for g in items("/device-groups") if g["name"] == "Android devices")
    for n, (lat, lon, battery) in enumerate([(1.3571, 103.9876, 64), (1.3396, 103.7065, 81), (1.4360, 103.7860, 37)], 1):
        host = f"Depot phone {n}"
        if host not in FLEET:
            t = adm("POST", "/enrollment-tokens", {"platform": "android", "device_group_id": group, "management_mode": "fully_managed"})["token"]
            inv = {"hardware": {"manufacturer": "samsung", "model": "SM-G556B", "serial": f"R5CX90{n}KLQE", "arch": "arm64-v8a", "memory_bytes": 6 << 30, "storage_bytes": 128 << 30},
                   "os": {"platform": "android", "name": "Android", "version": "Android 15", "os_version": "15", "security_patch": "2026-11-05"},
                   "security": {"encryption": "encrypted", "screen_lock": True}, "mdm": {"agent_version": "26.12.26", "agent": "android", "management_mode": "fully_managed"}}
            e = req("POST", DEV + "/enroll", {"token": t, "platform": "android", "hostname": host, "serial": inv["hardware"]["serial"], "os_version": "15", "agent_version": "26.12.26",
                                              "management_mode": "fully_managed", "inventory": {"observed_at": ago(), "sections": inv}}, "none")
            FLEET[host] = {"id": e["device_id"], "credential": e["device_credential"]}
            json.dump(FLEET, open(os.path.join(LAB, "fleet.json"), "w"), indent=1)
            dev(host, "POST", "/checkin", {})
        dev(host, "POST", "/locations", {"locations": [{"at": ago(minutes=9 * n), "trigger": "scheduled", "lat": lat, "lon": lon, "accuracy_m": 22.0, "source": "network", "battery_percent": battery}]})


def usb():
    stick = {"vendor_id": "0781", "product_id": "5581", "class": 0, "manufacturer": "SanDisk", "product": "Ultra", "serial": "4C530001230517115223", "interfaces": [{"number": 0, "class": 8, "subclass": 6, "protocol": 80}]}
    phone = {"vendor_id": "18d1", "product_id": "4ee1", "class": 0, "manufacturer": "Google", "product": "Pixel 9", "interfaces": [{"number": 0, "class": 6, "subclass": 1, "protocol": 1}]}
    dev("FIN-LT-014", "POST", "/usb/events", {"v": 1, "events": [
        {"id": str(uuid.uuid4()), "at": ago(minutes=52), "kind": "blocked", "device": stick, "user": "FIN-LT-014\\marcus.chua", "reason": "class", "count": 2}],
        "requests": [{"id": str(uuid.uuid4()), "at": ago(minutes=50), "device": stick, "reason": "Slides for the board meeting", "minutes": 60, "user": "FIN-LT-014\\marcus.chua"}]})
    dev("SALES-LT-031", "POST", "/usb/events", {"v": 1, "events": [
        {"id": str(uuid.uuid4()), "at": ago(hours=3), "kind": "connected", "device": phone}]})


def ransomware():
    def incident(at, verdict, action, path, user, files, ending=None, **more):
        return {"id": str(uuid.uuid4()), "at": at, "verdict": verdict, "action": action, "blocked": action == "stopped", "points": 85 if ending else 45,
                "signs": ["content_destroyed", "new_ending", "many_folders"] if ending else ["many_folders", "high_cpu"], "files": files, "folders": 6,
                "destroyed": files if ending else 0, "ending": ending, "cpu_percent": 41, "took_ms": 3400,
                "program": {"path": path, "sha256": sha(path), "user": user}, **more}
    dev("SALES-LT-031", "POST", "/ransomware/incidents", {"incidents": [
        incident(ago(minutes=38), "ransomware", "stopped", r"C:\Users\muhammad.hafiz\Downloads\Invoice_viewer.exe", "muhammad.hafiz", 23, "locked",
                 examples=[r"C:\Users\muhammad.hafiz\Documents\Quarterly forecast.xlsx.locked", r"C:\Users\muhammad.hafiz\Documents\Price list.docx.locked"])]})
    dev("ENG-WS-022", "POST", "/ransomware/incidents", {"incidents": [
        incident(ago(hours=5), "fast_writer", "reported", r"C:\Program Files\Acme Tools\Converter\convert.exe", "rachel.goh", 412,
                 examples=[r"D:\Projects\Turbine\export\part-0001.step"])]})


def people():
    users = {u["name" if "name" in u else "display_name"]: u["id"] for u in items("/end-users")}
    own = adm("POST", "/policies", {"name": "Sales laptops", "description": "Shorter lock time for people who travel."})["id"]
    adm("POST", f"/policies/{own}/versions", {"settings": [{"type": "desktop.screen_lock@1", "value": {"idle_lock_secs": 300}}]})
    for name, who, policy in (("Sales", ["Muhammad Hafiz", "Arjun Pillai"], own), ("Finance", ["Marcus Chua"], None), ("Engineering", ["Rachel Goh", "Rajan Kumar"], None)):
        g = adm("POST", "/user-groups", {"name": name})
        if not g:
            continue
        adm("PUT", f"/user-groups/{g['id']}/members", {"user_ids": [users[w] for w in who if w in users]})
        adm("PUT", f"/user-groups/{g['id']}/mappings", {"values": [f"grp-{name.lower()}"]})
        if policy:
            adm("PUT", f"/user-groups/{g['id']}/policies", {"assignments": [{"policy_id": policy, "version": 1, "priority": 150}]})


def sync():
    """Links and sizes of settings sync. The items are random bytes: the server never reads them."""
    by_user = {}
    for d in items("/devices"):
        if d.get("primary_user_id"):
            by_user.setdefault(d["primary_user_id"], []).append(d["id"])
    out = []
    for n, (user, devices) in enumerate(sorted(by_user.items(), key=lambda x: x[0])[:3]):
        count, size = [14, 31, 9][n], [48_213, 1_962_440, 20_118][n]
        out.append(f"INSERT INTO user_sync_vaults (tenant_id, end_user_id, header, header_version, bytes, items, seq) VALUES ('{TENANT}', '{user}', '{{}}', 1, {size}, {count}, {count}) ON CONFLICT DO NOTHING;")
        for d in devices:
            out.append(f"INSERT INTO user_sync_links (tenant_id, device_id, os_account, end_user_id, linked_by, last_sync_at) VALUES ('{TENANT}', '{d}', 'user{n}', '{user}', 'password', now() - interval '{7 * (n + 1)} minutes') ON CONFLICT DO NOTHING;")
    sql("\n".join(out))
    group = next(g["id"] for g in items("/device-groups") if g["name"] == "Windows devices")
    adm("PUT", f"/device-groups/{group}/user-sync/limit", {"max_mb": 50})


def netboot():
    images = [("Ubuntu Server 24.04.3", "ubuntu", "24.04", 3_303_444_480), ("Windows 11 25H2", "windows", "25H2", 7_736_125_440), ("Rocky Linux 9.6", "rocky", "9.6", 13_210_000_384)]
    out, ids = [], {}
    for name, family, version, size in images:
        ids[family] = str(uuid.uuid4())
        out.append(f"INSERT INTO content_blobs (tenant_id, sha256, size, media_type, created_by) VALUES ('{TENANT}', '{sha(name)}', {size}, 'application/x-iso9660-image', 'system:setup') ON CONFLICT DO NOTHING;")
        kernel = "'/casper/vmlinuz', '/casper/initrd'" if family == "ubuntu" else "'/images/pxeboot/vmlinuz', '/images/pxeboot/initrd.img'" if family == "rocky" else "NULL, NULL"
        out.append(f"INSERT INTO boot_images (id, tenant_id, name, os_family, version, sha256, size, kernel_path, initrd_path, created_by, arch) VALUES ('{ids[family]}', '{TENANT}', '{name}', '{family}', '{version}', '{sha(name)}', {size}, {kernel}, 'admin', 'x86_64');")
    sql("\n".join(out))
    groups = {g["name"]: g["id"] for g in items("/device-groups")}
    itadmin = [{"name": "itadmin", "full_name": "IT Admin", "admin": True}]
    profiles = {}
    for name, family, group, settings in (
        ("Office laptop", "windows", "Windows devices", {"hostname": "PC-{serial}", "windows_edition": "Windows 11 Pro", "windows_timezone": "Singapore Standard Time", "accounts": itadmin}),
        ("Engineering workstation", "ubuntu", "Linux devices", {"hostname": "eng-{serial}", "timezone": "Asia/Singapore", "accounts": itadmin}),
        ("Web server", "rocky", "Linux devices", {"hostname": "web-{serial}", "timezone": "Asia/Singapore", "accounts": itadmin}),
    ):
        p = adm("POST", "/boot/profiles", {"name": name, "image_id": ids[family], "device_group_id": groups[group], "settings": settings})
        profiles[name] = p.get("id")
    adm("POST", "/boot/codes", {"profile_id": profiles["Office laptop"], "description": "Second floor PCs", "max_uses": 12, "ttl_hours": 48})
    adm("POST", "/boot/hosts", {"serial": "7JQK2Y9", "profile_id": profiles["Office laptop"], "hostname": "FIN-LT-015"})

    def host(n, maker, product, serial):
        i = str(uuid.uuid4())
        net = {"ipv4": {"address": f"192.0.2.{n}", "netmask": "255.255.255.0", "gateway": "192.0.2.1", "source": "dhcp"},
               "ipv6": {"address": f"2001:db8:10::{n}", "prefix": 64, "gateway": "2001:db8:10::1", "source": "slaac"},
               "dns": {"ipv4": ["192.0.2.1"], "ipv6": ["2001:db8:10::1"]}, "domain": "example.org"}
        out.append(f"INSERT INTO boot_hosts (id, tenant_id, smbios_uuid, serial, macs, manufacturer, product, arch, platform, last_boot_at, last_ip, network) VALUES ('{i}', '{TENANT}', '{uuid.uuid4()}', '{serial}', ARRAY['00:00:5e:00:53:{n:02x}'], '{maker}', '{product}', 'x86_64', 'efi', now() - interval '3 minutes', '192.0.2.{n}', '{json.dumps(net)}');")
        return i

    out.clear()
    for n, maker, product, serial, number in ((61, "Dell Inc.", "Latitude 7450", "8KRT3Z4", "482913"), (62, "ASUSTeK COMPUTER INC.", "ExpertCenter D700SE", "S7NXCV02B114", "150627")):
        h = host(n, maker, product, serial)
        out.append(f"INSERT INTO boot_pairings (id, tenant_id, host_id, key_hash, number, kind, client_ip, expires_at) VALUES ('{uuid.uuid4()}', '{TENANT}', '{h}', '{sha(number)}', '{number}', 'new', '192.0.2.{n}', now() + interval '30 days');")
    for n, maker, product, serial, name, family, status, step in (
        (63, "LENOVO", "21MC0016US", "PF5D8WQL", "Engineering workstation", "ubuntu", "installing", "Installing packages"),
        (64, "Dell Inc.", "OptiPlex Micro 7020", "9KDN3Z8", "Office laptop", "windows", "first_boot", "Setting up Windows")):
        h, s = host(n, maker, product, serial), str(uuid.uuid4())
        image = next(i for i in images if i[1] == family)
        host_name = {"ubuntu": f"eng-{serial.lower()}", "windows": f"PC-{serial}"}[family]
        out.append(f"INSERT INTO boot_sessions (id, tenant_id, host_id, profile_id, image_id, image_sha256, kind, started_via, approved_by, key_hash, client_ip, hostname, device_group_id, status, fetches, last_message, created_at, expires_at) VALUES ('{s}', '{TENANT}', '{h}', '{profiles[name]}', '{ids[family]}', '{sha(image[0])}', 'install', 'pairing', 'admin', '{sha(s)}', '192.0.2.{n}', '{host_name}', '{groups['Linux devices' if family == 'ubuntu' else 'Windows devices']}', '{status}', 9, '{step}', now() - interval '11 minutes', now() + interval '1 day');")
    sql("\n".join(out))


def bans():
    sql("INSERT INTO address_bans (address, strikes, reason, banned_until, first_seen) VALUES ('203.0.113.24', 2, 'failed sign-ins', now() + interval '2 hours', now() - interval '1 day'), ('198.51.100.7', 1, 'unrecognised requests', now() + interval '40 minutes', now() - interval '20 minutes') ON CONFLICT DO NOTHING;")


def apps():
    """The Apps pages: versions waiting for approval, a paused rollout, App Store requests and a policy people made."""
    feeds = {f["name"]: f["id"] for f in items("/app-feeds")}
    for s in items("/app-updates/sources"):
        if s["feed_name"] == "winget":  # the learnt seed's own feed: its apps would show twice
            adm("DELETE", f"/app-updates/sources/{s['id']}")
    # Its feed as a company's own, so that no feed is listed twice.
    sql("DELETE FROM feed_packages WHERE feed_id IN (SELECT id FROM app_feeds WHERE name = 'winget');"
        "UPDATE app_feeds SET name = 'Company packages', enabled = false WHERE name = 'winget';")
    for package, name in [("Audacity.Audacity", "Audacity"), ("GIMP.GIMP.3", "GIMP"), ("Obsidian.Obsidian", "Obsidian")]:
        adm("POST", "/app-updates/sources", {"feed_id": feeds["winget community"], "package_id": package, "name": name,
                                             "approval": "manual", "quarantine_days": 0, "min_watch_hours": 0})
    office = next(s for s in items("/app-updates/sources") if s["name"] == "LibreOffice" and s["feed_name"] == "winget community")
    adm("POST", f"/app-updates/sources/{office['id']}/pause", {"reason": "Wait for the new templates"})
    groups = {g["name"]: g["id"] for g in items("/device-groups")}
    policies = {p["name"]: p["id"] for p in items("/policies")}
    if "Store requests" not in policies:
        policies["Store requests"] = adm("POST", "/policies", {"name": "Store requests", "description": "People may ask for apps from the feeds."})["id"]
        adm("POST", f"/policies/{policies['Store requests']}/versions", {"settings": [
            {"type": "mdm.agent_ui@1", "id": "default", "value": {"show_app_store": True, "store_show_unapproved": True}}]})
        for g in ("Windows devices", "Linux devices", "Android devices"):
            assign(groups[g], policies["Store requests"])
    for host, feed, package, user, reason in [
        ("SALES-LT-031", "winget community", "Inkscape.Inkscape", "SALES-LT-031\\muhammad.hafiz", "Logos for the trade fair stand"),
        ("FIN-LT-014", "winget community", "SumatraPDF.SumatraPDF", "FIN-LT-014\\marcus.chua", "Reading long reports side by side"),
        ("eng-lt-07", "Ubuntu 24.04 LTS universe", "kicad", "farah", "Circuit boards for the test rig"),
        ("Pixel 9", "F-Droid", "net.osmand.plus", None, "Maps without a connection on site visits"),
    ]:
        dev(host, "POST", "/store/requests", {"feed_id": feeds[feed], "package_id": package, "user": user, "reason": reason})


def assign(group, policy, version=1):
    """The group's policies as they are, and this one."""
    now = [{"policy_id": a["policy_id"], "version": a["version"], "priority": a["priority"]}
           for a in adm("GET", f"/device-groups/{group}/policies")["assignments"] if a["priority"] not in (1000000, -1000)]
    adm("PUT", f"/device-groups/{group}/policies", {"assignments": now + [{"policy_id": policy, "version": version, "priority": 10}]})


def office_apps():
    """A policy with apps people chose, for the Windows devices: two installed, one offered, one still waiting for its approval."""
    mode = {"7-Zip": "install", "Firefox": "install", "Notepad++": "store", "Audacity": "install"}
    policy = adm("POST", "/policies", {"name": "Office apps", "description": "Apps for every office PC."})["id"]
    source = {s["name"]: s["app_id"] for s in items("/app-updates/sources") if s["feed_name"] == "winget community"}
    for name, m in mode.items():
        adm("POST", f"/apps/{source[name]}/add-to-policy", {"policy_id": policy, "mode": m, "when_approved": name == "Audacity"})
    latest = next(p["latest_version"] for p in items("/policies") if p["id"] == policy)
    group = next(g["id"] for g in items("/device-groups") if g["name"] == "Windows devices")
    assign(group, policy, latest)


def drivers():
    """Hardware the Microsoft Update Catalog knows: staging finds real drivers for it."""
    def pci(vendor, device, name, cls, provider, version, date, rev=""):
        hw = f"PCI\\VEN_{vendor}&DEV_{device}"
        return {"instance_id": hw + r"\3&11583659&0&FE", "name": name, "class": cls, "hardware_ids": [hw + rev, hw] if rev else [hw],
                "driver": {"inf": "oem7.inf", "provider": provider, "version": version, "date": date, "signer": "Microsoft Windows Hardware Compatibility Publisher"}}
    net = pci("8086", "15BC", "Intel(R) Ethernet Connection (7) I219-V", "Net", "Intel", "12.18.9.23", "2021-10-05")
    lan = pci("10EC", "8168", "Realtek PCIe GbE Family Controller", "Net", "Realtek", "10.50.511.2021", "2021-05-11", "&REV_15")
    for host, devices in {"FIN-LT-014": [net], "ENG-WS-022": [net, lan], "HR-DT-008": [lan], "LOBBY-KIOSK-01": [lan], "SALES-LT-031": [net]}.items():
        dev(host, "POST", "/inventory", {"sections": {"pnp_devices": {"devices": devices}}})


def firmware():
    """Made-up parts and releases: the Linux Vendor Firmware Service has none for them, so the list
    counts as just read and staging leaves it alone for a day."""
    dock, laptop = str(uuid.uuid5(uuid.NAMESPACE_DNS, "dock.example")), str(uuid.uuid5(uuid.NAMESPACE_DNS, "laptop.example"))
    sql(f"""INSERT INTO firmware_catalog_status (tenant_id, checked_at, ok_at, newest_release_at, components, signer)
            VALUES ('{TENANT}', now(), now(), now() - interval '1 day', 1482, 'Linux Vendor Firmware Service')
            ON CONFLICT (tenant_id) DO UPDATE SET checked_at = now(), ok_at = now(), error = NULL;""")
    def rel(rid, name, vendor, guid, version, urgency, days, size, notes):
        sql(f"""INSERT INTO firmware_releases (tenant_id, release_id, component_id, name, vendor, guids, version, version_format,
                    urgency, released_at, notes, cab_digest, size)
                VALUES ('{TENANT}', '{rid}', '{rid}', '{name}', '{vendor}', '{{{guid}}}', '{version}', 'triplet', '{urgency}',
                    now() - interval '{days} days', '{notes}', '{sha(rid)}', {size}) ON CONFLICT (tenant_id, release_id) DO UPDATE SET listed = true;""")
    rel("com.example.dock100", "Example Dock 100", "Example Peripherals", dock, "1.2.4", "high", 25, 1_887_436,
        "Fixes displays that stay dark after sleep.")
    rel("com.example.laptop", "Laptop system firmware", "Example Computers", laptop, "1.19.1", "critical", 39, 18_874_368,
        "Security fixes for the start of the computer.")
    def part(name, vendor, guid, version, restart):
        return {"name": name, "vendor": vendor, "guids": [guid], "version": version, "version_format": "triplet",
                "updatable": True, "needs_restart": restart}
    d = part("Example Dock 100", "Example Peripherals", dock, "1.2.2", False)
    l = part("Laptop system firmware", "Example Computers", laptop, "1.18.0", True)
    for host, parts in {"eng-lt-07": [d, l], "eng-build-03": [d], "web-rocky-01": [d]}.items():
        dev(host, "POST", "/inventory", {"sections": {"firmware": {"answered": True, "devices": parts}}})
    group = next(x["device_group_id"] for x in items("/devices?limit=200") if x["hostname"] == "eng-lt-07")
    # Approving needs an address; without one afterwards, staging never tries to fetch it.
    sql("UPDATE firmware_releases SET url = 'https://firmware.invalid/dock.cab' WHERE release_id = 'com.example.dock100';")
    adm("POST", "/firmware/approve", {"release_id": "com.example.dock100", "group_id": group, "action": "install"})
    sql("UPDATE firmware_releases SET url = NULL;")


def rpm_app():
    """htop from EPEL 9, tracked, approved, in a policy of its own and applied by the Rocky server.
    Run it twice: staging needs a few minutes to fetch the package in between."""
    feed = next(f for f in items("/app-feeds") if f["name"].startswith("EPEL 9"))
    src = next((s for s in items("/app-updates/sources") if s["package_id"] == "htop" and s["feed_id"] == feed["id"]), None)
    if not src:
        adm("POST", "/app-updates/sources", {"feed_id": feed["id"], "package_id": "htop", "name": "htop", "approval": "automatic",
                                             "quarantine_days": 0, "min_watch_hours": 0})
        return
    if not src["approved_version"]:
        return print("  htop has no approved version yet")
    if any(p["name"] == "Server tools" for p in items("/policies")):
        return
    group = adm("POST", "/device-groups", {"name": "Rocky servers"})["id"]
    policy = adm("POST", "/policies", {"name": "Server tools", "description": "Tools every Rocky server gets."})["id"]
    adm("POST", f"/app-updates/sources/{src['id']}/add-to-policy", {"policy_id": policy, "mode": "install"})
    latest = next(p["latest_version"] for p in items("/policies") if p["id"] == policy)
    assign(group, policy, latest)
    # A device's group comes with its enrollment; here it changes afterwards.
    sql(f"UPDATE devices SET device_group_id = '{group}' WHERE id = '{FLEET['web-rocky-01']['id']}';")


def packages_waiting():
    """Large packages of the catalog, back in the queue as on a busy server (just before the picture:
    the reasons are the server's own, their next turn is a day away)."""
    adm("PATCH", "/settings", {"values": {"app_icons.large_mb": 60}})
    pick = """SELECT DISTINCT ON (a.name) a.name, v.sha256 FROM app_upstream_versions v JOIN app_sources s ON s.id = v.source_id
              JOIN apps a ON a.id = s.app_id JOIN content_blobs b ON b.sha256 = v.sha256
              WHERE a.name IN ('LibreOffice', 'Wireshark', 'GIMP', 'Nextcloud') AND b.size > 60000000 ORDER BY a.name, b.size DESC"""
    sql(f"""DELETE FROM package_jobs;
            INSERT INTO package_jobs (tenant_id, package, state, queued_at, not_before)
            SELECT '{TENANT}', p.sha256, CASE p.name WHEN 'LibreOffice' THEN 'memory' WHEN 'GIMP' THEN 'busy' ELSE 'queued' END,
                   now() - CASE p.name WHEN 'LibreOffice' THEN interval '95 minutes' WHEN 'GIMP' THEN interval '40 minutes'
                                ELSE interval '12 minutes' END, now() + interval '1 day' FROM ({pick}) p;
            UPDATE package_icons SET checked_at = NULL WHERE package IN (SELECT package FROM package_jobs);""")


def packages_waiting_closed():
    adm("PATCH", "/settings", {"values": {"app_icons.large_mb": None}})
    sql("UPDATE package_icons SET checked_at = now() WHERE package IN (SELECT package FROM package_jobs); DELETE FROM package_jobs;")


def break_glass():
    """The emergency account, used last night: a warning on every page until break_glass_closed."""
    user = str(uuid.uuid5(uuid.NAMESPACE_DNS, "break-glass.example"))
    sql(f"""INSERT INTO admin_users (id, tenant_id, username, display, password_hash, role, require_phishing_resistant, created_by,
                                     break_glass, password_set_at)
            VALUES ('{user}', '{TENANT}', 'emergency', 'Emergency account', 'none', 'owner', false, 'user:grace.lim', true,
                    now() - interval '60 days') ON CONFLICT DO NOTHING;
            INSERT INTO break_glass_uses (id, tenant_id, user_id, username, session_id, session_expires_at, address, used_at)
            VALUES (gen_random_uuid(), '{TENANT}', '{user}', 'emergency', gen_random_uuid(), now() - interval '7 hours', '192.0.2.40',
                    now() - interval '8 hours');""")


def break_glass_closed():
    sql("DELETE FROM break_glass_uses; DELETE FROM admin_users WHERE break_glass;")


def idle():
    """One PC hasn't been seen for nine days. Last, since every report counts as being seen."""
    sql(f"UPDATE devices SET last_seen = now() - interval '9 days' WHERE id = '{FLEET['HR-DT-008']['id']}';")


def android_agent():
    """An Android agent release, which the enrollment QR code needs: a signed APK named by APK=<file>."""
    r = urllib.request.Request(API + "/agent-releases/android", data=open(os.environ["APK"], "rb").read(), method="POST",
                               headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/vnd.android.package-archive"})
    print(urllib.request.urlopen(r, timeout=120).status)


def reinstall():
    """A person with a sign-in password, and a PC armed for a reinstall from the network."""
    person = next(u for u in items("/end-users") if (u.get("name") or u.get("display_name")) == "Rachel Goh")
    adm("POST", f"/end-users/{person['id']}/password", {"generate": True})
    profile = next(p for p in items("/boot/profiles") if p["name"] == "Engineering workstation")
    adm("POST", f"/devices/{FLEET['eng-build-03']['id']}/reinstall", {"profile_id": profile["id"], "hours": 24})


def approval():
    """Two-admin approval on, with one change waiting for another Owner."""
    adm("PATCH", "/settings", {"values": {"settings.two_admin": True}})
    adm("PATCH", "/settings", {"values": {"auth.idle_minutes": 15, "auth.session_hours": 8}, "reason": "Align with the security policy"})


def approval_closed():
    """Two-admin approval off again: the demo account, an Owner too, decides the open requests."""
    c = req("POST", API + "/auth/login", {"username": "demo", "password": "demo"}, "")
    other = req("POST", API + "/auth/login/verify", {"challenge": c["challenge"], "kind": "skip", "code": ""}, "")["token"]
    for r in [r for r in items("/settings/requests") if r["status"] == "pending"]:
        req("POST", API + f"/settings/requests/{r['id']}/deny", {}, other)
    adm("PATCH", "/settings", {"values": {"settings.two_admin": False}})
    for r in [r for r in items("/settings/requests") if r["status"] == "pending"]:
        req("POST", API + f"/settings/requests/{r['id']}/approve", {}, other)


def lp(proto, port, program, path, service=None, dynamic=False, state="open", **kw):
    p = {"protocol": proto, "port": port, "program": program, "path": path, "state": state, **kw}
    if service:
        p["service"] = service
    if dynamic:
        p["dynamic"] = True
    return p


def ports():
    """Listening ports with ten days of training on Windows and three weeks on Linux."""
    svchost = r"C:\Windows\System32\svchost.exe"
    windows = [
        lp("tcp", 135, "svchost.exe", svchost, "RpcSs"),
        lp("tcp", 445, "system", None),
        lp("tcp", 7680, "svchost.exe", svchost, "DoSvc"),
        lp("udp", 5353, "svchost.exe", svchost, "Dnscache"),
        lp("tcp", 0, "lsass.exe", r"C:\Windows\System32\lsass.exe", dynamic=True),
    ]
    rdp = lp("tcp", 3389, "svchost.exe", svchost, "TermService")
    lic = lp("tcp", 27000, "lmgrd.exe", r"C:\Program Files\Acme Tools\License Server\lmgrd.exe", "AcmeLicense")
    share = lp("tcp", 8000, "python.exe", r"C:\Users\sam\AppData\Local\Programs\Python\python.exe")
    ssh = lp("tcp", 22, "sshd", "/usr/sbin/sshd", "ssh.service")
    linux = [ssh, lp("udp", 5353, "avahi-daemon", "/usr/sbin/avahi-daemon", "avahi-daemon.service")]
    web = [lp("tcp", 80, "nginx", "/usr/sbin/nginx", "nginx.service"), lp("tcp", 443, "nginx", "/usr/sbin/nginx", "nginx.service")]
    db = lp("tcp", 5432, "postgres", "/usr/lib/postgresql/16/bin/postgres", "postgresql.service")
    before = {"FIN-LT-014": windows, "ENG-WS-022": windows + [rdp, lic], "SALES-LT-031": windows, "HR-DT-008": windows + [rdp],
              "eng-build-03": linux, "eng-lt-07": linux, "web-rocky-01": [ssh] + web}
    later = {"SALES-LT-031": [share], "eng-build-03": [db]}
    for host, base in before.items():
        since = ago(days=10 if host[0].isupper() else 21)
        for found in (base, base + later.get(host, [])):
            dev(host, "POST", "/inventory", {"sections": {"listening_ports": {
                "ports": found, "local_only": 6, "mode": "train", "training_since": since}}})
    office, branch, outside = "10.20.30.0/24", "10.20.40.0/24", "203.0.113.0/24"
    used = {
        "ENG-WS-022": [(rdp, 4, [office]), (lic, 212, [office, branch]), (windows[1], 9, [office])],
        "HR-DT-008": [(rdp, 1, [office])],
        "FIN-LT-014": [(windows[2], 31, [office])],
        "SALES-LT-031": [(share, 2, [office]), (windows[2], 18, [office])],
        "eng-build-03": [(ssh, 26, [office]), (db, 340, [office])],
        "eng-lt-07": [(ssh, 3, [office])],
        "web-rocky-01": [(ssh, 7, [office]), (web[0], 2100, [office, branch, outside]), (web[1], 18400, [office, branch, outside])],
    }
    for host, lines in used.items():
        batch = []
        for back in range(1, 11):
            for p, n, nets in lines:
                batch.append({k: p[k] for k in ("protocol", "port", "program", "path", "service") if p.get(k)} | {
                    "day": ago(days=back)[:10], "connections": max(1, n + back % 3), "networks": nets, "last_at": ago(days=back, hours=2)})
        dev(host, "POST", "/ports/observations", {"items": batch})


def ransomware_closed():
    for i in items("/ransomware/incidents?status=open"):
        adm("POST", f"/devices/{i['device_id']}/ransomware/incidents/{i['id']}/resolve", {"resolution": "test"})


PARTS = [names, inventory, locations, usb, people, sync, netboot, bans, reports, drivers, firmware, ports, idle]
# Open incidents put a warning on every page, so these run only when named, for their own pictures.
LATER = [apps, office_apps, rpm_app, android_agent, approval, approval_closed, reinstall, ransomware, ransomware_closed,
         packages_waiting, packages_waiting_closed, break_glass, break_glass_closed]
wanted = sys.argv[1:]
for part in PARTS + LATER:
    if part.__name__ in wanted or (not wanted and part in PARTS):
        print(part.__name__)
        part()
