#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: fill the app store branch test server (lab-store-run.sh) with a store worth
screenshotting (PLAN.md, "App lifecycle and internal app store": full-screen store).

- Windows and Linux: five approved apps offered as desktop.store_app@1 in categories. 7-Zip,
  Notepad++ and VLC are real, with the icons of their packages (lab_real_apps.py downloads them
  once; OFFLINE=1 takes them from its cache, NO_DOWNLOADS=1 offers made-up apps instead). The
  made-up ones have drawn icons: "Team Notes" is the installable lab test package
  (.lab/test-packages, mydm-lab-app 1.1.0), the others carry small placeholder packages.
- Android: the four lab APKs from android/testapp (built with -PtestappId/-PtestappLabel) as
  AVAILABLE apps.
- Unapproved apps: three feeds (Chocolatey, Ubuntu, F-Droid) with a few cached packages, and
  mdm.agent_ui@1 store_show_unapproved on.
- One group "Store lab" with the policy, and enrollment tokens for windows, linux and android.

Writes .lab-store/seed.json (group, tokens). Run after `lab-store-run.sh up`:
    python server/deploy/lab-store-seed.py
Another test server: LAB=<its secrets folder> DB=<its database> API=<its /api/v1> (e.g. the network
boot server of lab-win7-pxe-test.py, to show the store on Windows 7 and 8.1).
"""
import io
import json
import os
import subprocess
import sys
import urllib.request
import uuid

import lab_real_apps

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.environ.get("LAB") or os.path.join(ROOT, ".lab-store")
MAIN_LAB = os.path.join(ROOT, "..", "mydm", ".lab")
API = os.environ.get("API", "http://127.0.0.1:18880/api/v1")
TOKEN = open(os.path.join(LAB, "admin.txt")).read().strip()
DB = os.environ.get("DB", "mdm_store_lab")
TENANT = "00000000-0000-0000-0000-000000000001"


def call(method, path, body=None, raw=None, headers=None):
    h = {"Authorization": "Bearer " + TOKEN}
    data = None
    if raw is not None:
        data = raw
        h["Content-Type"] = "application/octet-stream"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    r = urllib.request.Request(API + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r) as resp:
            t = resp.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode(errors='replace')}")


def sql(q):
    cmd = ["wsl", "-d", os.environ.get("MYDM_WSL", "podman-machine-default"), "-u", "root", "--exec", "podman", "exec", "-i", "mdm-db", "psql",
           "-U", "mdm", "-d", DB, "-v", "ON_ERROR_STOP=1", "-tA"]
    p = subprocess.run(cmd, input=q, capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit("psql: " + p.stderr)
    return p.stdout.strip()


def icon(letter, colour, shape):
    from PIL import Image, ImageDraw, ImageFont

    s = 256
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((8, 8, s - 8, s - 8), radius=56, fill=colour)
    light = (255, 255, 255, 235)
    if shape == "note":
        d.rounded_rectangle((70, 56, 186, 200), radius=14, fill=light)
        for y in (92, 122, 152):
            d.line((92, y, 164, y), fill=colour, width=10)
    elif shape == "box":
        d.polygon([(128, 52), (200, 92), (200, 172), (128, 212), (56, 172), (56, 92)], fill=light)
        d.line((56, 92, 128, 132, 200, 92), fill=colour, width=10)
        d.line((128, 132, 128, 212), fill=colour, width=10)
    elif shape == "code":
        d.line((100, 80, 56, 128, 100, 176), fill=light, width=20, joint="curve")
        d.line((156, 80, 200, 128, 156, 176), fill=light, width=20, joint="curve")
    elif shape == "play":
        d.polygon([(96, 64), (196, 128), (96, 192)], fill=light)
    elif shape == "chart":
        for i, h in enumerate((70, 120, 95, 150)):
            x = 62 + i * 36
            d.rounded_rectangle((x, 200 - h, x + 24, 200), radius=6, fill=light)
    else:
        try:
            f = ImageFont.truetype("arialbd.ttf", 150)
        except OSError:
            f = ImageFont.load_default()
        d.text((s / 2, s / 2), letter, font=f, fill=light, anchor="mm")
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def upload(data, name, media="application/octet-stream"):
    return call("POST", "/content", raw=data, headers={"x-filename": name})


def catalog_app(platform, ident, name, desc, icon):
    """`icon`: the stored picture's SHA-256, or a picture to store."""
    icon_sha256 = upload(icon, "icon.png")["sha256"] if isinstance(icon, bytes) else icon
    app_id = str(uuid.uuid4())
    sql(
        f"""INSERT INTO apps (id, tenant_id, platform, identifier, name, description, created_by, icon_sha256, icon_type)
        VALUES ('{app_id}', '{TENANT}', '{platform}', '{ident}', $q${name}$q$, $q${desc}$q$, 'lab-seed', '{icon_sha256}', 'image/png')
        ON CONFLICT (tenant_id, platform, identifier) DO UPDATE SET name = EXCLUDED.name, icon_sha256 = EXCLUDED.icon_sha256, icon_type = EXCLUDED.icon_type, description = EXCLUDED.description;
        SELECT id FROM apps WHERE tenant_id = '{TENANT}' AND platform = '{platform}' AND identifier = '{ident}';"""
    )
    return sql(f"SELECT id FROM apps WHERE tenant_id = '{TENANT}' AND platform = '{platform}' AND identifier = '{ident}'")


# Real apps come with their real package for Windows, and its icon for both systems (Linux gets a
# placeholder package). NO_DOWNLOADS=1: the same IDs under made-up names with drawn icons, for tests
# without internet. A drawing never goes under a real app's name.
REAL = {"archiver": "7-zip", "editor": "notepad-plus-plus", "media": "vlc"}
MADE_UP = {"archiver": ("File Archiver", "MyDM Lab"), "editor": ("Code Editor", "MyDM Lab"), "media": ("Media Player", "MyDM Lab")}

DESKTOP = [
    # id, name, publisher, category, shape, colour, description
    ("teamnotes", "Team Notes", "MyDM Lab", "Productivity", "note", (37, 99, 235, 255),
     "Shared notes and checklists for your team."),
    ("archiver", "7-Zip", "Igor Pavlov", "Utilities", "box", (22, 128, 61, 255),
     "File archiver with a high compression ratio."),
    ("editor", "Notepad++", "Notepad++ Team", "Development", "code", (124, 58, 237, 255),
     "Source code and text editor."),
    ("media", "VLC media player", "VideoLAN", "Media", "play", (234, 88, 12, 255),
     "Plays most multimedia files and streams."),
    ("reports", "Sales Dashboard", "Finance IT", "Business", "chart", (8, 145, 178, 255),
     "Daily sales figures for the regional teams."),
]


def main():
    test = os.path.join(MAIN_LAB, "test-packages")
    msi = open(os.path.join(test, "mydm-lab-app-1.1.0.msi"), "rb").read()
    deb = open(os.path.join(test, "mydm-lab-app_1.1.0_all.deb"), "rb").read()
    product = open(os.path.join(test, "product-code-1.1.0.txt")).read().strip()
    msi_blob = upload(msi, "mydm-lab-app-1.1.0.msi")
    deb_blob = upload(deb, "mydm-lab-app_1.1.0_all.deb")
    settings = [{"type": "mdm.agent_ui@1", "id": "default",
                 "value": {"show_app_store": True, "store_show_unapproved": True,
                           "support_contact": "IT service desk, ext. 4357"}},
                # Helpdesk details for the Android status screen's Help card (screenshots).
                {"type": "mdm.helpdesk@1", "id": "default", "platforms": ["android"],
                 "value": {"name": "IT Service Desk", "phone": "+65 6123 4357",
                           "email": "servicedesk@example.com", "website": "https://help.example.com",
                           "hours": "Mon-Fri 8:00-18:00"}}]
    real = {}
    if os.environ.get("NO_DOWNLOADS") != "1":
        server = lab_real_apps.Server(API, TOKEN)
        try:
            apps = lab_real_apps.load_list(only=list(REAL.values()))
            paths = lab_real_apps.files(apps, lab_real_apps.cache_folder(), offline=os.environ.get("OFFLINE") == "1")
            offers = {a["id"]: lab_real_apps.upload(server, a, paths[a["id"]]) for a in apps}
            icons = lab_real_apps.wait_for_icons(server, apps, {i: o[1] for i, o in offers.items()})
        except lab_real_apps.Problem as e:
            sys.exit(f"{e}\n(NO_DOWNLOADS=1 seeds made-up apps instead)")
        real = {ident: (offers[a][0], icons[a]) for ident, a in REAL.items()}
    names = {}
    for ident, name, pub, cat, shape, colour, desc in DESKTOP:
        if ident in REAL and not real:
            name, pub = MADE_UP[ident]
        names[ident] = name
        sha = real[ident][1] if ident in real else upload(icon(name[0], colour, shape), ident + ".png")["sha256"]
        app_id = catalog_app("windows", "lab:" + ident, name, desc, sha)
        if ident == "teamnotes":
            win = {"format": "msi", "version": "1.1.0", "product_code": product,
                   "mdm": {"sha256": msi_blob["sha256"], "size": len(msi), "app_id": app_id}}
            lin = {"format": "deb", "version": "1.1.0", "package_name": "mydm-lab-app",
                   "mdm": {"sha256": deb_blob["sha256"], "size": len(deb), "app_id": app_id}}
        else:
            ph = upload(f"placeholder package for {name}\n".encode(), ident + ".bin")
            win = {"format": "exe", "version": "1.0", "display_name": name, "install_args": ["/S"],
                   "mdm": {"sha256": ph["sha256"], "size": ph["size"], "app_id": app_id}}
            lin = {"format": "deb", "version": "1.0", "package_name": "lab-" + ident,
                   "mdm": {"sha256": ph["sha256"], "size": ph["size"], "app_id": app_id}}
        if ident in real:
            win = real[ident][0]
            win["mdm"]["app_id"] = app_id
        for plat, v in (("windows", win), ("linux", lin)):
            v.update({"name": name, "publisher": pub, "category": cat})
            settings.append({"type": "desktop.store_app@1", "id": f"{ident}-{plat}", "platforms": [plat], "value": v})

    # Android: the lab APKs, offered AVAILABLE.
    apk_cats = {"notes": ("Productivity", "note", (37, 99, 235, 255)), "survey": ("Field work", "box", (22, 128, 61, 255)),
                "expenses": ("Business", "chart", (8, 145, 178, 255)), "shifts": ("Productivity", "letter", (124, 58, 237, 255))}
    for f, (cat, shape, colour) in apk_cats.items():
        p = os.path.join(LAB, "apks", f + ".apk")
        if not os.path.exists(p):
            continue
        up = call("POST", "/apps/android", raw=open(p, "rb").read(), headers={"x-filename": f + ".apk"})
        v = up["setting"]["value"] if "value" in up["setting"] else up["setting"]
        v["installType"] = "AVAILABLE"
        v.setdefault("mdm", {})["category"] = cat
        # The test apps carry no icon of their own: the policy takes the catalog app's, found by its ID.
        v["mdm"]["app_id"] = catalog_app("android", v["packageName"], up["app"]["name"], "", icon(up["app"]["name"][0], colour, shape))
        settings.append({"type": "android.applications@1", "id": v["packageName"], "platforms": ["android"], "value": v})

    # Reused when the seed runs again (e.g. on a server where it stopped half way).
    pol = next((p for p in call("GET", "/policies") if p["name"] == "App store (lab)"), None)         or call("POST", "/policies", {"name": "App store (lab)"})
    ver = call("POST", f"/policies/{pol['id']}/versions", {"settings": settings})
    group = next((g for g in call("GET", "/device-groups") if g["name"] == "Store lab"), None)         or call("POST", "/device-groups", {"name": "Store lab"})
    call("PUT", f"/device-groups/{group['id']}/policies",
         {"assignments": [{"policy_id": pol["id"], "version": ver["version"], "priority": 10}]})

    # Feeds with cached packages for "Show unapproved apps".
    feeds = {
        "Chocolatey community": ("nuget_v2", [("git", "Git", "Distributed version control"),
                                    ("firefox", "Mozilla Firefox", "Web browser"),
                                    ("inkscape", "Inkscape", "Vector graphics editor"),
                                    ("putty", "PuTTY", "SSH and telnet client"),
                                    ("paint.net", "Paint.NET", "Image and photo editing")]),
        "Ubuntu 24.04 LTS (noble)": ("apt", [("gimp", "GIMP", "GNU Image Manipulation Program"),
                                 ("inkscape", "Inkscape", "vector-based drawing program"),
                                 ("keepassxc", "KeePassXC", "cross-platform password manager"),
                                 ("thunderbird", "Thunderbird", "email, RSS and newsgroup client"),
                                 ("vim", "Vim", "Vi IMproved, a highly configurable text editor")]),
        "F-Droid": ("fdroid", [("org.fdroid.fdroid", "F-Droid", "Free and open source app repository"),
                               ("de.danoeh.antennapod", "AntennaPod", "Podcast manager"),
                               ("org.mozilla.fennec_fdroid", "Fennec", "Web browser"),
                               ("com.nextcloud.client", "Nextcloud", "Files from your Nextcloud server")]),
    }
    # The packages go into the installation's own feed (a new installation has every public preset
    # as a feed: these are preset names), else its first feed of that kind; a "(lab)" feed is made
    # only where there is none, so nothing shows twice.
    for name, (kind, pkgs) in feeds.items():
        fid = str(uuid.uuid4())
        rows = ",".join(f"($q${p}$q$, $q${t}$q$, $q${d}$q$)" for p, t, d in pkgs)
        sql(f"""INSERT INTO app_feeds (id, tenant_id, name, kind, url, created_by)
                SELECT '{fid}', '{TENANT}', '{name} (lab)', '{kind}', 'https://feed.example/{kind}', 'lab-seed'
                 WHERE NOT EXISTS (SELECT 1 FROM app_feeds WHERE tenant_id = '{TENANT}' AND kind = '{kind}')
                ON CONFLICT (tenant_id, name) DO NOTHING;
                INSERT INTO feed_packages (tenant_id, feed_id, package_id, version, name, description, publisher)
                SELECT '{TENANT}', f.id, p.column1, '1.0', p.column2, p.column3, NULL
                  FROM (SELECT id FROM app_feeds WHERE tenant_id = '{TENANT}' AND kind = '{kind}'
                         ORDER BY name <> '{name}', name <> '{name} (lab)', created_at LIMIT 1) f,
                       (VALUES {rows}) p
                ON CONFLICT DO NOTHING;""")

    tokens = {}
    for plat in ("windows", "linux", "android"):
        t = call("POST", "/enrollment-tokens", {"platform": plat, "device_group_id": group["id"], "max_uses": 20})
        tokens[plat] = t["token"]
    out = {"group": group["id"], "policy": pol["id"], "version": ver["version"], "tokens": tokens, "names": names}
    open(os.path.join(LAB, "seed.json"), "w").write(json.dumps(out, indent=2))
    print(f"seeded: policy v{ver['version']} with {len(settings)} settings; tokens in .lab-store/seed.json")


if __name__ == "__main__":
    main()
