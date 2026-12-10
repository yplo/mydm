# Boot image presets


`presets.json` lists the Linux installation media MyDM can download for network boot installs
(docs/design/first-run-setup-recovery-and-system-status-in-the-web-admin.md, "Boot images for
network installs"): Ubuntu 24.04 and 26.04 LTS, Debian 13, Rocky Linux 9 and 10, AlmaLinux 9 and
10, and the Fedora 45 netinstall for Bazzite and other bootc images. Windows media are never
listed (licence): admins upload them. `mdm-feeds` embeds the file and the keys
(`mdm_feeds::boot_images`); staging downloads an image only when an admin (or demo mode, which
takes every preset) asks for it.

Each preset names a folder (`base_url`), the ISO's file name (`*` matches a point release; the
highest one wins), the checksum list and, unless the list is signed inline, its detached
signature. Staging reads the list, checks its signature against the preset's keys, then
downloads the ISO and keeps it only when its SHA-256 matches. A checksum list whose own name has
a `*` (Fedora's) is found in the folder's listing. A new release is a new entry.

## Signing keys

The files in `keys/` are trust anchors, like the feed preset keys: changing or adding one is a
security-relevant change for the owner to review (AGENTS.md §7). `mdm_feeds::boot_images::KEYS`
pins each file's primary key fingerprint and its test fails when a file and its pin disagree.
Every signature was checked with `gpg --verify` against the published lists on 6 Dec 2026.

| File | Source | Primary key fingerprint |
| --- | --- | --- |
| `ubuntu-cdimage.asc` | keyserver.ubuntu.com, Ubuntu CD Image Automatic Signing Key (2012), minimal export | `843938DF228D22F7B3742BC0D94AA3F0EFE21092` |
| `debian-cd.asc` | keyserver.ubuntu.com, Debian CD signing key, minimal export (listed on https://www.debian.org/CD/verify) | `DF9B9C49EAA9298432589D76DA87E80D6294BE9B` |
| `rocky-9.asc` | https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 | `21CB256AE16FC54C6E652949702D426D350D275D` |
| `rocky-10.asc` | https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-10 | `FC226859C0860BF0DDB95B085B106C736FEDFC85` |
| `alma-9.asc` | https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-9 | `BF18AC2876178908D6E71267D36CB86CB86B3716` |
| `alma-10.asc` | https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-10 | `EE6DB7B98F5BF5EDD9DA0DE5DEE5C11CC2A1E572` |
| `fedora-45.asc` | https://fedoraproject.org/fedora.gpg (Fedora 45) | `4F50A6114CD5C6976A7F1179655A4B02F577861E` |
