# Feed presets

`presets.json` lists ready-made feeds the console offers under **App updates → Feeds → Start
from a preset**: Chocolatey and winget, Debian 11 to 13 and Ubuntu 22.04 and 24.04 with their
updates and security suites, Rocky, Alma and EPEL, vendor repositories (Microsoft, Visual Studio
Code, Docker, Google Chrome) and F-Droid. `mdm-feeds` embeds the file and the keys
(`mdm_feeds::presets`); `GET /api/v1/app-feeds/presets` serves them with `options.signed_by`
filled in. Picking a preset only fills the form: the admin adds the feed, and staging reads
nothing until then. Feeds keep only metadata (package lists, one architecture), never packages.

## Signing keys

The files in `keys/` are trust anchors: staging reads a repository only when its release file is
signed by one of the preset's keys. Changing or adding one is a security-relevant change for the
owner to review (AGENTS.md §7). `mdm_feeds::presets::KEYS` pins each file's primary key
fingerprints, and its test fails when a file and its pin disagree.

| File | Source | Primary key fingerprint |
| --- | --- | --- |
| `debian-11.asc` | https://ftp-master.debian.org/keys/archive-key-11.asc | `1F89983E0081FDE018F3CC9673A4F27B8DD47936` |
| `debian-11-security.asc` | https://ftp-master.debian.org/keys/archive-key-11-security.asc | `AC530D520F2F3269F5E98313A48449044AAD5C5D` |
| `debian-12.asc` | https://ftp-master.debian.org/keys/archive-key-12.asc | `B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8` |
| `debian-12-security.asc` | https://ftp-master.debian.org/keys/archive-key-12-security.asc | `05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0` |
| `debian-13.asc` | https://ftp-master.debian.org/keys/archive-key-13.asc | `04B54C3CDCA79751B16BC6B5225629DF75B188BD` |
| `debian-13-security.asc` | https://ftp-master.debian.org/keys/archive-key-13-security.asc | `5E04A1E3223A19A20706E20F9904613D4CCE68C6` |
| `ubuntu-2018.asc` | keyserver.ubuntu.com, Ubuntu Archive Automatic Signing Key (2018) | `F6ECB3762474EDA9D21B7022871920D1991BC93C` |
| `rocky-9.asc` | https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 | `21CB256AE16FC54C6E652949702D426D350D275D` |
| `rocky-8.asc` | https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-rockyofficial | `7051C470A929F454CEBE37B715AF5DAC6D745A60` |
| `alma-9.asc` | https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-9 | `BF18AC2876178908D6E71267D36CB86CB86B3716` |
| `microsoft.asc` | https://packages.microsoft.com/keys/microsoft.asc | `BC528686B50D79E339D3721CEB3E94ADBE1229CF` |
| `docker.asc` | https://download.docker.com/linux/debian/gpg (the same key for Ubuntu) | `9DC858229FC7DD38854AE2D88D81803C0EBFCD88` |
| `google-linux.asc` | https://dl.google.com/linux/linux_signing_key.pub | `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796` |

Debian signs each release with its own key and the neighbouring releases' keys, so the Debian
presets carry the keys of the adjacent releases too. EPEL signs its packages but not its package
list (`repomd.xml`): its preset is marked `trusted`, so every version it offers needs review.

To refresh a key: fetch it from the source above, compare the fingerprint with the one the
publisher documents, replace the file (LF line endings), update the pin in
`server/crates/mdm-feeds/src/presets.rs` and this table, and run
`cargo test -p mdm-feeds presets -- --include-ignored` (the ignored test reads every signed
preset's index over the network).
