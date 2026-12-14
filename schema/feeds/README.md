# Feed presets

`presets.json` lists ready-made feeds the console offers under **App updates → Feeds → Start
from a preset**: Chocolatey and winget, Debian 11 to 13 and Ubuntu 22.04, 24.04 and 26.04 with their
updates and security suites, Rocky, Alma, EPEL 9 and 10, Fedora 44 and 45 with their updates, Alpine 3.22, 3.23 and edge (main and community), FreeBSD 14 and 15 (quarterly, amd64), vendor repositories (Microsoft, Visual Studio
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
| `epel-9.asc` | https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-9 (fingerprint also on https://fedoraproject.org/security/) | `FF8AD1344597106ECE813B918A3872BF3228467C` |
| `epel-10.asc` | https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-10 (same check) | `7D8D15CBFC4E62688591FB2633D98517E37ED158` |
| `fedora-44.asc` | https://src.fedoraproject.org/rpms/fedora-repos/raw/rawhide/f/RPM-GPG-KEY-fedora-44-primary (same check) | `36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6` |
| `fedora-45.asc` | https://src.fedoraproject.org/rpms/fedora-repos/raw/rawhide/f/RPM-GPG-KEY-fedora-45-primary (same check) | `4F50A6114CD5C6976A7F1179655A4B02F577861E` |
| `microsoft.asc` | https://packages.microsoft.com/keys/microsoft.asc | `BC528686B50D79E339D3721CEB3E94ADBE1229CF` |
| `microsoft-2025.asc` | https://packages.microsoft.com/keys/microsoft-2025.asc (repositories for releases since 2025, such as Ubuntu 26.04) | `AA86F75E427A19DD33346403EE4D7792F748182B` |
| `docker.asc` | https://download.docker.com/linux/debian/gpg (the same key for Ubuntu) | `9DC858229FC7DD38854AE2D88D81803C0EBFCD88` |
| `google-linux.asc` | https://dl.google.com/linux/linux_signing_key.pub | `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796` |
| `alpine-4a6a0840.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-4a6a0840.rsa.pub (x86_64, x86) | SHA-256 of the key: `4E0C26751A474DB486B0A8F37E37FF02E12465E8CEA8EF08614AC173CB870F28` |
| `alpine-5243ef4b.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-5243ef4b.rsa.pub (x86) | SHA-256 of the key: `40E738CCE781C04CAC98ADF11A1574EFDF84209661F6C93098013A0B4809CA00` |
| `alpine-5261cecb.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-5261cecb.rsa.pub (x86_64) | SHA-256 of the key: `BB1F0937C138E81A838E0958C4C756547DAC85794E38BF1A5536A0808DCF95F2` |
| `alpine-58199dcc.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-58199dcc.rsa.pub (aarch64) | SHA-256 of the key: `635A0325AC8C11EC329698586CD2A8E54C18BA376D5D4BC215A489E1A774FB88` |
| `alpine-6165ee59.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub (x86_64) | SHA-256 of the key: `8A70FC55F1A6FB2A392AD5A3E71AFF82A637B2B33659C046F6B6A909BB5D1AB7` |
| `alpine-61666e3f.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-61666e3f.rsa.pub (x86) | SHA-256 of the key: `06216DB06044F26845FF610F2C253863B9E01FBD4C5557871B8BFA2F5AC96E95` |
| `alpine-616ae350.rsa.pub` | https://git.alpinelinux.org/aports/plain/main/alpine-keys/alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub (aarch64) | SHA-256 of the key: `479F16F4170A9EA0C65E1DE854860949B1A549CFA1F43552F7A2E821C9E2F409` |

Debian signs each release with its own key and the neighbouring releases' keys, so the Debian
presets carry the keys of the adjacent releases too. EPEL and Fedora sign their packages but not
their package lists (`repomd.xml`): their presets set `package_signatures`, so staging checks each
downloaded package's own signature against the preset's key instead (added 2 Dec 2026; EPEL 9 was
read as `trusted` before, with every version in review).

Alpine keys are RSA public keys in PEM, not OpenPGP: their pin is the SHA-256 of the key's
SubjectPublicKeyInfo (`openssl pkey -pubin -in <file> -outform DER | sha256sum`). Alpine signs
each architecture with its own keys; the Alpine presets carry the keys of x86_64, aarch64 and x86
so changing the architecture needs no other key. They were checked against the copies in the
`alpine:3.23` container image (`/usr/share/apk/keys`).

FreeBSD repositories carry their key in the signed catalogue and are trusted by its fingerprint, so
there is no key file: the FreeBSD presets pin
`b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438`, the SHA-256 FreeBSD ships in
`share/keys/pkg/trusted/pkg.freebsd.org.2013102301` of its source tree (and as
`/usr/share/keys/pkg/trusted` on every installation).

To refresh a key: fetch it from the source above, compare the fingerprint with the one the
publisher documents, replace the file (LF line endings), update the pin in
`server/crates/mdm-feeds/src/presets.rs` and this table, and run
`cargo test -p mdm-feeds presets -- --include-ignored` (the ignored test reads every signed
preset's index over the network).
