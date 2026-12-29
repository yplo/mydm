# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Writes app-icons-feeds.json: which kind of icon fits an app, from the package lists of winget,
Chocolatey, the Linux distributions and F-Droid (README.md), and app-icons.bin: both lists packed for
the programs.

Usage: python schema/app-icons/build.py <packages.csv> [--show <name> ...]
       python schema/app-icons/build.py --pack     only app-icons.bin, after a change by hand

The CSV is an export of a MyDM server's `feed_packages` (the query is in README.md). Every tag,
section and category of every list votes for a kind; an app is listed when the votes are clear.
"""
import collections
import csv
import gzip
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).parent
FAMILY = {"winget_github": "winget", "nuget_v2": "chocolatey", "fdroid": "fdroid",
          "apt": "linux", "rpm": "linux", "alpine": "linux"}

# Tags (winget, Chocolatey) that say a kind by themselves. Broad ones such as `windows`, `file`,
# `editor` or `cross-platform` are left out on purpose.
TAGS = {
    "office": "office office-suite document documents word-processor spreadsheet spreadsheets presentation "
              "pdf pdf-reader pdf-viewer pdf-editor docx xlsx pptx notes note-taking notetaking note markdown "
              "markdown-editor todo to-do task-manager-todo tasks calendar latex ocr knowledge-base productivity typesetting",
    "development": "development developer developer-tools programming ide code coding code-editor compiler debugger "
                   "devops git github gitlab sdk kubernetes k8s docker container containers database sql mysql "
                   "postgresql sqlite mongodb api rest-api nodejs node python java javascript typescript rust golang "
                   "php ruby dotnet terraform cicd ci-cd ci cd linter formatter build-tool build-automation version-control "
                   "scm json yaml decompiler disassembler reverse-engineering hex-editor hexeditor powershell-module runtime jdk jre "
                   "openjdk package-manager text-editor diff merge aws azure helm grpc protobuf cli-development webassembly wasm",
    "graphics": "graphics graphic-design design photo photos photography photo-editor image images image-editor "
                "image-viewer imageviewer drawing paint painting 3d 3d-modeling cad vector svg screenshot screenshots "
                "screen-capture wallpaper raw animation rendering diagram icons font fonts color-picker 3d-printing pixel-art uml",
    "media": "media media-player multimedia video videos audio music sound player mp3 mp4 mkv codec codecs ffmpeg "
             "streaming youtube podcast podcasts radio recorder recording video-editor video-player audio-player "
             "video-editing audio-editor subtitle subtitles karaoke midi daw equalizer transcode iptv lyrics playlist spotify dvd blu-ray",
    "internet": "internet browser web-browser webbrowser chromium web download downloader download-manager torrent "
                "bittorrent p2p ftp sftp cloud cloud-storage file-sharing file-transfer network networking proxy dns "
                "remote remote-desktop remote-control remote-access rdp vnc rss rss-reader feed-reader http webdav wifi "
                "ssh tunnel packet-analyzer",
    "communication": "communication chat messaging messenger instant-messaging im mail email e-mail email-client "
                     "voip meeting meetings video-conferencing videoconferencing conference conferencing collaboration "
                     "social social-media irc matrix telegram discord sms xmpp sip call",
    "security": "security antivirus anti-virus antimalware anti-malware malware password passwords password-manager "
                "privacy encryption encrypt firewall vpn authentication 2fa mfa totp authenticator pgp gpg openpgp "
                "wireguard openvpn certificate certificates vulnerability vulnerability-scanner pentest pentesting "
                "cryptography secrets edr siem forensics yubikey cybersecurity cyber-security",
    "utilities": "utility utilities tool tools system system-tools sysadmin admin administration archive archiver "
                 "compression compress unzip zip 7z rar backup backups file-manager filemanager maintenance cleaner "
                 "uninstaller monitoring system-monitor monitor hardware driver drivers disk disk-usage partition "
                 "benchmark terminal terminal-emulator shell clipboard launcher tweaks virtualization virtual-machine "
                 "registry rename overclocking firmware usb keyboard mouse taskbar explorer window-manager automation "
                 "hotkeys tray iso printer",
    "education": "education educational learning e-learning school flashcards typing language-learning teaching "
                 "students bibliography reference-manager astronomy",
    "games": "game games gaming emulator emulation game-launcher minecraft steam gamepad controller fps rpg mmorpg "
             "strategy puzzle arcade modding mod-manager cloud-gaming nintendo playstation retro-gaming chess roguelike",
    "science": "science scientific math mathematics statistics data-science physics chemistry biology bioinformatics "
               "gis simulation electronics eda pcb engineering numerical research matlab plotting geospatial ham-radio hamradio sdr",
    "ai": "ai artificial-intelligence llm llms machine-learning deep-learning chatgpt gpt openai ollama claude "
          "ai-assistant ai-agent ai-agents generative-ai stable-diffusion large-language-model large-language-models "
          "gemini mcp chatbot agentic local-ai neural-network",
    "business": "business finance accounting crm erp invoice invoicing money budget banking trading crypto "
                "cryptocurrency bitcoin ethereum wallet time-tracking project-management payroll stocks pos bi "
                "business-intelligence helpdesk",
    "health": "health fitness medical medicine wellness dicom meditation workout hospital",
    "travel": "travel maps map navigation gps flight aviation transport",
    "shopping": "shopping e-commerce ecommerce",
    "weather": "weather forecast meteorology",
    "sports": "sport sports football cycling running golf",
    "books": "book books ebook ebooks e-book epub reader-ebook comic comics manga audiobook audiobooks kindle",
}
TAG = {t: k for k, v in TAGS.items() for t in v.split()}
# These name a kind of thing so broadly that any other tag should win over them.
WEAK = set("tool tools utility utilities system code web cloud network productivity monitor monitoring "
           "automation remote design recording ci cd api json python java rust nodejs node golang javascript "
           "typescript dotnet developer development programming admin windows-tools animation collaboration "
           "images image video audio streaming 3d terminal shell keyboard web-browser-control".split())

# Sections of Debian, Ubuntu (RPM and Alpine have none worth a vote): only those that hold apps.
SECTIONS = {
    "games": "games", "graphics": "graphics", "sound": "media", "video": "media", "mail": "communication",
    "comm": "communication", "education": "education", "science": "science", "math": "science",
    "electronics": "science", "hamradio": "science", "vcs": "development", "devel": "development",
    "database": "development", "web": "internet", "net": "internet", "utils": "utilities", "admin": "utilities",
    "shells": "utilities", "tex": "office", "editors": "development",
}
WEAK_SECTIONS = {"web", "net", "utils", "admin", "devel", "editors", "database"}

# Debian packages that are parts of an app, not an app.
PART = re.compile(r"(^lib|^(python|ruby|perl|php|golang|node|fonts?|xfonts|gir1|elpa|r|texlive|task|linux|rust|"
                  r"haskell|ghc|gcc|g|cpp|gstreamer1|vdr|asterisk|postgresql|erlang|lua|ocaml|puppet|nagios|uwsgi|"
                  r"mingw|binutils|firmware|kernel|qml|qt5|qt6|kde|gnome|xfce4|mate|plasma|tryton|horizon|neutron)\d*[-.])|"
                  r"(-|\.)(data|common|core|doc|docs|dev|devel|dbg|dbgsym|debuginfo|bin|base|plugins?|libs?|l10n|i18n|"
                  r"locales?|lang|server|client|daemon|tools|utils|extra|extras|examples|music|sounds?|themes?|all|"
                  r"nox|cli|gtk|gtk3|qt|x11|el|openrc|pyc|udeb|perl|python3?|ruby|java|modules?|headers|source|full|lite)\d*$")

# Names that are everyday words: an app of this name is as likely to be something else.
WORDS = set("""about account action agent air alarm alert all amp app apps arc art assistant atlas audio auto base
basic beam blue board book boost box bridge browser budget build bus cache call camera canvas car card cards cast cat
center chat check clean client clip cloud code color command common compass connect console contact contacts control core
count cover craft cross cube dash data day default delta demo desk desktop dev dialog dictionary digital direct disk
display dock doctor document documents dog dot drive driver drop echo edit editor email engine event events example
explorer express fast feed file files filter fire flash flat flow focus font form forms forum frame free gallery game
games gate gem general google graph green grid group guard guide hello help home hook hub icon image images index info input
install installer journal jump key keys lab launch launcher layer library light line link linker list live local lock log
logger logs loop magic mail main manager map mark master match media memo memory menu message messages meter mini mirror
mix mobile mode module monitor move music my net network new news next note notes now office one open orbit order package
page pages paint panel paper parse pass password path pay phone photo photos pilot pin ping pipe pixel plan planner play
player plus pocket point port portal power present print printer pro process profile program project projects prompt
proxy pulse push quick radio read reader recorder red remote report reports rest ring room root router run runner safe
sample scan scanner scope screen script search secret secure security send server service services session set settings
setup shell shift shop shot show sign simple site smart snap social sound space spark speed split spot stack star start
state station status step stop storage store stream studio style suite support swift switch sync system table tabs tag tap
task tasks team template term terminal test text theme thread tick ticket tile time timer toolbox tool tools top touch
tower track tracker trade transfer translate tray tree trigger tube tune type ui unit update updater upload user utility
vault vector video view viewer vision voice wall wallet watch wave weather web white widget window windows wire word work
workspace cli gui sdk api sql pdf usb gps world write writer zero zip zone zoom""".split())
ARCH = {"x64", "x86", "amd64", "arm64", "win32", "win64", "i386", "aarch64", "32bit", "64bit"}


def words(name):
    return [w for w in re.split(r"[^0-9a-z]+", name.lower()) if w]


def plain(name):
    """The name in plain words without its version and processor: what the matcher compares."""
    out = []
    for w in words(name):
        if out and (w[0].isdigit() or w in ARCH or re.fullmatch(r"v\d+", w)):
            break
        out.append(w)
    # A package for installing or for running without installing is the same app.
    while len(out) > 1 and out[-1] in ("install", "installer", "portable"):
        out.pop()
    return " ".join(out)


def by_hand(name, known, publishers):
    """Whether app-icons.json already decides: the longest start of the name wins there."""
    w = name.split()
    starts = lambda w: any(" ".join(w[:n]) in known and (len(" ".join(w[:n])) > 2 or n == len(w))
                           for n in range(1, len(w) + 1))
    return starts(w) or (w[0] in publishers and starts(w[1:]))


def votes(row, family):
    if family in ("winget", "chocolatey"):
        tags = [t for t in re.split(r"[,;\s]+", row["kw"].lower()) if t]
        found = {}
        for t in tags:
            if t in TAG:
                v = 1 if t in WEAK else 3
                found.setdefault(TAG[t], []).append(v)
        return {k: min(sum(v), 7) for k, v in found.items()}
    if family == "fdroid":
        return {row["category"]: 4} if row["category"] else {}
    section = row["section"].rsplit("/", 1)[-1].lower()
    if row["kind"] == "apt" and section in SECTIONS:
        return {SECTIONS[section]: 2 if section in WEAK_SECTIONS else 5}
    return {}


def pack():
    """Both lists in one gzip file: names as they are compared, one per line for each kind."""
    read = lambda name: json.loads((HERE / name).read_text(encoding="utf-8"))
    hand, feeds = read("app-icons.json"), read("app-icons-feeds.json")
    both = {
        "app_icons_format": 1,
        "publishers": hand["publishers"],
        "kinds": {k: "\n".join(" ".join(words(a)) for a in v) for k, v in hand["kinds"].items()},
        "feeds": {k: "\n".join(v) for k, v in feeds["kinds"].items()},
    }
    data = json.dumps(both, separators=(",", ":")).encode()
    packed = gzip.compress(data, 9, mtime=0)
    (HERE / "app-icons.bin").write_bytes(packed)
    print(f"app-icons.bin: {len(data)} bytes packed into {len(packed)}")


def main():
    args = sys.argv[1:]
    if args == ["--pack"]:
        return pack()
    show = args[args.index("--show") + 1:] if "--show" in args else []
    score = collections.defaultdict(lambda: collections.defaultdict(dict))
    distros = collections.defaultdict(set)
    with open(args[0], encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            family = FAMILY.get(row["kind"])
            if not family:
                continue
            pid = row["package_id"]
            if family == "linux":
                if PART.search(pid):
                    continue
                names = {plain(pid)}
                distros[plain(pid)].add(row["kind"])
            elif family == "chocolatey":
                names = {plain(re.sub(r"\.(install|portable|app)$", "", pid.lower())), plain(row["name"])}
            else:
                names = {plain(row["name"] or pid)}
            v = votes(row, family)
            # Letters outside a to z don't count in a match, so such a name would be a torso.
            if family == "winget" and not row["name"].isascii():
                continue
            for n in names:
                # Several packages of one family with one name: the strongest vote of each kind counts.
                best = score[n][family]
                for k, s in v.items():
                    best[k] = max(best.get(k, 0), s)
    hand = json.loads((HERE / "app-icons.json").read_text(encoding="utf-8"))
    known = {" ".join(words(a)) for v in hand["kinds"].values() for a in v}
    kinds = collections.defaultdict(list)
    for name, families in score.items():
        total = collections.Counter()
        for v in families.values():
            total.update(v)
        ranked = total.most_common(2)
        if name in show:
            print(name, dict(total), {k: dict(v) for k, v in families.items()})
        if not ranked or len(name) < 3 or name.startswith("deprecated ") or name.isdigit() or name in WORDS or len(name.split()) > 6:
            continue
        if by_hand(name, known, hand["publishers"]):
            continue
        # On several lists it is a well-known app; on one list its tags must be clearer. Linux
        # packages that only one kind of distribution has are mostly parts of
        # something, and Android apps bring their own icon.
        several = len(families) > 1
        if not several and ("fdroid" in families or "linux" in families and len(distros[name]) < 2):
            continue
        lead = ranked[0][1] - (ranked[1][1] if len(ranked) > 1 else 0)
        if ranked[0][1] >= (3 if several else 4) and lead >= (1 if several else 3):
            kinds[ranked[0][0]].append(name)
    out = ["{", '  "app_icons_format": 1,', '  "kinds": {']
    blocks = []
    for kind in sorted(kinds):
        lines, cur = [], "     "
        names = sorted(kinds[kind])
        for i, n in enumerate(names):
            t = json.dumps(n) + ("," if i < len(names) - 1 else "")
            if len(cur) + len(t) > 118:
                lines.append(cur)
                cur = "     "
            cur += " " + t
        lines.append(cur)
        blocks.append(f'    "{kind}": [\n' + "\n".join(lines) + "\n    ]")
    out += [",\n".join(blocks), "  }", "}"]
    (HERE / "app-icons-feeds.json").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print({k: len(v) for k, v in sorted(kinds.items())}, sum(map(len, kinds.values())))
    pack()


if __name__ == "__main__":
    main()
