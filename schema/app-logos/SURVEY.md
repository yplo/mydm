# Survey: often-used apps without a good icon

Made on 26 December 2026 to choose the apps that get a bundled icon ([README](README.md)): the 100
most-used apps across Windows, Linux and Android whose own icon is missing, smaller than 128 pixels or
on a solid background, and 67 more. Of the 167 apps, 52 show their official logo, 42 an icon MyDM drew after
theirs, and 73 the platform's icon for their
kind where MyDM has no sharp one of their own.

<!-- toc:begin -->
**Contents**

- [How the apps were chosen](#how-the-apps-were-chosen)
- [The 100 apps](#the-100-apps)
- [Also included](#also-included)
- [Why a general icon](#why-a-general-icon)
- [Drawn after the app's icon](#drawn-after-the-apps-icon)
<!-- toc:end -->

## How the apps were chosen

- **Windows:** the packages with the most downloads on Chocolatey's community feed (its
  `DownloadCount`, 26 December 2026), 335 of them apps someone would look for in an app store.
- **Linux:** 126 graphical apps by Debian's popularity contest (`by_inst`, 26 December 2026), their
  packages from Ubuntu 24.04. FreeBSD offers mostly the same apps and has no list of its own here.
- **Android:** the install classes Google Play shows for about 125 well-known apps (26 December 2026)
  and F-Droid's published download figures (May and June 2024, the latest found), taken in turn: the
  first of Google Play, the first of F-Droid, the second of Google Play, and so on.
- **Order:** each app has a place on its own platform, and the three platforms count the same. An app
  on several platforms is listed once, with its best place.
- **Left out:** drivers, runtimes, libraries, command-line tools (Wget, curl, jq, FFmpeg, Ghostscript,
  Midnight Commander, Mutt) and Google Play services.
- **Solid background** is measured on the picture itself (`mdm_pkgicon::raster::solid`): no transparent
  part at all, or all four corners and nine tenths of the edge opaque and nearly one colour. An icon
  that fills the picture with rounded corners isn't one, and neither is an Android icon in layers,
  which MyDM draws with rounded corners. A sharp icon on a solid background gives way to a logo or a
  drawing, never to a general icon: those apps keep *their own*.
- **Google Play** gives MyDM no icon: the server never contacts Google, so every app from there counts
  as having none. On the device the agent shows the installed app's own icon.
- **F-Droid's** pictures are full squares by format (62 of the 162 most used). Their packages hold
  icons in layers, which MyDM takes instead, so they aren't in this list.

## The 100 apps

| No. | App | On | Place | What is wrong with its own icon | Shows |
| --- | --- | --- | --- | --- | --- |
| 1 | Adobe Acrobat Reader | Windows, Google Play | 1 | Google Play: none | general icon (office) |
| 2 | LibreOffice Writer | Linux | 1 | Linux: none | redrawn |
| 3 | YouTube | Google Play | 1 | Google Play: none | general icon (media) |
| 4 | Google Chrome | Windows, Google Play | 2 | Google Play: none | general icon (internet) |
| 5 | LibreOffice Calc | Linux | 2 | Linux: none | redrawn |
| 6 | Mozilla Firefox | Windows, Google Play | 3 | Google Play: none | official logo |
| 7 | Zoom | Windows, Google Play | 4 | Google Play: none | general icon (communication) |
| 8 | Microsoft Teams | Windows, Google Play | 5 | Windows: solid background (430 pixels); Google Play: none | its own; from Google Play the general icon (communication) |
| 9 | Document Scanner | Linux | 5 | Linux: none | official logo |
| 10 | Google Maps | Google Play | 5 | Google Play: none | general icon (maps) |
| 11 | TeamViewer | Windows, Google Play | 6 | Google Play: none | general icon (remote_control) |
| 12 | Gmail | Google Play | 7 | Google Play: none | general icon (mail) |
| 13 | Synaptic | Linux | 8 | Linux: only 48 pixels | official logo |
| 14 | Google | Google Play | 9 | Google Play: none | general icon (apps) |
| 15 | 7-Zip | Windows | 10 | Windows: only 48 pixels | redrawn |
| 16 | Files (Nautilus) | Linux | 10 | Linux: none | official logo |
| 17 | Java 8 | Windows | 11 | Windows: none | general icon (development) |
| 18 | Google Photos | Google Play | 11 | Google Play: none | general icon (photo) |
| 19 | Google Drive | Windows, Google Play | 12 | Windows: only 48 pixels; Google Play: none | general icon (cloud_storage) |
| 20 | Videos (Totem) | Linux | 12 | Linux: none | official logo |
| 21 | Shotwell | Linux | 13 | Linux: none | official logo |
| 22 | VLC media player | Windows, Linux, Google Play, F-Droid | 14 | Linux: none; Google Play: none | redrawn |
| 23 | Evolution | Linux | 14 | Linux: none | official logo |
| 24 | GIMP | Windows, Linux | 15 | Linux: none | official logo |
| 25 | Google Meet | Google Play | 15 | Google Play: none | general icon (communication) |
| 26 | PowerShell | Windows | 16 | Windows: none | general icon (development) |
| 27 | WhatsApp | Google Play | 17 | Google Play: none | general icon (communication) |
| 28 | KDE Connect | Linux | 18 | Linux: none | official logo |
| 29 | Transmission | Linux | 19 | Linux: none | official logo |
| 30 | Google TV | Google Play | 19 | Google Play: none | general icon (media) |
| 31 | Rhythmbox | Linux | 20 | Linux: none | official logo |
| 32 | Facebook | Google Play | 21 | Google Play: none | general icon (communication) |
| 33 | Thunar | Linux | 23 | Linux: none | official logo |
| 34 | Google Messages | Google Play | 23 | Google Play: none | general icon (communication) |
| 35 | Dolphin | Linux | 25 | Linux: none | official logo |
| 36 | Google Calendar | Google Play | 25 | Google Play: none | general icon (calendar) |
| 37 | Konsole | Linux | 26 | Linux: none | official logo |
| 38 | Kate | Linux | 27 | Linux: none | official logo |
| 39 | YouTube Music | Google Play | 27 | Google Play: none | general icon (music) |
| 40 | Dropbox | Windows, Google Play | 28 | Windows: none; Google Play: none | general icon (cloud_storage) |
| 41 | Atril | Linux | 28 | Linux: none | general icon (office) |
| 42 | Eye of GNOME | Linux | 29 | Linux: none | official logo |
| 43 | Files by Google | Google Play | 29 | Google Play: none | general icon (files) |
| 44 | Messenger | Google Play | 31 | Google Play: none | general icon (communication) |
| 45 | Instagram | Google Play | 33 | Google Play: none | general icon (communication) |
| 46 | KCalc | Linux | 34 | Linux: none | official logo |
| 47 | Wireshark | Windows, Linux | 35 | Linux: none | redrawn |
| 48 | Google Contacts | Google Play | 35 | Google Play: none | general icon (contacts) |
| 49 | Cheese | Linux | 36 | Linux: none | official logo |
| 50 | Microsoft OneDrive | Google Play | 37 | Google Play: none | general icon (cloud_storage) |
| 51 | FileZilla | Windows, Linux | 38 | Windows: none; Linux: only 48 pixels | general icon (file_transfer) |
| 52 | Xfburn | Linux | 38 | Linux: none | official logo |
| 53 | Phone by Google | Google Play | 39 | Google Play: none | general icon (phone) |
| 54 | Advanced IP Scanner | Windows | 40 | Windows: only 62 pixels | redrawn |
| 55 | TikTok | Google Play | 41 | Google Play: none | general icon (media) |
| 56 | Spotify | Windows, Google Play | 43 | Google Play: none | general icon (music) |
| 57 | Snapchat | Google Play | 43 | Google Play: none | general icon (communication) |
| 58 | Thunderbird | Windows, Linux | 45 | Linux: none | official logo |
| 59 | Google Keep | Google Play | 45 | Google Play: none | general icon (notes) |
| 60 | Samsung Internet | Google Play | 47 | Google Play: none | general icon (internet) |
| 61 | Brave | Windows, Google Play | 49 | Windows: none; Google Play: none | general icon (internet) |
| 62 | gedit | Linux | 49 | Linux: none | official logo |
| 63 | Google Calculator | Google Play | 49 | Google Play: none | general icon (calculator) |
| 64 | GParted | Linux | 50 | Linux: none | official logo |
| 65 | Citrix Workspace | Windows, Google Play | 51 | Windows: solid background (256 pixels); Google Play: none | its own; from Google Play the general icon (remote_control) |
| 66 | Netflix | Google Play | 51 | Google Play: none | general icon (media) |
| 67 | Google Clock | Google Play | 53 | Google Play: none | general icon (utilities) |
| 68 | Greenshot | Windows | 55 | Windows: solid background (256 pixels) | its own |
| 69 | Remmina | Linux | 55 | Linux: none | official logo |
| 70 | Link to Windows | Google Play | 55 | Google Play: none | general icon (utilities) |
| 71 | GDebi | Linux | 56 | Linux: none | redrawn |
| 72 | Brasero | Linux | 57 | Linux: none | official logo |
| 73 | Audacity | Windows, Linux | 58 | Linux: none | redrawn |
| 74 | Telegram | Windows, Google Play | 59 | Google Play: none | official logo |
| 75 | HexChat | Linux | 59 | Linux: none | official logo |
| 76 | Nemo | Linux | 61 | Linux: none | redrawn |
| 77 | Google Gemini | Google Play | 61 | Google Play: none | general icon (ai) |
| 78 | Pidgin | Linux | 62 | Linux: none | redrawn |
| 79 | Character Map | Linux | 63 | Linux: none | redrawn |
| 80 | Microsoft Word | Google Play | 63 | Google Play: none | general icon (office) |
| 81 | Signal | Windows, Google Play | 65 | Google Play: none | general icon (communication) |
| 82 | LinkedIn | Google Play | 65 | Google Play: none | general icon (communication) |
| 83 | Autoruns | Windows | 67 | Windows: solid background (512 pixels) | its own |
| 84 | GNU Emacs | Linux | 67 | Linux: none | redrawn |
| 85 | Microsoft Excel | Google Play | 67 | Google Play: none | general icon (office) |
| 86 | Engrampa | Linux | 68 | Linux: none | official logo |
| 87 | WhatsApp Business | Google Play | 69 | Google Play: none | general icon (communication) |
| 88 | Google Earth | Windows, Google Play | 70 | Google Play: none | general icon (maps) |
| 89 | Caja | Linux | 70 | Linux: none | official logo |
| 90 | Eye of MATE | Linux | 71 | Linux: none | official logo |
| 91 | Microsoft PowerPoint | Google Play | 71 | Google Play: none | general icon (office) |
| 92 | Pluma | Linux | 72 | Linux: none | official logo |
| 93 | Samsung Health | Google Play | 73 | Google Play: none | general icon (health) |
| 94 | WPS Office | Windows, Google Play | 74 | Google Play: none | general icon (office) |
| 95 | MATE Calculator | Linux | 74 | Linux: none | official logo |
| 96 | Google Wallet | Google Play | 75 | Google Play: none | general icon (payment) |
| 97 | Samsung Notes | Google Play | 77 | Google Play: none | general icon (notes) |
| 98 | PCManFM | Linux | 78 | Linux: none | redrawn |
| 99 | Microsoft 365 and Office | Windows | 79 | Windows: only 54 pixels | general icon (office) |
| 100 | CapCut | Google Play | 79 | Google Play: none | general icon (media) |

## Also included

Apps of an earlier count by platform, and LibreOffice's other programs.

| App | What is wrong with its own icon | Shows |
| --- | --- | --- |
| LibreOffice | none or a small one | redrawn |
| LibreOffice Draw | none or a small one | redrawn |
| LibreOffice Impress | none or a small one | redrawn |
| Paint.NET | none or a small one | general icon (graphics) |
| PuTTY | none or a small one | official logo |
| K-Lite Codec Pack | none or a small one | redrawn |
| Belgium eID | none or a small one | redrawn |
| Limbo x86 PC Emulator | F-Droid: only 64 pixels | redrawn |
| IrfanView | none or a small one | redrawn |
| Postman | none or a small one | general icon (development) |
| Power BI Desktop | Windows: none | general icon (business) |
| PHP | Windows: none | official logo |
| 3CX | Windows: only 94 pixels | general icon (phone) |
| AutoHotkey | Windows: only 64 pixels | official logo |
| GoTo Meeting | none or a small one | general icon (communication) |
| Ruby | Windows: only 48 pixels | official logo |
| Opera | Windows: only 48 pixels; Google Play: none | general icon (internet) |
| OpenVPN | Google Play: none | general icon (security) |
| BGInfo | Windows: only 32 pixels | general icon (utilities) |
| ImageMagick | none or a small one | redrawn |
| Zoiper | Windows: none | general icon (phone) |
| TightVNC | Windows: only 90 pixels | redrawn |
| Jabra Direct | Windows: only 100 pixels | general icon (communication) |
| Discord | Windows: none; Google Play: none | general icon (communication) |
| ImageGlass | Windows: none | general icon (graphics) |
| Nmap and Zenmap | none or a small one | redrawn |
| IntelliJ IDEA Community | Windows: none | general icon (development) |
| Fiddler Classic | Windows: none | general icon (development) |
| XnView | none or a small one | redrawn |
| Sourcetree | Windows: only 48 pixels | general icon (development) |
| PeaZip | Windows: only 48 pixels | redrawn |
| Advanced Port Scanner | Windows: none | redrawn |
| Cppcheck | Windows: only 65 pixels | redrawn |
| MobaXterm | Windows: only 48 pixels | redrawn |
| NanaZip | Windows: only 64 pixels | redrawn |
| Weasis | Windows: only 64 pixels | official logo |
| Gpg4win | Windows: only 48 pixels | redrawn |
| LibreWolf | Windows: only 64 pixels | redrawn |
| BlueScreenView | Windows: only 32 pixels | redrawn |
| QEMU | Windows: only 48 pixels | redrawn |
| IDLE | Linux: none | official logo |
| K3b | Linux: none | official logo |
| SpaceSniffer | Windows: only 48 pixels | redrawn |
| FreeCommander XE | Windows: none | redrawn |
| Terminals | Windows: only 64 pixels | redrawn |
| dotPeek | none or a small one | general icon (development) |
| Kdenlive | Linux: none | official logo |
| HxD | Windows: only 100 pixels | redrawn |
| Geany | Linux: none | official logo |
| Blender | Linux: none | official logo |
| HandBrake | Linux: none | official logo |
| Vinagre | Linux: none | redrawn |
| Caffeine | Windows: only 64 pixels | redrawn |
| NetTime | Windows: only 48 pixels | redrawn |
| Nextcloud Desktop | Linux: none; Google Play: none | general icon (cloud_storage) |
| Dia | Linux: none | official logo |
| Xpdf | Linux: none | redrawn |
| KRDC | Linux: none | official logo |
| GNU Octave | Linux: none | official logo |
| Scribus | Linux: none | redrawn |
| gThumb | Linux: none | official logo |
| Marble | Linux: none | official logo |
| Gufw | Linux: only 48 pixels | official logo |
| Hardinfo | Linux: none | official logo |
| Gnumeric | Linux: none | official logo |
| digiKam | Linux: none | official logo |
| Krita | Linux: none | official logo |

## Why a general icon

What each maker's rules say, in short, read on 26 December 2026. Where a page couldn't be read, the app
gets a general icon too, unless nothing else speaks against a drawing.

| App | Rule | Page |
| --- | --- | --- |
| Microsoft 365 and Office | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Java 8 | Oracle's logos generally can't be used without a licence. | <https://www.oracle.com/legal/logos/> |
| Google Drive | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Paint.NET | Logo and icon are under CC BY-NC-ND 2.5: not for commercial use, no changed versions. | <https://www.getpaint.net/license.html> |
| PowerShell | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Dropbox | Its logos may not be edited, changed, distorted or recoloured. | <https://www.dropbox.com/branding> |
| FileZilla | Its trademark policy doesn't allow its logos on other products. | <https://filezilla-project.org/trademark.php> |
| Brave | Its logos may not be used without Brave's written consent. | <https://brave.com/terms-of-use/> |
| Postman | Its logo may not be changed, and its use needs approval. | <https://www.postman.com/company/press-media/> |
| Power BI Desktop | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| 3CX | Its logo needs 3CX's written consent and may not be redrawn. | <https://www.3cx.com/> |
| GoTo Meeting | Not read (its page refuses automated reading); its partner guide allows only the artwork it provides. | <https://www.goto.com/> |
| Atril | Its icon holds the shape of Adobe's Acrobat logo. Adobe's page refuses automated reading; treated as not allowed. | <https://www.adobe.com/legal/permissions/trademarks.html> |
| Opera | Nobody may create their own art for the Opera logo or icon. | <https://brand.opera.com/> |
| OpenVPN | The keyhole logo may not be used without OpenVPN's written consent. | <https://openvpn.net/legal/> |
| BGInfo | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Zoiper | Content of its site, logos and icons included, may not be reproduced or changed. | <https://www.zoiper.com/en/terms-and-conditions> |
| Jabra Direct | Its logo needs a licence; other use may violate the trademark. | <https://www.jabra.com/footerpages/trademarks> |
| Discord | Its marks need Discord's permission, except to say that a product works with Discord. | <https://discord.com/branding> |
| ImageGlass | Written permission is needed before its logo is used in a distributed work. | <https://imageglass.org/license> |
| IntelliJ IDEA Community | Files only under a licence that can't be passed on, and imitating them isn't allowed. | <https://www.jetbrains.com/company/brand/> |
| Fiddler Classic | No Progress logo may be used without its written consent. | <https://www.progress.com/legal/trademarks/trademarks-use-policy> |
| Sourcetree | Logos only exactly as shown; other uses need Atlassian's written approval. | <https://www.atlassian.com/legal/trademark> |
| dotPeek | Files only under a licence that can't be passed on, and imitating them isn't allowed. | <https://www.jetbrains.com/company/brand/> |
| Nextcloud Desktop | For its desktop app no Nextcloud mark may be used beyond fair use. | <https://nextcloud.com/trademarks/> |
| Adobe Acrobat Reader | Not read, or no sentence found that allows it (Adobe's page refuses automated reading); treated as not allowed. | <https://www.adobe.com/legal/permissions/trademarks.html> |
| YouTube | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Google Chrome | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Zoom | Not read, or no sentence found that allows it (Zoom); treated as not allowed. | <https://www.zoom.com/en/trust/trademark/> |
| Microsoft Teams | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Google Maps | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| TeamViewer | Not read, or no sentence found that allows it (TeamViewer); treated as not allowed. | <https://www.teamviewer.com/en/legal/> |
| Gmail | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Google | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Google Photos | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Google Meet | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| WhatsApp | Logos only as its guidelines allow or with Meta's permission, never changed. | <https://about.meta.com/brand/resources/> |
| WhatsApp Business | Logos only as its guidelines allow or with Meta's permission, never changed. | <https://about.meta.com/brand/resources/> |
| Google TV | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Facebook | Logos only as its guidelines allow or with Meta's permission, never changed. | <https://about.meta.com/brand/resources/> |
| Google Messages | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Google Calendar | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| YouTube Music | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Files by Google | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Messenger | Logos only as its guidelines allow or with Meta's permission, never changed. | <https://about.meta.com/brand/resources/> |
| Instagram | Logos only as its guidelines allow or with Meta's permission, never changed. | <https://about.meta.com/brand/resources/> |
| Google Contacts | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Microsoft OneDrive | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Phone by Google | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| TikTok | Its logos and icons need TikTok's prior written permission. | <https://developers.tiktok.com/doc/getting-started-design-guidelines> |
| Spotify | Not read, or no sentence found that allows it (Spotify's guidelines cover apps that use its service); treated as not allowed. | <https://developer.spotify.com/documentation/design> |
| Snapchat | Not read, or no sentence found that allows it (Snap); treated as not allowed. | <https://www.snap.com/brand-guidelines> |
| Google Keep | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Samsung Internet | Not read, or no sentence found that allows it (Samsung); treated as not allowed. | <https://www.samsung.com/> |
| Google Calculator | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Citrix Workspace | Not read, or no sentence found that allows it (Citrix); treated as not allowed. | <https://www.citrix.com/about/legal/brand-guidelines/> |
| Netflix | Not read, or no sentence found that allows it (its brand site is open to partners only); treated as not allowed. | <https://brand.netflix.com/> |
| Google Clock | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Greenshot | Its logo may not be used in other products without written permission. | <https://github.com/greenshot/greenshot> |
| Link to Windows | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Google Gemini | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Microsoft Word | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Signal | Only the unchanged logo, under strict rules for its size and surroundings; nothing similar to it. | <https://signal.org/brand/> |
| LinkedIn | Not read, or no sentence found that allows it (LinkedIn); treated as not allowed. | <https://brand.linkedin.com/policies> |
| Autoruns | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Microsoft Excel | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Google Earth | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Microsoft PowerPoint | No logo, graphic or image from a Microsoft website may be copied or retransmitted unless Microsoft expressly permits it. | <https://learn.microsoft.com/en-us/legal/termsofuse> |
| Samsung Health | Not read, or no sentence found that allows it (Samsung); treated as not allowed. | <https://www.samsung.com/> |
| WPS Office | Not read, or no sentence found that allows it (WPS); treated as not allowed. | <https://www.wps.com/> |
| Google Wallet | Don't imitate Google's logo or visual identity, product icons included. | <https://about.google/brand-resource-center/guidance/> |
| Samsung Notes | Not read, or no sentence found that allows it (Samsung); treated as not allowed. | <https://www.samsung.com/> |
| CapCut | Not read, or no sentence found that allows it (CapCut); treated as not allowed. | <https://www.capcut.com/> |

## Drawn after the app's icon

For these no rule against it was found. *Not read* marks makers whose page refuses automated reading or
didn't answer.

| App | Rule | Page |
| --- | --- | --- |
| LibreOffice | *Not read*: the site refuses automated reading or didn't answer | <https://wiki.documentfoundation.org/TradeMark_Policy> |
| LibreOffice Writer | *Not read*: the site refuses automated reading or didn't answer | <https://wiki.documentfoundation.org/TradeMark_Policy> |
| LibreOffice Calc | *Not read*: the site refuses automated reading or didn't answer | <https://wiki.documentfoundation.org/TradeMark_Policy> |
| LibreOffice Draw | *Not read*: the site refuses automated reading or didn't answer | <https://wiki.documentfoundation.org/TradeMark_Policy> |
| LibreOffice Impress | *Not read*: the site refuses automated reading or didn't answer | <https://wiki.documentfoundation.org/TradeMark_Policy> |
| 7-Zip | No rule for its logo found | <https://www.7-zip.org/license.txt> |
| Advanced IP Scanner | No rule for its logo found | <https://www.advanced-ip-scanner.com/> |
| K-Lite Codec Pack | No rule for its logo found | <https://codecguide.com/> |
| Belgium eID | No rule for its logo found | <https://eid.belgium.be/> |
| Limbo x86 PC Emulator | No rule for its logo found | <https://github.com/limboemu/limbo> |
| VLC media player | Its trademarks may be used for open-source programs. | <https://www.videolan.org/videolan/policy.html> |
| IrfanView | No rule for its logo found | <https://www.irfanview.com/> |
| ImageMagick | Its licence grants no rights in its trademarks; no rule for its logo found | <https://imagemagick.org/script/license.php> |
| TightVNC | No rule for its logo found | <https://www.tightvnc.com/> |
| Nmap and Zenmap | Its licence grants no rights in its trademarks; no rule for its logo found | <https://nmap.org/npsl/> |
| XnView | No rule for its logo found | <https://www.xnview.com/> |
| GDebi | No rule for its logo found | <https://launchpad.net/gdebi> |
| PeaZip | No rule for its logo found | <https://peazip.github.io/> |
| Audacity | No rule for its logo found | <https://www.audacityteam.org/> |
| Advanced Port Scanner | No rule for its logo found | <https://www.advanced-port-scanner.com/> |
| Nemo | No rule for its logo found | <https://github.com/linuxmint/nemo> |
| Cppcheck | No rule for its logo found | <https://cppcheck.sourceforge.io/> |
| MobaXterm | No rule for its logo found | <https://mobaxterm.mobatek.net/> |
| Pidgin | No rule for its logo found | <https://pidgin.im/> |
| Character Map | No rule for its logo found | <https://foundation.gnome.org/trademark-and-logo> |
| NanaZip | No rule for its logo found | <https://github.com/M2Team/NanaZip> |
| Wireshark | No rule for its logo found | <https://www.wireshark.org/> |
| GNU Emacs | *Not read*: the site refuses automated reading or didn't answer | <https://www.gnu.org/software/emacs/> |
| Gpg4win | No rule for its logo found | <https://www.gpg4win.org/> |
| LibreWolf | No rule for its logo found | <https://librewolf.net/> |
| PCManFM | No rule for its logo found | <https://github.com/lxde/pcmanfm> |
| BlueScreenView | No rule for its logo found | <https://www.nirsoft.net/utils/blue_screen_view.html> |
| QEMU | *Not read*: the site refuses automated reading or didn't answer | <https://wiki.qemu.org/Logo> |
| SpaceSniffer | No rule for its logo found | <http://www.uderzo.it/main_products/space_sniffer/> |
| FreeCommander XE | *Not read*: the site refuses automated reading or didn't answer | <https://freecommander.com/> |
| Terminals | No rule for its logo found | <https://github.com/terminals-Origin/Terminals> |
| HxD | *Not read*: the site refuses automated reading or didn't answer | <https://mh-nexus.de/en/hxd/> |
| Vinagre | No rule for its logo found | <https://foundation.gnome.org/trademark-and-logo> |
| Caffeine | No rule for its logo found | <https://www.zhornsoftware.co.uk/caffeine/> |
| NetTime | No rule for its logo found | <https://www.timesynctool.com/> |
| Xpdf | No rule for its logo found | <https://www.xpdfreader.com/> |
| Scribus | *Not read*: the site refuses automated reading or didn't answer | <https://www.scribus.net/> |
