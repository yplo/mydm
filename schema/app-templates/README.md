# Application templates

Ready-made sets of free applications an admin applies to a device group: the apps are tracked from the site's own feeds with automatic approval and offered in the group's App Store. Design and status: `PLAN.md` "Application templates (pre-approved app bundles)" (embedded by `mdm-api`, served at `/api/v1/app-templates`; applied from the App updates page or `mydmctl app-templates`).

| File | Template |
| --- | --- |
| `development-oss.json` | Development (open source) |
| `development-free.json` | Development (free of charge) |
| `office-oss.json` | Office (open source) |
| `office-free.json` | Office (free of charge) |
| `graphics-oss.json` | Graphics and design (open source) |
| `graphics-free.json` | Graphics and design (free of charge) |
| `media-oss.json` | Audio and video (open source) |
| `engineering-oss.json` | Engineering and CAD (open source) |
| `it-admin-oss.json` | IT and administration (open source) |
| `it-admin-free.json` | IT and administration (free of charge) |
| `science-oss.json` | Science and data (open source) |
| `games-oss.json` | Games (open source) |
| `games-free.json` | Games (free of charge) |
| `entertainment-oss.json` | Entertainment (open source) |
| `entertainment-free.json` | Entertainment (free of charge) |
| `ai-oss.json` | Local AI and machine learning (open source) |
| `ai-free.json` | Local AI and machine learning (free of charge) |
| `vcredist.json` | Visual C++ runtime (latest) |
| `dotnet.json` | .NET runtimes (latest) |
| `aspnetcore.json` | ASP.NET Core runtimes (latest) |
| `container-host.json` | Container host tools (open source) |
| `build-tools.json` | Build tools (open source) |

<!-- toc:begin -->
**Contents**

- [Format (`app_template_format` 1)](#format-app_template_format-1)
- [Apps](#apps)
- [Checking](#checking)
<!-- toc:end -->

## Format (`app_template_format` 1)

```json
{
  "app_template_format": 1,
  "id": "office-oss",
  "name": "Office (open source)",
  "category": "office",
  "licensing": "open_source",
  "description": "…",
  "apps": [
    {
      "key": "sumatra",
      "name": "SumatraPDF (Linux: Okular)",
      "homepage": "https://www.sumatrapdfreader.org/",
      "homepage_linux": "https://okular.kde.org/",
      "licence": "GPL-3.0-only",
      "licence_kind": "open_source",
      "group": "PDF",
      "windows": { "winget": "SumatraPDF.SumatraPDF" },
      "linux": { "apt": ["okular"], "dnf": ["okular"] },
      "maturity": "alpha",
      "note": "…"
    }
  ]
}
```

- `id` equals the file name and never starts with `own-`: those are the templates admins make ([design](../../docs/design/application-templates-pre-approved-app-bundles.md#build-spec-own-templates)). They have this format too, with a few more values that built-in templates don't use. `licensing` is `open_source` (every app has an OSI licence) or `freeware` (free of charge; some apps are not open source, shown by their `licence_kind`).
- `homepage` is the app's official page; `homepage_linux` is set when Linux gets a different app (Geany for Notepad++, Meld for WinMerge). Every app has a link.
- `licence` is an SPDX expression, or `LicenseRef-…` for freeware under the publisher's own terms.
- `windows.winget` is a winget package ID; `linux.apt` and `linux.dnf` list package names, all of which are installed for the app (`clang`, `lld`, `llvm`). An app may be Windows only or Linux only.
- `runtimes` makes the app a shared runtime or host package (`runtime` = `package`): packages that are installed (`desktop.runtime@1`), each on the releases it names, instead of offered. Every entry has a `key` unique over all templates, `name`, `source` (`winget`, `chocolatey`, `apt`, `dnf`), `package`, for Linux the feed presets (`feeds`), optionally `variant` and `prefs` of the tracked app, and `runtime` (the fields of the setting). Design: `docs/design/runtime-templates.md`.
- `maturity` (`alpha`, `beta`) marks apps that applying leaves unticked by default; `note` is shown to the admin.

## Apps

Every app once, with its link, licence, packages and the templates it is in (generated with the templates).

<!-- app-catalogue:begin -->
| App | Licence | Windows (winget) | Linux (apt / dnf) | Templates |
| --- | --- | --- | --- | --- |
| [0 A.D.](https://play0ad.com/) | `GPL-2.0-or-later` | `WildfireGames.0AD` | `0ad` / `0ad` | games-free, games-oss |
| [7-Zip](https://www.7-zip.org/) | `LGPL-2.1-or-later` | `7zip.7zip` | `7zip` / `7zip` | it-admin-free, it-admin-oss, office-free, office-oss |
| [Adobe Acrobat Reader](https://get.adobe.com/reader/) | `LicenseRef-Adobe-Reader` | `Adobe.Acrobat.Reader.64-bit` | — | office-free |
| [Affinity (Designer, Photo, Publisher)](https://www.affinity.studio/) | `LicenseRef-Proprietary` | `Canva.Affinity` | — | graphics-free |
| [Android Studio](https://developer.android.com/studio) | `LicenseRef-Google-Android-Studio` | `Google.AndroidStudio` | — | development-free |
| [Audacious](https://audacious-media-player.org/) | `BSD-2-Clause` | `Audacious.MediaPlayer` | `audacious` / `audacious` | entertainment-free, entertainment-oss |
| [Audacity](https://www.audacityteam.org/) | `GPL-3.0-or-later` | `Audacity.Audacity` | `audacity` / `audacity` | media-oss |
| [Battle.net](https://download.battle.net/) | `LicenseRef-Blizzard` | `Blizzard.BattleNet` | — | games-free |
| [Blender](https://www.blender.org/) | `GPL-2.0-or-later` | `BlenderFoundation.Blender` | `blender` / `blender` | graphics-free, graphics-oss |
| [Build essentials (Windows: MSYS2)](https://www.msys2.org/) ([Linux app](https://gcc.gnu.org/)) | `BSD-3-Clause` | `MSYS2.MSYS2` | `build-essential` / `gcc`, `gcc-c++`, `make` | development-free, development-oss |
| [Buzz (Linux: whisper.cpp)](https://github.com/chidiwilliams/buzz) ([Linux app](https://github.com/ggml-org/whisper.cpp)) | `MIT` | `ChidiWilliams.Buzz` | — / `whisper-cpp` | ai-free, ai-oss |
| [CADCraft (ArtCraft)](https://getartcraft.com/apps/cadcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.CadCraft` | — | engineering-oss |
| [calibre](https://calibre-ebook.com/) | `GPL-3.0-only` | `calibre.calibre` | `calibre` / `calibre` | entertainment-free, entertainment-oss |
| [CMake](https://cmake.org/) | `BSD-3-Clause` | `Kitware.CMake` | `cmake` / `cmake` | development-free, development-oss |
| [ComfyUI Desktop](https://www.comfy.org/) *beta* | `GPL-3.0-only` | `Comfy.ComfyUI-Desktop` | — | ai-free, ai-oss |
| [darktable](https://www.darktable.org/) | `GPL-3.0-or-later` | `darktable.darktable` | `darktable` / `darktable` | graphics-free, graphics-oss |
| [DBeaver Community](https://dbeaver.io/) | `Apache-2.0` | `DBeaver.DBeaver.Community` | — | development-free, development-oss |
| [DeckCraft (ArtCraft)](https://getartcraft.com/apps/deckcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.DeckCraft` | — | office-free, office-oss |
| [DesignCraft (ArtCraft)](https://getartcraft.com/apps/designcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.DesignCraft` | — | graphics-free, graphics-oss |
| [EA app](https://www.ea.com/ea-app) | `LicenseRef-Electronic-Arts` | `ElectronicArts.EADesktop` | — | games-free |
| [Eclipse IDE for C/C++ Developers](https://eclipseide.org/) | `EPL-2.0` | `EclipseFoundation.Eclipse.CPP` | — | development-free, development-oss |
| [Eclipse IDE for Java Developers](https://eclipseide.org/) | `EPL-2.0` | `EclipseFoundation.Eclipse.Java` | — | development-free, development-oss |
| [EffectCraft (ArtCraft)](https://getartcraft.com/apps/effectcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.EffectCraft` | — | media-oss |
| [Epic Games Launcher](https://store.epicgames.com/download) | `LicenseRef-Epic-Games` | `EpicGames.EpicGamesLauncher` | — | games-free |
| [FilmCraft (ArtCraft)](https://getartcraft.com/apps/filmcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.FilmCraft` | — | media-oss |
| [Firefox](https://www.mozilla.org/firefox/) | `MPL-2.0` | `Mozilla.Firefox` | `firefox-esr` / `firefox` | office-free, office-oss |
| [foobar2000](https://www.foobar2000.org/) | `LicenseRef-Freeware` | `PeterPawlowski.foobar2000` | — | entertainment-free |
| [FreeCAD](https://www.freecad.org/) | `LGPL-2.0-or-later` | `FreeCAD.FreeCAD` | `freecad` / — | engineering-oss |
| [GIMP](https://www.gimp.org/) | `GPL-3.0-or-later` | `GIMP.GIMP.3` | `gimp` / `gimp` | graphics-free, graphics-oss |
| [Git](https://git-scm.com/) | `GPL-2.0-only` | `Git.Git` | `git` / `git` | development-free, development-oss |
| [GNU Octave](https://octave.org/) | `GPL-3.0-or-later` | `GNU.Octave` | `octave` / `octave` | science-oss |
| [Go](https://go.dev/) | `BSD-3-Clause` | `GoLang.Go` | `golang` / `golang` | development-free, development-oss |
| [GOG GALAXY](https://www.gog.com/galaxy) | `LicenseRef-GOG` | `GOG.Galaxy` | — | games-free |
| [Google Chrome](https://www.google.com/chrome/) | `LicenseRef-Google-Chrome` | `Google.Chrome` | — | office-free |
| [gPodder](https://gpodder.github.io/) | `GPL-3.0-or-later` | `gPodder.gPodder` | `gpodder` / `gpodder` | entertainment-free, entertainment-oss |
| [GPT4All](https://www.nomic.ai/gpt4all) | `MIT` | `nomic.gpt4all` | — | ai-free, ai-oss |
| [GridCraft (ArtCraft)](https://getartcraft.com/apps/gridcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.GridCraft` | — | office-free, office-oss |
| [HandBrake](https://handbrake.fr/) | `GPL-2.0-only` | `HandBrake.HandBrake` | `handbrake` / — | media-oss |
| [Heroic Games Launcher](https://heroicgameslauncher.com/) | `GPL-3.0-only` | `HeroicGamesLauncher.HeroicGamesLauncher` | — | games-free, games-oss |
| [HxD Hex Editor](https://mh-nexus.de/en/hxd/) | `LicenseRef-Freeware` | `MHNexus.HxD` | — | development-free |
| [ImHex (Debian, Ubuntu: Okteta)](https://imhex.werwolv.net/) ([Linux app](https://apps.kde.org/okteta/)) | `GPL-2.0-only` | `WerWolv.ImHex` | `okteta` / `imhex` | development-free, development-oss |
| [Inkscape](https://inkscape.org/) | `GPL-2.0-or-later` | `Inkscape.Inkscape` | `inkscape` / `inkscape` | graphics-free, graphics-oss |
| [IntelliJ IDEA Community Edition](https://www.jetbrains.com/idea/) | `Apache-2.0` | `JetBrains.IntelliJIDEA.Community` | — | development-free, development-oss |
| [itch](https://itch.io/app) | `MIT` | `ItchIo.Itch` | — | games-free, games-oss |
| [Jan](https://jan.ai/) | `Apache-2.0` | `Jan.Jan` | — | ai-free, ai-oss |
| [Java 21 (Eclipse Temurin / OpenJDK)](https://adoptium.net/) ([Linux app](https://openjdk.org/)) | `GPL-2.0-only WITH Classpath-exception-2.0` | `EclipseAdoptium.Temurin.21.JDK` | `openjdk-21-jdk` / `java-21-openjdk-devel` | development-free, development-oss |
| [Jellyfin Media Player](https://jellyfin.org/) | `GPL-2.0-only` | `Jellyfin.JellyfinMediaPlayer` | — | entertainment-free, entertainment-oss |
| [Joplin](https://joplinapp.org/) | `AGPL-3.0-or-later` | `Joplin.Joplin` | — | office-free, office-oss |
| [Jupyter Notebook](https://jupyter.org/) | `BSD-3-Clause` | — | `jupyter-notebook` / `python3-notebook` | science-oss |
| [Kdenlive](https://kdenlive.org/) | `GPL-3.0-or-later` | `KDE.Kdenlive` | `kdenlive` / `kdenlive` | media-oss |
| [KeePassXC](https://keepassxc.org/) | `GPL-3.0-only` | `KeePassXCTeam.KeePassXC` | `keepassxc` / `keepassxc` | it-admin-free, it-admin-oss, office-free, office-oss |
| [KiCad](https://www.kicad.org/) | `GPL-3.0-or-later` | `KiCad.KiCad` | `kicad` / `kicad` | engineering-oss |
| [Kodi](https://kodi.tv/) | `GPL-2.0-or-later` | `XBMCFoundation.Kodi` | `kodi` / — | entertainment-free, entertainment-oss |
| [Krita](https://krita.org/) | `GPL-3.0-or-later` | `KDE.Krita` | `krita` / `krita` | graphics-free, graphics-oss |
| [LibreCAD](https://librecad.org/) | `GPL-2.0-or-later` | `LibreCAD.LibreCAD` | `librecad` / `librecad` | engineering-oss |
| [LibreOffice](https://www.libreoffice.org/) | `MPL-2.0` | `TheDocumentFoundation.LibreOffice` | `libreoffice` / `libreoffice` | office-free, office-oss |
| [LightCraft (ArtCraft)](https://getartcraft.com/apps/lightcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.LightCraft` | — | graphics-free, graphics-oss |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) | `MIT` | `ggml.llamacpp` | — / `llama-cpp` | ai-free, ai-oss |
| [LLVM and Clang](https://llvm.org/) | `Apache-2.0 WITH LLVM-exception` | `LLVM.LLVM` | `clang`, `lld`, `llvm` / `clang`, `lld`, `llvm` | development-free, development-oss |
| [LM Studio](https://lmstudio.ai/) | `LicenseRef-LM-Studio` | `ElementLabs.LMStudio` | — | ai-free |
| [Luanti (formerly Minetest)](https://www.luanti.org/) | `LGPL-2.1-or-later` | `LuantiTeam.Luanti` | `minetest` / `minetest` | games-free, games-oss |
| [Lutris](https://lutris.net/) | `GPL-3.0-or-later` | — | `lutris` / `lutris` | games-free, games-oss |
| [MaterialCraft (ArtCraft)](https://getartcraft.com/apps/materialcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.MaterialCraft` | — | graphics-free, graphics-oss |
| [MPC-HC (Linux: mpv)](https://github.com/clsid2/mpc-hc) ([Linux app](https://mpv.io/)) | `GPL-3.0-only` | `clsid2.mpc-hc` | `mpv` / `mpv` | entertainment-free, entertainment-oss |
| [Ninja](https://ninja-build.org/) | `Apache-2.0` | `Ninja-build.Ninja` | `ninja-build` / `ninja-build` | development-free, development-oss |
| [Node.js LTS](https://nodejs.org/) | `MIT` | `OpenJS.NodeJS.LTS` | `nodejs` / `nodejs` | development-free, development-oss |
| [Notepad++ (Linux: Geany)](https://notepad-plus-plus.org/) ([Linux app](https://www.geany.org/)) | `GPL-3.0-or-later` | `Notepad++.Notepad++` | `geany` / `geany` | development-free, development-oss |
| [OBS Studio](https://obsproject.com/) | `GPL-2.0-or-later` | `OBSProject.OBSStudio` | `obs-studio` / `obs-studio` | media-oss |
| [Ollama](https://ollama.com/) | `MIT` | `Ollama.Ollama` | — / `ollama` | ai-free, ai-oss |
| [ONLYOFFICE Desktop Editors](https://www.onlyoffice.com/desktop.aspx) | `AGPL-3.0-only` | `ONLYOFFICE.DesktopEditors` | — | office-free, office-oss |
| [OpenSCAD](https://openscad.org/) | `GPL-2.0-or-later` | `OpenSCAD.OpenSCAD` | `openscad` / `openscad` | engineering-oss |
| [Paint.NET](https://www.getpaint.net/) | `LicenseRef-Freeware` | `dotPDN.PaintDotNet` | — | graphics-free |
| [PdfCraft (ArtCraft)](https://getartcraft.com/apps/pdfcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.PdfCraft` | — | office-free, office-oss |
| [PDFsam Basic (Linux: PDF Arranger)](https://pdfsam.org/) ([Linux app](https://github.com/pdfarranger/pdfarranger)) | `AGPL-3.0-only` | `PDFsam.PDFsam` | `pdfarranger` / `pdfarranger` | office-free, office-oss |
| [PhotoCraft (ArtCraft)](https://getartcraft.com/apps/photocraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.PhotoCraft` | — | graphics-free, graphics-oss |
| [Playnite](https://playnite.link/) | `MIT` | `Playnite.Playnite` | — | games-free, games-oss |
| [Podman (Windows: Podman Desktop)](https://podman-desktop.io/) ([Linux app](https://podman.io/)) | `Apache-2.0` | `RedHat.Podman-Desktop` | `podman` / `podman` | development-free, development-oss |
| [PowerToys](https://learn.microsoft.com/windows/powertoys/) | `MIT` | `Microsoft.PowerToys` | — | it-admin-free, it-admin-oss |
| [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/) | `MIT` | `PuTTY.PuTTY` | `putty` / `putty` | it-admin-free, it-admin-oss |
| [Python 3](https://www.python.org/) | `PSF-2.0` | `Python.Python.3.13` | `python3` / `python3` | development-free, development-oss, science-oss |
| [QGIS](https://qgis.org/) | `GPL-2.0-or-later` | `OSGeo.QGIS` | `qgis` / `qgis` | science-oss |
| [R](https://www.r-project.org/) | `GPL-2.0-or-later` | `RProject.R` | `r-base` / `R` | science-oss |
| [Remmina](https://remmina.org/) | `GPL-2.0-or-later` | — | `remmina` / `remmina` | it-admin-free, it-admin-oss |
| [RStudio Desktop](https://posit.co/products/open-source/rstudio/) | `AGPL-3.0-only` | `Posit.RStudio` | — | science-oss |
| [Rust (rustup)](https://rustup.rs/) | `MIT OR Apache-2.0` | `Rustlang.Rustup` | `rustup` / `rustup` | development-free, development-oss |
| [Scribus](https://www.scribus.net/) | `GPL-2.0-or-later` | `Scribus.Scribus` | `scribus` / `scribus` | graphics-free, graphics-oss |
| [Shotcut](https://shotcut.org/) | `GPL-3.0-or-later` | `Meltytech.Shotcut` | `shotcut` / `shotcut` | media-oss |
| [SMPlayer](https://www.smplayer.info/) | `GPL-2.0-or-later` | `SMPlayer.SMPlayer` | `smplayer` / `smplayer` | entertainment-free, entertainment-oss |
| [SoundCraft (ArtCraft)](https://getartcraft.com/apps/soundcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.SoundCraft` | — | media-oss |
| [Steam](https://store.steampowered.com/about/) | `LicenseRef-Valve-Steam` | `Valve.Steam` | `steam-installer` / — | games-free |
| [Strawberry](https://www.strawberrymusicplayer.org/) | `GPL-3.0-or-later` | — | `strawberry` / `strawberry` | entertainment-free, entertainment-oss |
| [SumatraPDF (Linux: Okular)](https://www.sumatrapdfreader.org/) ([Linux app](https://okular.kde.org/)) | `GPL-3.0-only` | `SumatraPDF.SumatraPDF` | `okular` / `okular` | office-free, office-oss |
| [SuperTuxKart](https://supertuxkart.net/) | `GPL-3.0-or-later` | `SuperTuxKart.SuperTuxKart` | `supertuxkart` / `supertuxkart` | games-free, games-oss |
| [Sysinternals Suite](https://learn.microsoft.com/sysinternals/) | `LicenseRef-Microsoft-Sysinternals` | `Microsoft.Sysinternals.Suite` | — | it-admin-free |
| [TextureCraft (ArtCraft)](https://getartcraft.com/apps/texturecraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.TextureCraft` | — | graphics-free, graphics-oss |
| [Thunderbird](https://www.thunderbird.net/) | `MPL-2.0` | `Mozilla.Thunderbird` | `thunderbird` / `thunderbird` | office-free, office-oss |
| [TortoiseGit (Linux: RabbitVCS)](https://tortoisegit.org/) ([Linux app](https://github.com/rabbitvcs/rabbitvcs)) | `GPL-2.0-or-later` | `TortoiseGit.TortoiseGit` | `rabbitvcs-nautilus` / — | development-free, development-oss |
| [Ubisoft Connect](https://www.ubisoft.com/ubisoft-connect) | `LicenseRef-Ubisoft` | `Ubisoft.Connect` | — | games-free |
| [Unsloth](https://unsloth.ai/) *beta* | `Apache-2.0` | `UnslothAI.Unsloth` | — | ai-free, ai-oss |
| [Upscayl](https://upscayl.org/) | `AGPL-3.0-only` | `Upscayl.Upscayl` | — | ai-free, ai-oss |
| [VectorCraft (ArtCraft)](https://getartcraft.com/apps/vectorcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.VectorCraft` | — | graphics-free, graphics-oss |
| [Visual Studio Code](https://code.visualstudio.com/) | `LicenseRef-Microsoft-VSCode` | `Microsoft.VisualStudioCode` | — | development-free |
| [VLC media player](https://www.videolan.org/vlc/) | `GPL-2.0-or-later` | `VideoLAN.VLC` | `vlc` / `vlc` | entertainment-free, entertainment-oss, media-oss |
| [VSCodium](https://vscodium.com/) | `MIT` | `VSCodium.VSCodium` | — | development-oss |
| [WinMerge (Linux: Meld)](https://winmerge.org/) ([Linux app](https://meldmerge.org/)) | `GPL-2.0-or-later` | `WinMerge.WinMerge` | `meld` / `meld` | development-free, development-oss |
| [WinSCP (Linux: FileZilla)](https://winscp.net/) ([Linux app](https://filezilla-project.org/)) | `GPL-3.0-or-later` | `WinSCP.WinSCP` | `filezilla` / `filezilla` | it-admin-free, it-admin-oss |
| [Wireshark](https://www.wireshark.org/) | `GPL-2.0-or-later` | `WiresharkFoundation.Wireshark` | `wireshark` / `wireshark` | development-free, development-oss, it-admin-free, it-admin-oss |
| [WordCraft (ArtCraft)](https://getartcraft.com/apps/wordcraft) *alpha* | `MIT OR Apache-2.0` | `ArtCraft.WordCraft` | — | office-free, office-oss |
| [Visual C++ runtime for 64-bit programs](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist) | `LicenseRef-Microsoft-Visual-Studio` | `Microsoft.VCRedist.2015+.x64` | — / — | vcredist |
| [Visual C++ runtime for 32-bit programs](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist) | `LicenseRef-Microsoft-Visual-Studio` | `Microsoft.VCRedist.2015+.x86` | — / — | vcredist |
| [.NET 10](https://dotnet.microsoft.com/download/dotnet/10.0) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.DesktopRuntime.10` | `dotnet-runtime-10.0` / `dotnet-runtime-10.0` | dotnet |
| [.NET 11](https://dotnet.microsoft.com/download/dotnet/11.0) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.DesktopRuntime.11` | — / `dotnet-runtime-11.0` | dotnet |
| [.NET 6 for Windows 7 and 8.1](https://dotnet.microsoft.com/download/dotnet/6.0) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.DesktopRuntime.6` | — / — | dotnet |
| [.NET Framework 4.8](https://dotnet.microsoft.com/download/dotnet-framework) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.Framework.Runtime` (Chocolatey `netfx-4.8`) | — / — | dotnet |
| [ASP.NET Core 10](https://dotnet.microsoft.com/download/dotnet/10.0) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.AspNetCore.10` | `aspnetcore-runtime-10.0` / `aspnetcore-runtime-10.0` | aspnetcore |
| [ASP.NET Core 11](https://dotnet.microsoft.com/download/dotnet/11.0) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.AspNetCore.11` | — / `aspnetcore-runtime-11.0` | aspnetcore |
| [ASP.NET Core 6 for Windows 7 and 8.1](https://dotnet.microsoft.com/download/dotnet/6.0) | `LicenseRef-Microsoft-DotNet-Library` | `Microsoft.DotNet.AspNetCore.6` | — / — | aspnetcore |
| [Windows Subsystem for Linux](https://learn.microsoft.com/windows/wsl/) | `MIT` | `Microsoft.WSL` | — / — | container-host |
| [Rancher Desktop](https://rancherdesktop.io/) | `Apache-2.0` | `SUSE.RancherDesktop` | — / — | container-host |
| [Docker (Rocky, Alma, RHEL: Podman)](https://www.docker.com/) ([Linux app](https://mobyproject.org/)) | `Apache-2.0` | — | `docker.io` / `podman` | container-host |
| [Docker command line](https://github.com/docker/cli) | `Apache-2.0` | — | `docker-cli` / `podman-docker` | container-host |
| [Docker Buildx](https://github.com/docker/buildx) | `Apache-2.0` | — | `docker-buildx` / `buildah` | container-host |
| [Docker Compose](https://github.com/docker/compose) | `Apache-2.0` | — | `docker-compose-v2` `docker-compose` / — | container-host |
| [Git](https://git-scm.com/) | `GPL-2.0-only` | `Git.Git` | `git` / `git` | build-tools |
| [CMake](https://cmake.org/) | `BSD-3-Clause` | `Kitware.CMake` | `cmake` / `cmake` | build-tools |
| [GCC and make](https://gcc.gnu.org/) | `GPL-3.0-or-later WITH GCC-exception-3.1` | — | `build-essential` / `gcc` | build-tools |
| [G++ (Rocky, Alma, RHEL)](https://gcc.gnu.org/) | `GPL-3.0-or-later WITH GCC-exception-3.1` | — | — / `gcc-c++` | build-tools |
| [make (Rocky, Alma, RHEL)](https://www.gnu.org/software/make/) | `GPL-3.0-or-later` | — | — / `make` | build-tools |
| [Ninja](https://ninja-build.org/) | `Apache-2.0` | — | `ninja-build` / — | build-tools |
| [LLVM and Clang](https://llvm.org/) | `Apache-2.0 WITH LLVM-exception` | `LLVM.LLVM` | `clang` / `clang` | build-tools |
| [Python 3](https://www.python.org/) | `PSF-2.0` | `Python.Python.3.13` | `python3` / `python3` | build-tools |
<!-- app-catalogue:end -->

## Checking

winget IDs were checked on 3 Dec 2026 against winget's source index (`source2.msix`), apt names against Debian 13 and Ubuntu 24.04, dnf names against Fedora 45 and EPEL 9/10, and every link was opened (Epic's and Blender's sites answer automated checks with a Cloudflare challenge; HxD's site, mh-nexus.de, refused connections on 3 Dec 2026, while its winget package is current). The ArtCraft apps (<https://getartcraft.com/>) are open source (MIT OR Apache-2.0, from their winget manifests) and still alpha; AniCraft and FigCraft are not in winget yet, and ArtCraft Studio is left out because it renders with generative image and video models. When adding an app, check its IDs and link the same way and give its licence from the project's own statement. Never add an app whose free licence excludes business use. The local AI apps (6 Dec 2026) were checked against winget's manifests (installer scopes included), Fedora 45 and rawhide, and each project's own licence file; Debian 13 and Ubuntu 24.04 package none of them, and unsloth.ai answers automated checks with a 403. TortoiseGit and RabbitVCS (15 Dec 2026) were checked against winget's manifest, Debian 13, Ubuntu 22.04 to 26.04, Fedora 44 and 45 and EPEL 9 and 10: Fedora retired RabbitVCS and EPEL has none, and rabbitvcs.org doesn't answer over HTTPS, so its link is the project on GitHub.
