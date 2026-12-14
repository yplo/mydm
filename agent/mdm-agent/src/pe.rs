// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm-agent pe-install`: the Windows half of a network install, run inside Windows PE
//! (PLAN.md, Network boot installs and recovery (PXE): Answer files per OS).
//!
//! wimboot starts Windows PE from the ISO's `boot.wim` with this executable and `mdmpe.cmd` added
//! to `X:\Windows\System32`. This command then:
//! 1. reads `pe.json` from the session URL (what to install, where the answer files are);
//! 2. partitions disk 0 (GPT on UEFI: EFI, MSR, Windows; MBR on BIOS: system, Windows);
//! 3. downloads `install.wim` (or `.esd`) straight out of the ISO over HTTP to the new Windows
//!    partition, applies the chosen edition with DISM and deletes the download;
//! 4. makes the disk bootable with `bcdboot`;
//! 5. stores `unattend.xml` (accounts, name, locale; no passwords) for the first boot and
//!    `SetupComplete.cmd` with `mdm-firstboot.ps1`, which enrolls with a single-use token and
//!    then deletes itself.
//!
//! Progress goes to the session's events URL, so the console shows each step. No SMB share and
//! no Windows server are needed. The session URL is plain HTTP like the rest of the boot chain;
//! the token only reaches the enrollment endpoint over TLS pinned to the root hash.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize, Debug)]
pub struct PeConfig {
    pub image_base: String,
    pub install_image: String,
    pub edition: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub unattend: String,
    pub firstboot: String,
    pub events: String,
}

/// Index of the edition in `dism /Get-WimInfo` output: by name (any case) or a number.
pub fn edition_index(wiminfo: &str, edition: &str) -> Option<u32> {
    if let Ok(n) = edition.trim().parse::<u32>() {
        return Some(n);
    }
    let mut index = None;
    for line in wiminfo.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "Index" => index = v.trim().parse().ok(),
            "Name" if v.trim().eq_ignore_ascii_case(edition.trim()) => return index,
            _ => {}
        }
    }
    None
}

/// The diskpart script for the firmware: S: system, W: Windows.
pub fn diskpart_script(uefi: bool) -> &'static str {
    if uefi {
        "select disk 0\r\nclean\r\nconvert gpt\r\ncreate partition efi size=260\r\nformat quick fs=fat32 label=System\r\nassign letter=S\r\ncreate partition msr size=16\r\ncreate partition primary\r\nformat quick fs=ntfs label=Windows\r\nassign letter=W\r\nexit\r\n"
    } else {
        "select disk 0\r\nclean\r\nconvert mbr\r\ncreate partition primary size=500\r\nformat quick fs=ntfs label=System\r\nactive\r\nassign letter=S\r\ncreate partition primary\r\nformat quick fs=ntfs label=Windows\r\nassign letter=W\r\nexit\r\n"
    }
}

pub const SETUPCOMPLETE: &str =
    "@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -File %WINDIR%\\Setup\\Scripts\\mdm-firstboot.ps1\r\n";

struct Session {
    http: reqwest::Client,
    events: String,
}

impl Session {
    async fn ev(&self, kind: &str, message: &str) {
        println!("[{kind}] {message}");
        let _ = self
            .http
            .post(&self.events)
            .json(&serde_json::json!({"kind": kind, "message": message}))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await;
    }

    async fn text(&self, url: &str) -> Result<String> {
        let r = self.http.get(url).send().await?.error_for_status()?;
        Ok(r.text().await?)
    }

    /// Stream a (large) file to disk, reporting every 10 %. A dropped connection goes on where it stopped; it gives up after
    /// [`DOWNLOAD_TRIES`] failures in a row that brought nothing new.
    async fn download(&self, url: &str, to: &Path) -> Result<u64> {
        use std::io::Write;
        let mut f = std::io::BufWriter::with_capacity(
            4 << 20,
            std::fs::File::create(to).with_context(|| format!("creating {}", to.display()))?,
        );
        let (mut got, mut next, mut failed) = (0u64, 10u64, 0u32);
        loop {
            let before = got;
            let e = match self.fetch_from(url, &mut f, &mut got, &mut next).await {
                Ok(()) => {
                    f.flush()?;
                    return Ok(got);
                }
                Err(Fetch::Stop(e)) => return Err(e),
                Err(Fetch::Dropped(e)) => e,
            };
            failed = if got > before { 1 } else { failed + 1 };
            if failed > DOWNLOAD_TRIES {
                return Err(e.context(format!("download stopped at {} MB", got >> 20)));
            }
            tokio::time::sleep(RETRY_AFTER * failed).await;
            self.ev(
                "progress",
                &format!("connection lost at {} MB, going on from there", got >> 20),
            )
            .await;
        }
    }

    /// One connection's worth of [`Self::download`], from byte `got` on.
    async fn fetch_from(
        &self,
        url: &str,
        f: &mut std::io::BufWriter<std::fs::File>,
        got: &mut u64,
        next: &mut u64,
    ) -> std::result::Result<(), Fetch> {
        use std::io::{Seek, SeekFrom, Write};
        let lost = |e: reqwest::Error| Fetch::Dropped(e.into());
        let disk = |e: std::io::Error| Fetch::Stop(e.into());
        let mut req = self.http.get(url);
        if *got > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={got}-"));
        }
        let mut r = req.send().await.map_err(lost)?;
        if r.status().is_client_error() {
            return Err(Fetch::Stop(anyhow::anyhow!("GET {url}: {}", r.status())));
        }
        r = r.error_for_status().map_err(lost)?;
        // A server without ranges sends the whole file again.
        if *got > 0 && r.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            *got = 0;
            f.seek(SeekFrom::Start(0)).map_err(disk)?;
        }
        let total = r.content_length().map_or(0, |n| n + *got);
        while let Some(chunk) = r.chunk().await.map_err(lost)? {
            f.write_all(&chunk).map_err(disk)?;
            *got += chunk.len() as u64;
            if total > 0 && *got * 100 / total >= *next {
                self.ev(
                    "progress",
                    &format!("downloaded {next} % of the Windows image"),
                )
                .await;
                *next += 10;
            }
        }
        if total > 0 && *got != total {
            return Err(Fetch::Dropped(anyhow::anyhow!(
                "download of {url} ended at {got} of {total} bytes"
            )));
        }
        Ok(())
    }
}

/// Failures in a row without a new byte before a download is given up.
const DOWNLOAD_TRIES: u32 = 10;
/// The wait after a dropped connection, longer with each failure in a row.
const RETRY_AFTER: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 0 } else { 5 });

/// Why a download's connection ended early.
enum Fetch {
    /// The connection or the server failed: worth another try.
    Dropped(anyhow::Error),
    /// The server refused, or the disk failed.
    Stop(anyhow::Error),
}

fn run(cmd: &str, args: &[&str], input: Option<&str>) -> Result<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new(cmd);
    c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        c.stdin(Stdio::piped());
    }
    let mut child = c.spawn().with_context(|| format!("starting {cmd}"))?;
    if let (Some(i), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(i.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        bail!(
            "{cmd} {} failed ({}): {}{}",
            args.join(" "),
            out.status,
            text.chars()
                .rev()
                .take(800)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(text)
}

/// Run the install. `session_url` is `http://<mdm>/boot/v1/s/<key>`.
pub async fn install(session_url: &str) -> Result<()> {
    if !cfg!(windows) {
        bail!("pe-install runs only in Windows PE");
    }
    let http = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(20))
        // A connection that went silent counts as dropped, so the download goes on.
        .read_timeout(std::time::Duration::from_secs(120))
        .build()?;
    let cfg: PeConfig = {
        let mut last = None;
        let mut got = None;
        // The network may need a moment after wpeinit.
        for _ in 0..30 {
            match http.get(format!("{session_url}/pe.json")).send().await {
                Ok(r) if r.status().is_success() => {
                    got = Some(r.json().await?);
                    break;
                }
                Ok(r) => last = Some(anyhow::anyhow!("pe.json: HTTP {}", r.status())),
                Err(e) => last = Some(e.into()),
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        got.ok_or_else(|| last.unwrap_or_else(|| anyhow::anyhow!("no answer")))?
    };
    let s = Session {
        http,
        events: cfg.events.clone(),
    };
    match steps(&s, &cfg).await {
        Ok(()) => {
            s.ev("installed", "Windows applied; restarting into setup")
                .await;
            Ok(())
        }
        Err(e) => {
            s.ev("failed", &format!("{e:#}")).await;
            Err(e)
        }
    }
}

async fn steps(s: &Session, cfg: &PeConfig) -> Result<()> {
    let fw = run(
        "reg",
        &[
            "query",
            r"HKLM\System\CurrentControlSet\Control",
            "/v",
            "PEFirmwareType",
        ],
        None,
    )
    .unwrap_or_default();
    // Windows PE 3.0 (Windows 7) has no PEFirmwareType: ask the firmware instead.
    let uefi = if fw.contains("PEFirmwareType") {
        fw.contains("0x2")
    } else {
        wimgapi::uefi_firmware()
    };
    // Windows 7's bcdboot can't write a UEFI boot store when Windows PE came through wimboot, and
    // Windows setup then stops in specialize: install Windows 7 in BIOS (legacy) mode, before the
    // disk is touched.
    if uefi && cfg!(target_vendor = "win7") {
        bail!("Windows 7 network installs need the machine to boot in BIOS (legacy) mode; this one started in UEFI mode. Nothing was changed on the disk.");
    }
    s.ev(
        "progress",
        &format!(
            "erasing disk 0 ({} layout)",
            if uefi { "UEFI/GPT" } else { "BIOS/MBR" }
        ),
    )
    .await;
    let script = std::env::temp_dir().join("mdm-diskpart.txt");
    std::fs::write(&script, diskpart_script(uefi))?;
    run("diskpart", &["/s", &script.to_string_lossy()], None)?;

    let ext = if cfg.install_image.to_ascii_lowercase().ends_with(".esd") {
        "esd"
    } else {
        "wim"
    };
    let wim = format!(r"W:\mdm-install.{ext}");
    s.ev("progress", "downloading the Windows image").await;
    let size = s
        .download(
            &format!("{}/{}", cfg.image_base, cfg.install_image),
            Path::new(&wim),
        )
        .await?;
    s.ev("progress", &format!("downloaded {} MB", size >> 20))
        .await;

    let info = run(
        "dism",
        &["/English", "/Get-WimInfo", &format!("/WimFile:{wim}")],
        None,
    )?;
    let index = edition_index(&info, &cfg.edition)
        .with_context(|| format!("edition `{}` is not in the image", cfg.edition))?;
    s.ev(
        "progress",
        &format!("applying {} (index {index})", cfg.edition),
    )
    .await;
    // Windows 7's PE (DISM 6.1) has no /Apply-Image: apply through WIMGAPI there, which every
    // Windows PE carries (PLAN.md "Windows 7, 8 and 8.1 agent": network installs).
    if let Err(e) = run(
        "dism",
        &[
            "/English",
            "/Apply-Image",
            &format!("/ImageFile:{wim}"),
            &format!("/Index:{index}"),
            r"/ApplyDir:W:\",
        ],
        None,
    ) {
        s.ev(
            "progress",
            "this Windows PE's DISM can't apply images; applying through WIMGAPI",
        )
        .await;
        let w = wim.clone();
        tokio::task::spawn_blocking(move || wimgapi::apply(&w, index, r"W:\", r"W:\"))
            .await?
            .with_context(|| format!("applying the image (DISM said: {e:#})"))?;
    }
    std::fs::remove_file(&wim).ok();
    // bcdboot from Windows 7 has no /f (it picks the firmware itself).
    if run(
        "bcdboot",
        &[
            r"W:\Windows",
            "/s",
            "S:",
            "/f",
            if uefi { "UEFI" } else { "BIOS" },
        ],
        None,
    )
    .is_err()
    {
        run("bcdboot", &[r"W:\Windows", "/s", "S:"], None)?;
    }

    s.ev(
        "progress",
        "storing the answer file and first-boot enrollment",
    )
    .await;
    std::fs::create_dir_all(r"W:\Windows\Panther")?;
    std::fs::write(
        r"W:\Windows\Panther\unattend.xml",
        s.text(&cfg.unattend).await?,
    )?;
    std::fs::create_dir_all(r"W:\Windows\Setup\Scripts")?;
    std::fs::write(
        r"W:\Windows\Setup\Scripts\mdm-firstboot.ps1",
        s.text(&cfg.firstboot).await?,
    )?;
    std::fs::write(r"W:\Windows\Setup\Scripts\SetupComplete.cmd", SETUPCOMPLETE)?;
    Ok(())
}

/// Applying a WIM through `wimgapi.dll`, loaded at run time (Windows PE 3.0 of Windows 7 has no
/// `dism /Apply-Image`). Elsewhere the DISM path is used and this is never called.
mod wimgapi {
    use anyhow::{bail, Result};

    #[cfg(windows)]
    pub fn apply(wim: &str, index: u32, apply_dir: &str, temp_dir: &str) -> Result<()> {
        use std::ffi::c_void;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        type H = *mut c_void;
        type CreateFile = unsafe extern "system" fn(*const u16, u32, u32, u32, u32, *mut u32) -> H;
        type SetTemp = unsafe extern "system" fn(H, *const u16) -> i32;
        type LoadImage = unsafe extern "system" fn(H, u32) -> H;
        type ApplyImage = unsafe extern "system" fn(H, *const u16, u32) -> i32;
        type Close = unsafe extern "system" fn(H) -> i32;
        const WIM_GENERIC_READ: u32 = 0x8000_0000;
        const WIM_OPEN_EXISTING: u32 = 3;
        let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        unsafe {
            let lib = LoadLibraryW(w("wimgapi.dll").as_ptr());
            if lib.is_null() {
                bail!("wimgapi.dll is not in this Windows PE");
            }
            let f = |name: &[u8]| GetProcAddress(lib, name.as_ptr());
            let (Some(create), Some(set_temp), Some(load), Some(apply_img), Some(close)) = (
                f(b"WIMCreateFile\0"),
                f(b"WIMSetTemporaryPath\0"),
                f(b"WIMLoadImage\0"),
                f(b"WIMApplyImage\0"),
                f(b"WIMCloseHandle\0"),
            ) else {
                bail!("wimgapi.dll lacks the functions to apply an image");
            };
            let create: CreateFile = std::mem::transmute(create);
            let set_temp: SetTemp = std::mem::transmute(set_temp);
            let load: LoadImage = std::mem::transmute(load);
            let apply_img: ApplyImage = std::mem::transmute(apply_img);
            let close: Close = std::mem::transmute(close);
            let mut created = 0u32;
            let h = create(
                w(wim).as_ptr(),
                WIM_GENERIC_READ,
                WIM_OPEN_EXISTING,
                0,
                0,
                &mut created,
            );
            if h.is_null() {
                bail!("WIMCreateFile {wim}: {}", std::io::Error::last_os_error());
            }
            set_temp(h, w(temp_dir).as_ptr());
            let img = load(h, index);
            if img.is_null() {
                let e = std::io::Error::last_os_error();
                close(h);
                bail!("WIMLoadImage index {index}: {e}");
            }
            let ok = apply_img(img, w(apply_dir).as_ptr(), 0);
            let e = std::io::Error::last_os_error();
            close(img);
            close(h);
            if ok == 0 {
                bail!("WIMApplyImage: {e}");
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn apply(_: &str, _: u32, _: &str, _: &str) -> Result<()> {
        bail!("Windows PE only")
    }

    /// UEFI or BIOS, from `GetFirmwareEnvironmentVariableW` on a dummy variable: BIOS answers
    /// ERROR_INVALID_FUNCTION, UEFI anything else (the variable doesn't exist, or no privilege).
    #[cfg(windows)]
    pub fn uefi_firmware() -> bool {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        type GetVar = unsafe extern "system" fn(*const u16, *const u16, *mut u8, u32) -> u32;
        let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        unsafe {
            let k = GetModuleHandleW(w("kernel32.dll").as_ptr());
            let Some(f) = GetProcAddress(k, c"GetFirmwareEnvironmentVariableW".as_ptr().cast())
            else {
                return false;
            };
            let f: GetVar = std::mem::transmute(f);
            let mut buf = [0u8; 4];
            let n = f(
                w("").as_ptr(),
                w("{00000000-0000-0000-0000-000000000000}").as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            );
            const ERROR_INVALID_FUNCTION: i32 = 1;
            n != 0 || std::io::Error::last_os_error().raw_os_error() != Some(ERROR_INVALID_FUNCTION)
        }
    }

    #[cfg(not(windows))]
    pub fn uefi_firmware() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &str = "Deployment Image Servicing and Management tool\r\n\
        Details for image : W:\\mdm-install.wim\r\n\r\n\
        Index : 1\r\nName : Windows 11 Home\r\nDescription : Windows 11 Home\r\nSize : 1 bytes\r\n\r\n\
        Index : 6\r\nName : Windows 11 Pro\r\nDescription : Windows 11 Pro\r\nSize : 2 bytes\r\n";

    /// A server that closes every connection after `per_connection` bytes of the file.
    async fn flaky_server(file: Vec<u8>, per_connection: usize, ranges: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/install.wim", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(c.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                if head.starts_with("post") {
                    let _ = c
                        .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                        .await;
                    continue;
                }
                let from: usize = match head.split_once("range: bytes=") {
                    Some((_, r)) if ranges => r.split('-').next().unwrap().parse().unwrap(),
                    _ => 0,
                };
                let status = if from > 0 {
                    "206 Partial Content"
                } else {
                    "200 OK"
                };
                let left = &file[from..];
                let _ = c
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\n\r\n",
                            left.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = c.write_all(&left[..left.len().min(per_connection)]).await;
            }
        });
        url
    }

    fn session(url: &str) -> Session {
        crate::net::install_crypto();
        Session {
            http: reqwest::Client::new(),
            events: url.into(),
        }
    }

    #[tokio::test]
    async fn a_download_goes_on_after_dropped_connections() {
        let file: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let url = flaky_server(file.clone(), 300_000, true).await;
        let to = std::env::temp_dir().join(format!("mdm-pe-{}", std::process::id()));
        assert_eq!(session(&url).download(&url, &to).await.unwrap(), 1_000_000);
        assert!(std::fs::read(&to).unwrap() == file);
        std::fs::remove_file(&to).ok();
    }

    #[tokio::test]
    async fn a_download_without_ranges_starts_again_and_gives_up() {
        let url = flaky_server(vec![7; 1000], 400, false).await;
        let to = std::env::temp_dir().join(format!("mdm-pe-old-{}", std::process::id()));
        let e = session(&url).download(&url, &to).await.unwrap_err();
        assert!(format!("{e:#}").contains("download stopped"), "{e:#}");
        std::fs::remove_file(&to).ok();
    }

    #[test]
    fn finds_the_edition() {
        assert_eq!(edition_index(INFO, "windows 11 pro"), Some(6));
        assert_eq!(edition_index(INFO, "Windows 11 Home"), Some(1));
        assert_eq!(edition_index(INFO, "3"), Some(3));
        assert_eq!(edition_index(INFO, "Windows 11 Education"), None);
    }

    #[test]
    fn disk_layouts() {
        assert!(
            diskpart_script(true).contains("convert gpt")
                && diskpart_script(true).contains("create partition efi")
        );
        assert!(
            diskpart_script(false).contains("convert mbr")
                && diskpart_script(false).contains("active")
        );
        let p: PeConfig = serde_json::from_str(r#"{"format":"boot_pe@1","image_base":"http://m/boot/v1/images/i","install_image":"sources/install.wim","edition":"Windows 11 Pro","hostname":null,"unattend":"u","firstboot":"f","events":"e","future":1}"#).unwrap();
        assert_eq!(p.install_image, "sources/install.wim");
    }
}
