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

    /// Stream a (large) file to disk, reporting every 10 %.
    async fn download(&self, url: &str, to: &Path) -> Result<u64> {
        use std::io::Write;
        let mut r = self
            .http
            .get(url)
            .send()
            .await?
            .error_for_status()
            .with_context(|| format!("GET {url}"))?;
        let total = r.content_length().unwrap_or(0);
        let mut f = std::io::BufWriter::with_capacity(
            4 << 20,
            std::fs::File::create(to).with_context(|| format!("creating {}", to.display()))?,
        );
        let (mut got, mut next) = (0u64, 10u64);
        while let Some(chunk) = r.chunk().await? {
            f.write_all(&chunk)?;
            got += chunk.len() as u64;
            if total > 0 && got * 100 / total >= next {
                self.ev(
                    "progress",
                    &format!("downloaded {next} % of the Windows image"),
                )
                .await;
                next += 10;
            }
        }
        f.flush()?;
        if total > 0 && got != total {
            bail!("download of {url} ended at {got} of {total} bytes");
        }
        Ok(got)
    }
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
    let uefi = fw.contains("0x2");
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
    run(
        "dism",
        &[
            "/English",
            "/Apply-Image",
            &format!("/ImageFile:{wim}"),
            &format!("/Index:{index}"),
            r"/ApplyDir:W:\",
        ],
        None,
    )?;
    std::fs::remove_file(&wim).ok();
    run(
        "bcdboot",
        &[
            r"W:\Windows",
            "/s",
            "S:",
            "/f",
            if uefi { "UEFI" } else { "BIOS" },
        ],
        None,
    )?;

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

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &str = "Deployment Image Servicing and Management tool\r\n\
        Details for image : W:\\mdm-install.wim\r\n\r\n\
        Index : 1\r\nName : Windows 11 Home\r\nDescription : Windows 11 Home\r\nSize : 1 bytes\r\n\r\n\
        Index : 6\r\nName : Windows 11 Pro\r\nDescription : Windows 11 Pro\r\nSize : 2 bytes\r\n";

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
