// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The server certificate a reverse proxy presents to devices when it ends TLS for them
//! (docs/design/device-api-behind-a-reverse-proxy.md): devices trust only the tenant's root CA, so a
//! public certificate doesn't do. For each name in `MDM_TLS_NAMES`, `<name>.crt` (chain with the
//! root) and `<name>.key` are written to `MDM_DEVICE_PROXY_CERT_DIR`, a folder the proxy reads, and
//! replaced before they expire or when the server TLS CA or the roots change.

use anyhow::Context;
use mdm_db::served_certs::{Fact, FROM_CA, REVERSE_PROXY};
use mdm_http::served;
use std::path::{Path, PathBuf};

/// A DNS name that is safe as a file name.
fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.split('.')
            .all(|l| !l.is_empty() && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}

/// Whether the files for one name must be written: missing, unreadable, ending soon, or issued
/// before the server TLS CA or the roots changed.
async fn due(st: &crate::AppState, crt: &Path, key: &Path) -> anyhow::Result<bool> {
    let (Some(c), Some(k)) = (crt.to_str(), key.to_str()) else {
        return Ok(true);
    };
    match crate::tls::from_files(c, k) {
        Ok((chain, _)) => mdm_http::tls::issue_due(&st.pool, &chain).await,
        Err(_) => Ok(true),
    }
}

/// Write beside the target and rename, so the proxy never reads half a file.
fn replace(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = o.open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// One check of every name. Returns the names whose certificate was written.
pub async fn refresh(
    st: &crate::AppState,
    dir: &Path,
    names: &[String],
) -> anyhow::Result<Vec<String>> {
    let mut written = vec![];
    for name in names {
        let name = name.to_ascii_lowercase();
        let crt = dir.join(format!("{name}.crt"));
        let key = dir.join(format!("{name}.key"));
        if !due(st, &crt, &key).await? {
            continue;
        }
        let (chain, der) = crate::tls::issue_from_ca(st, std::slice::from_ref(&name)).await?;
        let pem: String = chain.iter().map(|c| mdm_pki::der_to_pem(c)).collect();
        // The proxy may read between the two renames: that one handshake fails and is retried.
        replace(&key, &mdm_pki::key_to_pem(&der), 0o600)
            .and_then(|()| replace(&crt, &pem, 0o644))
            .with_context(|| format!("writing the certificate for {name} to {}", dir.display()))?;
        written.push(name);
    }
    Ok(written)
}

/// What the folder holds now, for certificate health. `error`: why the last check failed.
pub fn facts(dir: &Path, names: &[String], error: Option<&str>) -> Vec<Fact> {
    names
        .iter()
        .map(|n| {
            let n = n.to_ascii_lowercase();
            let path = |end: &str| dir.join(format!("{n}.{end}")).display().to_string();
            match crate::tls::from_files(&path("crt"), &path("key")) {
                Ok((chain, _)) => served::issued(&n, &chain, error.map(String::from)),
                Err(e) => {
                    let why = error.map_or_else(|| format!("{e:#}"), String::from);
                    served::missing(&n, FROM_CA, std::slice::from_ref(&n), why)
                }
            }
        })
        .collect()
}

/// Keep the proxy's certificates current for as long as the service runs.
pub fn spawn(st: crate::AppState, dir: PathBuf, names: Vec<String>) {
    let (names, bad): (Vec<_>, Vec<_>) = names.into_iter().partition(|n| valid_name(n));
    if !bad.is_empty() {
        tracing::warn!(names = ?bad, "no proxy certificate for these: not DNS names");
    }
    let mut reporter = crate::tls::reporter(&st, REVERSE_PROXY, &dir.display().to_string());
    tokio::spawn(async move {
        let mut last = String::new();
        loop {
            match refresh(&st, &dir, &names).await {
                Ok(w) => {
                    last.clear();
                    if !w.is_empty() {
                        tracing::info!(names = ?w, dir = %dir.display(), "wrote the reverse proxy's device certificate");
                    }
                }
                Err(e) => {
                    // Said once, not every minute, while a new server has no CA.
                    let e = format!("{e:#}");
                    if e != last {
                        tracing::warn!(error = %e, "no device certificate for the reverse proxy; trying again every minute");
                        last = e;
                    }
                }
            }
            let error = Some(last.as_str()).filter(|e| !e.is_empty());
            reporter.report(facts(&dir, &names, error)).await;
            tokio::time::sleep(mdm_http::tls::RECHECK).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::valid_name;

    #[test]
    fn names_are_safe_file_names() {
        for ok in ["mdm-device.example.org", "mdm", "192.0.2.1"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            "../x",
            "a/b",
            "a\\b",
            "*.example.org",
            ".hidden",
            "a..b",
            "a b",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
