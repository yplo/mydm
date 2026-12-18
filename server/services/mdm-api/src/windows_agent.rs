// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Whether the Windows agent packages the install script names carry an Authenticode signature, so
//! the console says before anyone runs a command that install.ps1 will refuse it
//! (docs/design/one-line-enrollment-scripts-for-windows-and-linux.md, "Unsigned agent packages").

use crate::AppState;
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use std::path::PathBuf;

/// What the server knows about the signatures of the Windows packages in the install script. Only
/// files on this server are looked at; a package still to be downloaded is not mentioned.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WindowsAgent {
    /// Package keys (`msi-x86_64`, …) whose MSI has no Authenticode signature.
    pub unsigned: Vec<String>,
    /// The setting `enrollment.allow_unsigned_windows_agent`.
    pub unsigned_allowed: bool,
    /// The Windows command would stop at the signature check: unsigned packages, none signed,
    /// and the setting doesn't allow them.
    pub refused: bool,
}

impl WindowsAgent {
    fn new(signed: Vec<(String, bool)>, unsigned_allowed: bool) -> Self {
        let any_signed = signed.iter().any(|(_, s)| *s);
        let unsigned: Vec<String> = signed
            .into_iter()
            .filter(|(_, s)| !s)
            .map(|(k, _)| k)
            .collect();
        WindowsAgent {
            refused: !unsigned.is_empty() && !any_signed && !unsigned_allowed,
            unsigned,
            unsigned_allowed,
        }
    }
}

/// The package's file on this server: in the content store, else in the image's bundle.
async fn local_file(st: &AppState, sha256: &str) -> ApiResult<Option<PathBuf>> {
    use mdm_db::agent_updates as au;
    if let Some(store) = &st.content {
        if store.exists(sha256).await {
            return Ok(store.path(sha256));
        }
    }
    let Some(dir) = crate::agent_updates::bundle_dir() else {
        return Ok(None);
    };
    let name = au::package(&st.pool, st.tenant_id, sha256)
        .await?
        .and_then(|p| p.url.strip_prefix(au::BUNDLE_PREFIX).map(str::to_string));
    Ok(name
        .filter(|n| !n.contains(['/', '\\']) && !n.contains(".."))
        .map(|n| dir.join(n)))
}

/// Look at the signatures of the Windows packages the install script names now.
pub async fn check(st: &AppState) -> ApiResult<WindowsAgent> {
    let allowed = mdm_db::settings::load(&st.pool, st.tenant_id)
        .await?
        .bool(mdm_db::settings::ALLOW_UNSIGNED_WINDOWS_AGENT);
    let mut files = vec![];
    for (key, sha256) in mdm_db::apps::current_desktop_packages(&st.pool, st.tenant_id).await? {
        if key.starts_with("msi-") {
            if let Some(path) = local_file(st, &sha256).await? {
                files.push((key, path));
            }
        }
    }
    let signed = tokio::task::spawn_blocking(move || {
        files
            .into_iter()
            .filter_map(|(key, path)| match mdm_codesign::is_signed(&path) {
                Ok(s) => Some((key, s)),
                Err(e) => {
                    tracing::warn!(package = key, error = %e, "reading the agent package's signature");
                    None
                }
            })
            .collect()
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(WindowsAgent::new(signed, allowed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_only_when_nothing_is_signed_and_not_allowed() {
        let m = |v: &[(&str, bool)], a| {
            WindowsAgent::new(v.iter().map(|(k, s)| (k.to_string(), *s)).collect(), a)
        };
        assert_eq!(m(&[], false), WindowsAgent::default());
        assert!(!m(&[("msi-x86_64", true)], false).refused);
        let w = m(&[("msi-x86_64", false)], false);
        assert!(w.refused && w.unsigned == ["msi-x86_64"]);
        let w = m(&[("msi-x86_64", false)], true);
        assert!(!w.refused && w.unsigned_allowed && w.unsigned == ["msi-x86_64"]);
        // One architecture is signed: the command works there, the other is named.
        let w = m(&[("msi-x86_64", true), ("msi-i686", false)], false);
        assert!(!w.refused && w.unsigned == ["msi-i686"]);
    }
}
