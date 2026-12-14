// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The catalog as a list of updates an admin can approve (PLAN.md, "One place for apps and
//! updates"): one row per top-level update (a bundle, or a leaf no bundle contains) that has a
//! classification, with its title, KB, severity, products, supersedence and payload files.
//! Categories and detectoids stay out: they are only the prerequisites the WSUS endpoint adds.

use crate::{Details, Package, Update};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogUpdate {
    /// Lower case.
    pub update_id: String,
    pub revision_number: u32,
    pub revision_id: u64,
    pub kb: Option<String>,
    pub title: String,
    pub classification: Option<String>,
    pub classification_name: Option<String>,
    pub severity: Option<String>,
    pub products: Vec<String>,
    pub product_names: Vec<String>,
    pub is_bundle: bool,
    /// Update IDs (lower case) of updates in the catalog that supersede this one.
    pub superseded_by: Vec<String>,
    /// Update IDs of the updates this one supersedes.
    pub supersedes: Vec<String>,
    /// `CreationDate` as the catalog writes it.
    pub created: Option<String>,
    /// (SHA-1 digest, file name, Microsoft URL) of the bundle's and its children's files.
    pub files: Vec<(String, String, String)>,
}

/// Revisions whose details (title, KB, severity) an import needs: the importable updates and
/// the categories they name.
pub fn needed_revisions(pkg: &Package) -> Vec<u64> {
    let by_uid = crate::wusp::newest_by_uid(pkg);
    let mut out = BTreeSet::new();
    for u in importable(pkg) {
        out.insert(u.revision_id);
        for c in u.classification.iter().chain(u.products.iter()) {
            if let Some(cat) = by_uid.get(&c.to_lowercase()) {
                out.insert(cat.revision_id);
            }
        }
    }
    out.into_iter().collect()
}

/// Top-level updates with a classification, newest revision of each update ID.
fn importable(pkg: &Package) -> impl Iterator<Item = &Update> {
    let newest = crate::wusp::newest_by_uid(pkg);
    pkg.updates.iter().filter(move |u| {
        u.classification.is_some()
            && u.bundled_by.is_empty()
            && newest
                .get(&u.update_id.to_lowercase())
                .is_some_and(|n| n.revision_id == u.revision_id)
    })
}

/// The rows for an import, given the details of [`needed_revisions`].
pub fn rows(pkg: &Package, details: &BTreeMap<u64, Details>) -> Vec<CatalogUpdate> {
    let by_uid = crate::wusp::newest_by_uid(pkg);
    let by_rev = pkg.by_revision();
    let title_of = |uid: &str| {
        by_uid
            .get(&uid.to_lowercase())
            .and_then(|c| details.get(&c.revision_id))
            .and_then(|d| d.title.clone())
    };
    // Supersedence in the catalog is by revision; the console and the rules work with IDs.
    let mut supersedes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut superseded_by: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for u in importable(pkg) {
        for rev in &u.superseded_by {
            if let Some(newer) = by_rev.get(rev) {
                let (old, new) = (u.update_id.to_lowercase(), newer.update_id.to_lowercase());
                superseded_by
                    .entry(old.clone())
                    .or_default()
                    .insert(new.clone());
                supersedes.entry(new).or_default().insert(old);
            }
        }
    }
    let mut out: Vec<CatalogUpdate> = importable(pkg)
        .map(|u| {
            let uid = u.update_id.to_lowercase();
            let d = details.get(&u.revision_id).cloned().unwrap_or_default();
            let files = pkg
                .payload(u)
                .into_iter()
                .map(|(digest, url)| {
                    let name = url.rsplit('/').next().unwrap_or_default().to_lowercase();
                    (digest, name, url)
                })
                .collect();
            CatalogUpdate {
                revision_number: u.revision_number,
                revision_id: u.revision_id,
                title: d.title.clone().unwrap_or_else(|| format!("Update {uid}")),
                kb: d.kb.clone(),
                classification: u.classification.as_ref().map(|c| c.to_lowercase()),
                classification_name: u.classification.as_deref().and_then(title_of),
                severity: d.msrc_severity.clone(),
                products: u.products.iter().map(|p| p.to_lowercase()).collect(),
                // Same length and order as `products`: the catalog has products without a title
                // (seen in December 2026), which go by their ID.
                product_names: u
                    .products
                    .iter()
                    .map(|p| title_of(p).unwrap_or_else(|| p.to_lowercase()))
                    .collect(),
                is_bundle: u.is_bundle,
                superseded_by: superseded_by
                    .get(&uid)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default(),
                supersedes: supersedes
                    .get(&uid)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default(),
                created: u.creation_date.clone(),
                files,
                update_id: uid,
            }
        })
        .collect();
    out.sort_by(|a, b| a.update_id.cmp(&b.update_id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upd(uid: &str, rev: u64, class: Option<&str>, products: &[&str]) -> Update {
        Update {
            update_id: uid.into(),
            revision_number: 100,
            revision_id: rev,
            classification: class.map(String::from),
            products: products.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn rows_name_categories_and_follow_supersedence() {
        let sec = "0FA1201D-4330-4FA8-8AE9-B877473B6441";
        let mut old = upd("aaaa", 10, Some(sec), &["win11"]);
        old.superseded_by = vec![30];
        old.is_bundle = true;
        let mut new = upd("bbbb", 30, Some(sec), &["Unnamed", "win11"]);
        new.is_bundle = true;
        let mut child = upd("cccc", 31, None, &[]);
        child.bundled_by = vec![30];
        child.files = vec!["D1".into()];
        let mut pkg = Package {
            updates: vec![
                upd(sec, 1, None, &[]),
                upd("win11", 2, None, &[]),
                old,
                new,
                child,
                upd("detectoid", 3, None, &[]),
            ],
            ..Default::default()
        };
        pkg.file_locations
            .insert("D1".into(), "http://dl/x/Windows11.0-KB1-x64.cab".into());
        let need = needed_revisions(&pkg);
        assert_eq!(need, vec![1, 2, 10, 30]);
        let mut details = BTreeMap::new();
        let d = |t: &str| Details {
            title: Some(t.into()),
            ..Default::default()
        };
        details.insert(1, d("Security Updates"));
        details.insert(2, d("Windows 11"));
        details.insert(
            30,
            Details {
                title: Some("2026-11 Cumulative Update".into()),
                kb: Some("5000002".into()),
                msrc_severity: Some("Critical".into()),
                ..Default::default()
            },
        );
        let r = rows(&pkg, &details);
        assert_eq!(r.len(), 2);
        let (old, new) = (&r[0], &r[1]);
        assert_eq!(old.update_id, "aaaa");
        assert_eq!(old.title, "Update aaaa");
        assert_eq!(old.superseded_by, vec!["bbbb".to_string()]);
        assert_eq!(new.supersedes, vec!["aaaa".to_string()]);
        assert_eq!(new.classification.as_deref(), Some(&*sec.to_lowercase()));
        assert_eq!(new.classification_name.as_deref(), Some("Security Updates"));
        assert_eq!(new.products, ["unnamed", "win11"]);
        assert_eq!(new.product_names, ["unnamed", "Windows 11"]);
        assert_eq!(
            (new.kb.as_deref(), new.severity.as_deref()),
            (Some("5000002"), Some("Critical"))
        );
        assert_eq!(
            new.files,
            vec![(
                "D1".to_string(),
                "windows11.0-kb1-x64.cab".to_string(),
                "http://dl/x/Windows11.0-KB1-x64.cab".to_string()
            )]
        );
    }
}
