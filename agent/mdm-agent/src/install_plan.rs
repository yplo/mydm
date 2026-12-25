// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Install plans on the desktop agent (`mdm.install_plan@1`, docs/contracts/v1.md §38;
//! `mdm_core::install_plan`). Security path: owner's review.
//!
//! With the setting at `prefer` or `require`, the round asks the server about the **new** items
//! the merged policy names before the plugins run ([`prepare`]): new means not yet seen
//! installed under this policy item (`install-plan-done.json`, the item keys whose setting last
//! reported compliant), so drift repair and reinstalls of a version the device already had never
//! ask. The answer is verified (`install_plan::verify`, the agent's time from `crate::clock`) and
//! made current for the plugins: [`plugins::apply_all`](crate::plugins::apply_all) skips an app
//! setting whose item is held and reports it `pending` (the installed version stays as it is),
//! Windows updates and drivers ask [`held`] per update, and the self-update asks [`ask_one`].
//! Removals, undo and items without a new version are never held. After the round, items of
//! settings that reported compliant are recorded as done ([`Gate::settle`]).

use crate::net::Client;
use crate::state::State;
use mdm_core::api::SettingReport;
use mdm_core::install_plan::{
    decide, named_items, verify, Answer, InstallPlanSetting, Kind, Outcome, PlanItem, PlanRequest,
    PlanResponse, MAX_ITEMS, PATH,
};
use mdm_core::policy::MergedPolicy;
use mdm_core::policy::SettingState;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DONE_FILE: &str = "install-plan-done.json";

/// The round's answers: what each new item may do.
#[derive(Default)]
pub struct Gate {
    /// Held items, by (kind, id): the `pending` detail.
    held: BTreeMap<(Kind, String), String>,
    /// Held app settings, by `type#id`: the detail.
    held_settings: BTreeMap<String, String>,
    /// Items each setting names, by `type#id`, to record as done when it reports compliant.
    by_setting: BTreeMap<String, Vec<String>>,
    path: Option<PathBuf>,
}

fn item_key(i: &PlanItem) -> String {
    serde_json::to_string(&i.key()).unwrap_or_default()
}

/// What a setting's item counts as done under: other components than the last time are asked
/// about again, with the app they come with.
fn done_key(i: &PlanItem, value: &serde_json::Value) -> String {
    let mut k = item_key(i);
    for c in crate::plugins::applications::components::of(value) {
        k.push('+');
        k.push_str(c["mdm"]["sha256"].as_str().unwrap_or_default());
    }
    k
}

/// Each setting's items, with their [`done_key`].
fn settings_items(merged: &MergedPolicy) -> Vec<(String, PlanItem, String)> {
    let mut out = vec![];
    for m in &merged.settings {
        let s = &m.setting;
        for i in named_items(std::iter::once(s)) {
            let done = done_key(&i, &s.value);
            out.push((format!("{}#{}", s.type_name(), s.id), i, done));
        }
    }
    out
}

/// Whether a person asked for this item in the store (never held under `prefer`).
fn requested(merged: &MergedPolicy, key: &str, item: &PlanItem) -> bool {
    merged.settings.iter().any(|m| {
        let s = &m.setting;
        if format!("{}#{}", s.type_name(), s.id) != key {
            return false;
        }
        match item.kind {
            Kind::Driver => s.value["drivers"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|d| {
                    d["update_id"]
                        .as_str()
                        .map(str::to_ascii_lowercase)
                        .as_deref()
                        == Some(item.id.as_str())
                        && d["requested"] == true
                }),
            Kind::Firmware => s.value["firmware"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|f| {
                    f["release_id"].as_str() == Some(item.id.as_str()) && f["requested"] == true
                }),
            _ => s.value["mdm"]["requested"] == true,
        }
    })
}

/// Ask about one batch; `Answer` with the verified approval if any.
async fn ask(
    client: &Client,
    st: &State,
    merged_sha: &str,
    items: Vec<PlanItem>,
) -> (Option<mdm_core::install_plan::PlanApproval>, bool) {
    let mut nonce = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let req = PlanRequest {
        v: 1,
        nonce: mdm_core::envelope::b64(&nonce),
        merged_policy_sha256: merged_sha.to_string(),
        items,
    };
    let resp = match client.post(PATH, &req).await {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "install plan: no answer");
            return (None, false);
        }
    };
    if matches!(resp.status.as_u16(), 404 | 405) {
        return (None, true);
    }
    let r: PlanResponse = match resp.ok().and_then(|r| r.json()) {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(error = %format!("{e:#}"), "install plan: no usable answer");
            return (None, false);
        }
    };
    match verify(
        &st.trust,
        &r.approval,
        st.device_id,
        &req,
        crate::clock::now(),
    ) {
        Ok(a) => (Some(a), false),
        Err(e) => {
            tracing::warn!(error = %e, "install plan: answer refused");
            (None, false)
        }
    }
}

impl Gate {
    /// No check (tests, devices without the setting).
    pub fn open() -> Gate {
        Gate::default()
    }

    /// The gate and the new items `merged` names that still need an answer (empty when the
    /// setting is `off`).
    fn start(
        dir: &Path,
        merged: &MergedPolicy,
    ) -> (Gate, InstallPlanSetting, Vec<(String, PlanItem)>) {
        let setting = InstallPlanSetting::from_settings(merged.settings.iter().map(|m| &m.setting));
        let path = dir.join(DONE_FILE);
        let items = settings_items(merged);
        let mut g = Gate {
            path: Some(path.clone()),
            ..Gate::default()
        };
        for (k, _, done) in &items {
            g.by_setting
                .entry(k.clone())
                .or_default()
                .push(done.clone());
        }
        if !setting.asks() {
            return (g, setting, vec![]);
        }
        let done: BTreeSet<String> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let fresh = items
            .into_iter()
            .filter(|e| !done.contains(&e.2))
            .map(|(k, i, _)| (k, i))
            .collect();
        (g, setting, fresh)
    }

    /// Record what `answer` means for each of `batch`'s items.
    fn decide_batch(
        &mut self,
        setting: &InstallPlanSetting,
        merged: &MergedPolicy,
        fresh: &[(String, PlanItem)],
        batch: &[PlanItem],
        answer: &Answer,
    ) {
        for item in batch {
            for e in fresh.iter().filter(|e| e.1.key() == item.key()) {
                let key = &e.0;
                let person = requested(merged, key, item);
                if let Outcome::Hold { detail, .. } = decide(setting, answer, item, person) {
                    match item.kind {
                        Kind::OsUpdate | Kind::Driver | Kind::Firmware => {
                            self.held
                                .insert((item.kind, item.id.to_ascii_lowercase()), detail);
                        }
                        _ => {
                            self.held_settings.insert(key.clone(), detail);
                        }
                    }
                }
            }
        }
    }

    fn unique(fresh: &[(String, PlanItem)]) -> Vec<PlanItem> {
        let mut unique: Vec<PlanItem> = vec![];
        for e in fresh {
            if !unique.iter().any(|u| u.key() == e.1.key()) {
                unique.push(e.1.clone());
            }
        }
        unique
    }

    /// Ask the server about the new items `merged` names (§38.5).
    pub async fn prepare(client: &Client, st: &State, dir: &Path, merged: &MergedPolicy) -> Gate {
        let (mut g, setting, fresh) = Gate::start(dir, merged);
        if fresh.is_empty() {
            return g;
        }
        let unique = Gate::unique(&fresh);
        for batch in unique.chunks(MAX_ITEMS) {
            let (approval, not_supported) = match st.merged_sha256.as_deref() {
                Some(sha) => ask(client, st, sha, batch.to_vec()).await,
                // No merged hash to ask about: as if the server can't be reached.
                None => (None, false),
            };
            let answer = match (&approval, not_supported) {
                (Some(a), _) => Answer::Verified(a),
                (None, true) => Answer::NotSupported,
                (None, false) => Answer::Unavailable,
            };
            g.decide_batch(&setting, merged, &fresh, batch, &answer);
        }
        g
    }

    /// Offline enforcement: new items get no answer, so `require` holds them and `prefer`
    /// installs them (§38.5).
    pub fn offline(dir: &Path, merged: &MergedPolicy) -> Gate {
        let (mut g, setting, fresh) = Gate::start(dir, merged);
        let unique = Gate::unique(&fresh);
        g.decide_batch(&setting, merged, &fresh, &unique, &Answer::Unavailable);
        g
    }

    /// Record the items of settings that reported compliant as done, keeping only items the
    /// policy still names.
    pub fn settle(&self, reports: &[SettingReport]) {
        let Some(path) = &self.path else {
            return;
        };
        let mut done: BTreeSet<String> = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let named: BTreeSet<&String> = self.by_setting.values().flatten().collect();
        done.retain(|k| named.contains(k));
        for r in reports {
            let key = format!(
                "{}#{}",
                mdm_core::policy::split_type(&r.setting_type).0,
                r.id
            );
            if r.state == SettingState::Compliant {
                if let Some(items) = self.by_setting.get(&key) {
                    done.extend(items.iter().cloned());
                }
            }
        }
        if let Ok(b) = serde_json::to_vec(&done) {
            let _ = std::fs::write(path, b);
        }
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Gate>>> = const { RefCell::new(None) };
}

/// Keeps a gate current until dropped.
pub struct Entered;

impl Drop for Entered {
    fn drop(&mut self) {
        CURRENT.with(|c| *c.borrow_mut() = None);
    }
}

/// Make `gate` current for the plugins this thread runs.
pub fn enter(gate: Arc<Gate>) -> Entered {
    CURRENT.with(|c| *c.borrow_mut() = Some(gate));
    Entered
}

/// The `pending` detail when the current plan holds this app setting (`type` without major).
pub fn held_setting(type_name: &str, id: &str) -> Option<String> {
    CURRENT.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|g| g.held_settings.get(&format!("{type_name}#{id}")).cloned())
    })
}

/// The `pending` detail when the current plan holds this Windows update or driver.
pub fn held(kind: Kind, id: &str) -> Option<String> {
    CURRENT.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|g| g.held.get(&(kind, id.to_ascii_lowercase())).cloned())
    })
}

/// The self-update's question (kind `agent`): `None` to go ahead, `Some(detail)` to hold.
pub async fn ask_one(
    client: &Client,
    st: &State,
    merged: &MergedPolicy,
    item: PlanItem,
) -> Option<String> {
    let setting = InstallPlanSetting::from_settings(merged.settings.iter().map(|m| &m.setting));
    if !setting.asks() {
        return None;
    }
    let sha = st.merged_sha256.clone()?;
    let (approval, not_supported) = ask(client, st, &sha, vec![item.clone()]).await;
    let answer = match (&approval, not_supported) {
        (Some(a), _) => Answer::Verified(a),
        (None, true) => Answer::NotSupported,
        (None, false) => Answer::Unavailable,
    };
    match decide(&setting, &answer, &item, false) {
        Outcome::Install => None,
        Outcome::Hold { detail, .. } => Some(detail),
    }
}

/// `mdm.install_plan@1`: read by each round ([`Gate::prepare`]); as a plugin it only checks the
/// value, so the setting is reported applied, not `unsupported`.
pub struct Setting;

impl crate::plugins::Plugin for Setting {
    fn name(&self) -> &'static str {
        "mdm.install_plan"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [mdm_core::Platform] {
        &[
            mdm_core::Platform::Windows,
            mdm_core::Platform::Linux,
            mdm_core::Platform::Freebsd,
        ]
    }
    fn apply(
        &self,
        _sys: &dyn crate::sys::Sys,
        _id: &str,
        _value: &serde_json::Value,
        _prev: Option<&serde_json::Value>,
    ) -> crate::plugins::Applied {
        // A mode this agent doesn't know counts as `prefer` (mdm_core::install_plan::Mode).
        crate::plugins::Applied::ok(false, None)
    }
    fn remove(
        &self,
        _sys: &dyn crate::sys::Sys,
        _record: &serde_json::Value,
    ) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_held_without_a_gate() {
        assert_eq!(held_setting("desktop.applications", "x"), None);
        let mut g = Gate::open();
        g.held_settings
            .insert("desktop.applications#x".into(), "held".into());
        g.held
            .insert((Kind::OsUpdate, "abc".into()), "later".into());
        let _e = enter(Arc::new(g));
        assert_eq!(
            held_setting("desktop.applications", "x").as_deref(),
            Some("held")
        );
        assert_eq!(held(Kind::OsUpdate, "ABC").as_deref(), Some("later"));
        assert_eq!(held(Kind::Driver, "abc"), None);
    }
}
