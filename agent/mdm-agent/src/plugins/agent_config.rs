// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mdm.agent_config@1`: the agent's own numbers (poll interval, backoff). The run loop reads the
//! merged value; the plugin only reports it as compliant so it shows in the console.

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::MergedPolicy;
use mdm_core::Platform;
use serde_json::Value;

pub struct AgentConfig;

impl Plugin for AgentConfig {
    fn name(&self) -> &'static str {
        "mdm.agent_config"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// `mdm.agent_ui@1`: what the user's apps show (read by `crate::local`); reported compliant.
pub struct AgentUi;

impl Plugin for AgentUi {
    fn name(&self) -> &'static str {
        "mdm.agent_ui"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// `mdm.helpdesk@1`: helpdesk details the user's apps show (read by `crate::local`); reported
/// compliant.
pub struct Helpdesk;

impl Plugin for Helpdesk {
    fn name(&self) -> &'static str {
        "mdm.helpdesk"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// `mdm.removal_request@1`: whether people may ask to take the device out of management (read by
/// `crate::removal`); reported compliant.
pub struct RemovalRequests;

impl Plugin for RemovalRequests {
    fn name(&self) -> &'static str {
        "mdm.removal_request"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// `mdm.device_naming@1`: how the server names the device (carried out by the server); reported
/// compliant.
pub struct DeviceNaming;

impl Plugin for DeviceNaming {
    fn name(&self) -> &'static str {
        "mdm.device_naming"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// `mdm.content_sources@1`: the branch edges content is downloaded from first (read by
/// `crate::content::sources`); reported compliant.
pub struct ContentSources;

impl Plugin for ContentSources {
    fn name(&self) -> &'static str {
        "mdm.content_sources"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// `mdm.agent_storage@1`: log controls and the storage budget (read by `crate::storage` every
/// round); reported compliant.
pub struct AgentStorage;

impl Plugin for AgentStorage {
    fn name(&self) -> &'static str {
        crate::storage::TYPE
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux, Platform::Freebsd]
    }
    fn apply(&self, _: &dyn Sys, _: &str, _: &Value, _: Option<&Value>) -> Applied {
        Applied::ok(false, None)
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}

/// Agent numbers from the merged policy, with the schema's defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Numbers {
    pub poll_interval_secs: Option<u64>,
    pub backoff_start_secs: u64,
    pub backoff_cap_secs: u64,
    /// Push broker port (`mqtt_port`); `None` keeps the default 8883.
    pub mqtt_port: Option<u16>,
    /// Windows service safe apply (contract §26.1); 0 = off.
    pub safe_apply_minutes: u64,
    /// How long a device address without a DNS record is remembered (`crate::net::resolve`);
    /// 0 = looked up for every connection.
    pub dns_memory_minutes: u64,
    /// List installed games in the inventory (`crate::games`).
    pub report_games: bool,
}

pub fn numbers(merged: Option<&MergedPolicy>) -> Numbers {
    let v = merged.and_then(|m| {
        m.settings
            .iter()
            .find(|s| s.setting.type_name() == "mdm.agent_config")
            .map(|s| &s.setting.value)
    });
    let get = |k: &str| v.and_then(|v| v.get(k)).and_then(Value::as_u64);
    Numbers {
        poll_interval_secs: get("poll_interval_secs").map(|s| s.clamp(60, 3600)),
        backoff_start_secs: get("backoff_start_secs").unwrap_or(60).clamp(30, 600),
        backoff_cap_secs: get("backoff_cap_secs")
            .unwrap_or(259_200)
            .clamp(3600, 1_209_600),
        mqtt_port: get("mqtt_port")
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0),
        safe_apply_minutes: get("safe_apply_minutes")
            .unwrap_or(crate::plugins::services::DEFAULT_SAFE_APPLY_MINUTES)
            .min(1440),
        dns_memory_minutes: get("dns_memory_minutes")
            .unwrap_or(crate::net::DEFAULT_DNS_MEMORY_MINUTES)
            .min(1440),
        report_games: v
            .and_then(|v| v.get("report_games"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}
