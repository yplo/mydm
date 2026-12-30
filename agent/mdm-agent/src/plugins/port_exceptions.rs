// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.port_exceptions@1`: which ports stay open while MyDM closes the others
//! (docs/design/listening-ports.md). The exceptions of every policy are carried out together by
//! `crate::ports::configure` after the settings; this plugin only checks and reports the value.

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::Platform;
use serde_json::{json, Value};

pub struct PortExceptions;

impl Plugin for PortExceptions {
    fn name(&self) -> &'static str {
        mdm_core::ports::SETTING_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn unavailable(&self, sys: &dyn Sys) -> Option<String> {
        crate::winver::needs_windows_10(sys)
    }
    fn apply(&self, _: &dyn Sys, _: &str, value: &Value, prev: Option<&Value>) -> Applied {
        match mdm_core::ports::check(value) {
            Ok(()) => {
                let held = json!({"rules": value["rules"].as_array().map_or(0, Vec::len)});
                Applied::ok(prev != Some(&held), Some(held))
            }
            Err(e) => Applied::failed(e, prev.cloned()),
        }
    }
    fn remove(&self, _: &dyn Sys, _: &Value) -> Result<(), String> {
        Ok(())
    }
}
