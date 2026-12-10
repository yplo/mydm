// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Hardware components from the `hardware` inventory section (PLAN.md, "Device inventory and
//! change history": component tracking; `docs/contracts/v1.md` §44.1). Memory modules, disks,
//! monitors, batteries, GPUs, network adapters and the TPM are tracked one by one, so a swapped
//! disk or an added memory module shows as its own change.
//!
//! Agents send what their platform exposes; nothing here is required. Lists the agents may send:
//! `memory_modules`, `physical_disks`, `monitors`, `batteries`, `gpus`, `network_adapters`, and a
//! `tpm` object. Agents that only send totals (`memory_bytes`, `storage_bytes`: every agent
//! released before this, and Android) get one `memory` and one `disk` component with slot
//! `total`. A section with none of these gives no components (never "removed": the server only
//! compares hardware sections that were reported).

use serde::Serialize;
use serde_json::Value;

/// Component kinds, in the order the console lists them.
pub const KINDS: &[&str] = &[
    "memory",
    "disk",
    "monitor",
    "battery",
    "gpu",
    "tpm",
    "network_adapter",
];

/// One component as reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Component {
    pub kind: String,
    pub slot: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// Bytes for memory and disks, mWh design capacity for batteries, else none.
    pub capacity: Option<i64>,
}

impl Component {
    /// Stable identity: the serial when it means something, otherwise kind, slot and model.
    pub fn identity(&self) -> String {
        match self.serial.as_deref().filter(|s| meaningful_serial(s)) {
            Some(s) => format!("{}:{}", self.kind, s),
            None => format!(
                "{}:{}:{}",
                self.kind,
                self.slot.as_deref().unwrap_or(""),
                self.model.as_deref().unwrap_or("")
            ),
        }
    }
}

/// Placeholder serials that makers leave in firmware and that identify nothing.
pub fn meaningful_serial(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 3 {
        return false;
    }
    let l = t.to_ascii_lowercase();
    const JUNK: &[&str] = &[
        "to be filled by o.e.m.",
        "default string",
        "system serial number",
        "not specified",
        "none",
        "n/a",
        "unknown",
        "0000000000",
        "123456789",
        "serial",
    ];
    !JUNK.contains(&l.as_str())
        && !t
            .chars()
            .all(|c| c == '0' || c == ' ' || c == 'f' || c == 'F')
}

fn text(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().filter_map(|k| v.get(*k)).find_map(|x| match x {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().chars().take(200).collect()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

fn number(v: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter().filter_map(|k| v.get(*k)).find_map(|x| {
        x.as_i64()
            .or_else(|| x.as_u64().map(|u| u.min(i64::MAX as u64) as i64))
    })
}

/// At most this many components per kind, so a strange report can't flood the table.
pub const MAX_PER_KIND: usize = 64;

/// The components in one `hardware` section, sorted by kind and identity, one per identity.
pub fn components(hw: &Value) -> Vec<Component> {
    let mut out = Vec::new();
    let mut list = |key: &str,
                    kind: &str,
                    cap: &[&str],
                    slot: &[&str],
                    model: &[&str],
                    serial: &[&str]|
     -> bool {
        let Some(items) = hw.get(key).and_then(Value::as_array) else {
            return false;
        };
        for (i, it) in items.iter().take(MAX_PER_KIND).enumerate() {
            if !it.is_object() {
                continue;
            }
            out.push(Component {
                kind: kind.into(),
                slot: text(it, slot).or_else(|| Some(i.to_string())),
                model: text(it, model),
                serial: text(it, serial),
                capacity: number(it, cap),
            });
        }
        true
    };
    let modules = list(
        "memory_modules",
        "memory",
        &["capacity_bytes", "size_bytes"],
        &["slot", "bank", "locator"],
        &["part_number", "model"],
        &["serial"],
    );
    let disks = list(
        "physical_disks",
        "disk",
        &["size_bytes", "capacity_bytes"],
        &["slot", "device", "index"],
        &["model"],
        &["serial"],
    );
    list(
        "monitors",
        "monitor",
        &[],
        &["slot", "port", "name"],
        &["model", "name"],
        &["serial"],
    );
    list(
        "batteries",
        "battery",
        &["design_capacity_mwh"],
        &["slot", "name"],
        &["model", "name"],
        &["serial"],
    );
    list(
        "gpus",
        "gpu",
        &["memory_bytes"],
        &["slot", "bus"],
        &["model", "name"],
        &["serial"],
    );
    list(
        "network_adapters",
        "network_adapter",
        &[],
        &["name", "slot"],
        &["model", "description"],
        &["mac", "serial"],
    );
    if !modules {
        if let Some(b) = number(hw, &["memory_bytes"]) {
            out.push(Component {
                kind: "memory".into(),
                slot: Some("total".into()),
                model: None,
                serial: None,
                capacity: Some(b),
            });
        }
    }
    if !disks {
        if let Some(b) = number(hw, &["storage_bytes"]) {
            out.push(Component {
                kind: "disk".into(),
                slot: Some("total".into()),
                model: None,
                serial: None,
                capacity: Some(b),
            });
        }
    }
    if let Some(t) = hw.get("tpm").filter(|t| t.is_object()) {
        out.push(Component {
            kind: "tpm".into(),
            slot: Some("0".into()),
            model: match (
                text(t, &["manufacturer"]),
                text(t, &["version", "spec_version"]),
            ) {
                (Some(m), Some(v)) => Some(format!("{m} {v}")),
                (m, v) => m.or(v),
            },
            serial: None,
            capacity: None,
        });
    }
    out.sort_by(|a, b| {
        let ka = KINDS.iter().position(|k| *k == a.kind);
        let kb = KINDS.iter().position(|k| *k == b.kind);
        ka.cmp(&kb).then_with(|| a.identity().cmp(&b.identity()))
    });
    out.dedup_by(|a, b| a.identity() == b.identity());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn totals_from_older_agents_and_android() {
        let c = components(
            &json!({"model": "Pixel 8", "memory_bytes": 8_000_000_000u64, "storage_bytes": 128_000_000_000u64}),
        );
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].identity(), "memory:total:");
        assert_eq!(c[0].capacity, Some(8_000_000_000));
        assert_eq!(c[1].identity(), "disk:total:");
    }

    #[test]
    fn lists_replace_totals_and_use_serials() {
        let c = components(&json!({
            "memory_bytes": 17_179_869_184u64,
            "memory_modules": [
                {"slot": "DIMM A", "part_number": "M471A1K43", "serial": "1A2B3C4D", "capacity_bytes": 8_589_934_592u64},
                {"slot": "DIMM B", "part_number": "M471A1K43", "serial": "To be filled by O.E.M.", "capacity_bytes": 8_589_934_592u64}
            ],
            "physical_disks": [{"model": "Samsung 980", "serial": "S64DNX0R", "size_bytes": 500_107_862_016u64}],
            "tpm": {"manufacturer": "INTC", "version": "2.0"}
        }));
        let ids: Vec<String> = c.iter().map(Component::identity).collect();
        assert_eq!(
            ids,
            vec![
                "memory:1A2B3C4D",
                "memory:DIMM B:M471A1K43",
                "disk:S64DNX0R",
                "tpm:0:INTC 2.0"
            ]
        );
    }

    #[test]
    fn nothing_known_gives_nothing() {
        assert!(components(&json!({"model": "VM", "disks": [{"mount": "/"}]})).is_empty());
        assert!(components(&json!("not an object")).is_empty());
    }

    #[test]
    fn junk_serials() {
        for s in [
            "",
            "0",
            "0000000000",
            "Default string",
            "None",
            "FFFFFFFF",
            "  ",
        ] {
            assert!(!meaningful_serial(s), "{s}");
        }
        assert!(meaningful_serial("PF3ABC12"));
    }

    #[test]
    fn bounded_and_deduplicated() {
        let many: Vec<Value> = (0..200)
            .map(|i| json!({"name": format!("eth{i}")}))
            .collect();
        assert_eq!(
            components(&json!({"network_adapters": many})).len(),
            MAX_PER_KIND
        );
        let same = json!({"monitors": [{"model": "U2720Q", "serial": "ABC123"}, {"model": "U2720Q", "serial": "ABC123"}]});
        assert_eq!(components(&same).len(), 1);
    }
}
