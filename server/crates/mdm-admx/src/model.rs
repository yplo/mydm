// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What an ADMX file says, with string references left as ids (texts come from ADML files).

use serde::Serialize;
use std::collections::BTreeMap;

/// A registry value in a template: `<decimal value>`, `<longDecimal value>`, `<string>`, `<delete/>`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegData {
    Dword(u32),
    Qword(u64),
    String(String),
    Delete,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ListItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub value_name: String,
    pub value: RegData,
}

/// `enabledList`, `disabledList`, `trueList`, `falseList`, an enum item's `valueList`.
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct ValueList {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_key: Option<String>,
    pub items: Vec<ListItem>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Machine,
    User,
    Both,
}

impl Class {
    pub fn parse(s: &str) -> Option<Class> {
        match s.to_ascii_lowercase().as_str() {
            "machine" => Some(Class::Machine),
            "user" | "users" => Some(Class::User),
            "both" => Some(Class::Both),
            _ => None,
        }
    }
    /// The policy can be set for `target` (machine or user).
    pub fn allows(self, target: Class) -> bool {
        self == Class::Both || self == target
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EnumItem {
    /// The item's display-name string id (`$(string.X)` → `X`): how settings name the item.
    pub id: String,
    pub value: RegData,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_list: Option<ValueList>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ElementKind {
    Boolean {
        #[serde(skip_serializing_if = "Option::is_none")]
        true_value: Option<RegData>,
        #[serde(skip_serializing_if = "Option::is_none")]
        false_value: Option<RegData>,
        #[serde(skip_serializing_if = "Option::is_none")]
        true_list: Option<ValueList>,
        #[serde(skip_serializing_if = "Option::is_none")]
        false_list: Option<ValueList>,
    },
    /// `decimal` (REG_DWORD) and `longDecimal` (REG_QWORD, `long`).
    Decimal {
        min: u64,
        max: u64,
        required: bool,
        store_as_text: bool,
        long: bool,
    },
    Text {
        max_length: usize,
        required: bool,
        expandable: bool,
    },
    MultiText {
        max_length: usize,
        max_strings: usize,
        required: bool,
    },
    Enum {
        required: bool,
        items: Vec<EnumItem>,
    },
    List {
        #[serde(skip_serializing_if = "Option::is_none")]
        value_prefix: Option<String>,
        additive: bool,
        expandable: bool,
        explicit_value: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Element {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(flatten)]
    pub kind: ElementKind,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Policy {
    /// `<target namespace>:<name>`.
    pub id: String,
    pub name: String,
    pub class: Class,
    /// String ids, looked up in the file's ADML.
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presentation: Option<String>,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled_value: Option<RegData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_value: Option<RegData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled_list: Option<ValueList>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_list: Option<ValueList>,
    pub elements: Vec<Element>,
    /// Full category id (`namespace:name`), resolved through the file's `using` prefixes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_on: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Category {
    pub id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// A parsed ADMX file.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Admx {
    pub namespace: String,
    pub prefix: String,
    pub revision: String,
    pub categories: Vec<Category>,
    pub policies: Vec<Policy>,
    /// `supportedOn` definitions: full id → display-name string id.
    pub supported_on: BTreeMap<String, String>,
}

/// One control of an ADML presentation, in order.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "control", rename_all = "snake_case")]
pub enum Control {
    Text {
        text: String,
    },
    Input {
        /// `checkBox`, `decimalTextBox`, `textBox`, `dropdownList`, `listBox`, `multiTextBox`, …
        kind: String,
        ref_id: String,
        label: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        default: Option<serde_json::Value>,
    },
}

/// A parsed ADML file.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Adml {
    pub strings: BTreeMap<String, String>,
    pub presentations: BTreeMap<String, Vec<Control>>,
}
