// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! USB control on Windows and Linux (docs/design/usb-device-control.md, "Build spec: USB control
//! on Windows and Linux"; contract §59).
//!
//! Shared by the server and the desktop agent:
//! - the setting `desktop.usb_control@1` ([`Setting`]) and its publish checks ([`check`]),
//! - [`UsbDevice`]: what the agent knows about a device that was plugged in, the same shape as
//!   the Android inventory section `usb` (§58.2) with the desktop's additive fields,
//! - the decision for one device and each of its interfaces ([`decide`]), used by both
//!   platforms and by the console's preview, so all three agree,
//! - Windows' static device installation restrictions ([`windows_static`]),
//! - the wire types of `POST /device/v1/usb/events` and the commands `usb_control_allow` and
//!   `usb_control_suspend`.
//!
//! Compatibility (AGENTS.md rule 5): the setting type is new, so an older agent reports it
//! `unsupported` (compliant). Unknown enum values map to `Unknown`, which never blocks.

use crate::app_control::{Notify, RequestDecision};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Setting type for Windows and Linux.
pub const SETTING: &str = "desktop.usb_control@1";
/// Inventory section of USB devices (shared with Android, contract §58 and §59).
pub const SECTION: &str = "usb";
/// Command: allow one device on this device until a time (an approved request).
pub const CMD_ALLOW: &str = "usb_control_allow";
/// Command: turn enforcement into audit for a while (0 ends it).
pub const CMD_SUSPEND: &str = "usb_control_suspend";
/// Capability an agent lists in the `mdm` inventory section's `capabilities`.
pub const CAP_USB_CONTROL: &str = "usb_control";

pub const MAX_RULES: usize = 2_000;
pub const MAX_EVENTS: usize = 2_000;
pub const MAX_REQUESTS: usize = 50;
pub const MAX_SERIAL: usize = 126;
pub const MAX_NOTE: usize = 500;
/// Longest device exception and rule `until` ahead of publish (90 days).
pub const ALLOW_MAX_MINUTES: u32 = 90 * 1440;
/// Longest suspension (7 days).
pub const SUSPEND_MAX_MINUTES: u32 = 7 * 1440;
/// Linux root hubs: never blocked.
pub const ROOT_HUB_VENDOR: &str = "1d6b";

// ---------------------------------------------------------------------------------------------
// Setting
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Record devices plugged in and out.
    #[default]
    Monitor,
    /// Also record what would be blocked.
    Audit,
    /// Block.
    Enforce,
    /// Counts as `monitor`: an agent never blocks in a mode it doesn't know.
    #[serde(other)]
    Unknown,
}

impl Mode {
    pub fn blocks(self) -> bool {
        self == Mode::Enforce
    }
    /// Whether would-be blocks are worked out and reported.
    pub fn decides(self) -> bool {
        matches!(self, Mode::Audit | Mode::Enforce)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Monitor => "monitor",
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
            Mode::Unknown => "unknown",
        }
    }
}

/// Allow or block, for `default` and the class rules. Unknown allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    #[default]
    Allow,
    Block,
    #[serde(other)]
    Unknown,
}

/// USB storage access. Unknown allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StorageAccess {
    #[default]
    Allow,
    ReadOnly,
    Block,
    #[serde(other)]
    Unknown,
}

/// What an ID rule does. Unknown makes the rule ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Block,
    ReadOnly,
    #[serde(other)]
    Unknown,
}

/// Class rules for devices no ID rule names; absent = follows `default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Classes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_camera: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireless: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printer: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_card: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<Access>,
}

/// Which devices a rule or exception names. `vendor_id` alone = the whole vendor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceMatch {
    /// Four lower-case hex digits.
    pub vendor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
}

impl DeviceMatch {
    pub fn matches(&self, d: &UsbDevice) -> bool {
        if !self.vendor_id.eq_ignore_ascii_case(&d.vendor_id) {
            return false;
        }
        if let Some(p) = &self.product_id {
            if !p.eq_ignore_ascii_case(&d.product_id) {
                return false;
            }
        }
        match (&self.serial, &d.serial) {
            (None, _) => true,
            (Some(want), Some(have)) => want == have,
            (Some(_), None) => false,
        }
    }
    /// Higher is more specific: serial > product > vendor.
    pub fn specificity(&self) -> u8 {
        match (&self.product_id, &self.serial) {
            (_, Some(_)) => 3,
            (Some(_), None) => 2,
            (None, None) => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub action: RuleAction,
    #[serde(rename = "match")]
    pub matches: DeviceMatch,
    /// The rule stops counting after this time (the device checks it, offline too).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `desktop.usb_control@1`. `Default` matches what an empty value deserialises to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub default: Access,
    #[serde(default)]
    pub storage: StorageAccess,
    #[serde(default)]
    pub classes: Classes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    /// Block input devices that weren't there when the setting first applied.
    #[serde(default)]
    pub strict_input: bool,
    #[serde(default = "yes")]
    pub apply_to_connected: bool,
    #[serde(default = "yes")]
    pub report_serials: bool,
    #[serde(default)]
    pub notify: Notify,
    #[serde(default = "yes")]
    pub exceptions_allowed: bool,
    #[serde(default = "default_durations")]
    pub request_durations_minutes: Vec<u32>,
    /// Linux: keep new devices out while the agent isn't running.
    #[serde(default)]
    pub fail_closed: bool,
}

fn yes() -> bool {
    true
}
fn default_durations() -> Vec<u32> {
    vec![60, 480, 1440, 7 * 1440]
}

impl Default for Setting {
    fn default() -> Self {
        Setting {
            mode: Mode::default(),
            default: Access::default(),
            storage: StorageAccess::default(),
            classes: Classes::default(),
            rules: Vec::new(),
            strict_input: false,
            apply_to_connected: true,
            report_serials: true,
            notify: Notify::default(),
            exceptions_allowed: true,
            request_durations_minutes: default_durations(),
            fail_closed: false,
        }
    }
}

fn hex4(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Publish checks (`mdm-api`); the agent runs them again and reports `failed` with the reason.
/// A device match from a rule, an approval or a command: four hex digits each, a serial of
/// printable characters only together with a product.
pub fn check_match(m: &DeviceMatch) -> Result<(), String> {
    if !hex4(&m.vendor_id) {
        return Err("vendor_id must be four hex digits".into());
    }
    if let Some(p) = &m.product_id {
        if !hex4(p) {
            return Err("product_id must be four hex digits".into());
        }
    }
    if let Some(sn) = &m.serial {
        if sn.is_empty()
            || sn.len() > MAX_SERIAL
            || !sn.chars().all(|c| c.is_ascii_graphic() || c == ' ')
        {
            return Err(format!(
                "serial must be 1 to {MAX_SERIAL} printable characters"
            ));
        }
        if m.product_id.is_none() {
            return Err("a serial needs a product_id".into());
        }
    }
    Ok(())
}

pub fn check(s: &Setting, now: DateTime<Utc>) -> Result<(), String> {
    if s.rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} rules"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for r in &s.rules {
        if r.id.is_empty() || r.id.len() > 100 {
            return Err("a rule needs an id of 1 to 100 characters".into());
        }
        if !ids.insert(r.id.as_str()) {
            return Err(format!("rule id {} is used twice", r.id));
        }
        let m = &r.matches;
        check_match(m).map_err(|e| format!("rule {}: {e}", r.id))?;
        if r.action == RuleAction::Block && m.vendor_id.eq_ignore_ascii_case(ROOT_HUB_VENDOR) {
            return Err(format!(
                "rule {}: root hubs (vendor 1d6b) can't be blocked",
                r.id
            ));
        }
        if let Some(until) = r.until {
            if until > now + chrono::Duration::minutes(ALLOW_MAX_MINUTES as i64) {
                return Err(format!("rule {}: until is at most 90 days ahead", r.id));
            }
        }
        if r.note.as_deref().map(str::len).unwrap_or(0) > MAX_NOTE {
            return Err(format!(
                "rule {}: note is at most {MAX_NOTE} characters",
                r.id
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------------------------

/// One interface of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Interface {
    /// Interface number (`bInterfaceNumber`).
    #[serde(default)]
    pub number: u8,
    pub class: u8,
    #[serde(default)]
    pub subclass: u8,
    #[serde(default)]
    pub protocol: u8,
    /// Linux: the kernel lets a driver bind to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized: Option<bool>,
}

/// What the agent decided for a device (inventory `state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Allowed,
    /// Some interfaces kept out (a stick that also claims to be a keyboard).
    Partial,
    ReadOnly,
    Blocked,
    #[serde(other)]
    Unknown,
}

/// A device as the inventory section `usb` and the events carry it (§58.2 plus §59 fields).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsbDevice {
    pub vendor_id: String,
    pub product_id: String,
    /// `bDeviceClass` (0 = per interface).
    #[serde(default)]
    pub class: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<Interface>,
    /// Where it is plugged in (Linux `1-2.3`, Windows the location path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<DeviceState>,
    /// The rule that decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

impl UsbDevice {
    /// A name for people: product, else maker, else the IDs.
    pub fn display_name(&self) -> String {
        match (&self.manufacturer, &self.product) {
            (Some(m), Some(p)) if !p.starts_with(m.as_str()) => format!("{m} {p}"),
            (_, Some(p)) => p.clone(),
            (Some(m), None) => format!("{m} {}:{}", self.vendor_id, self.product_id),
            (None, None) => format!("USB {}:{}", self.vendor_id, self.product_id),
        }
    }
    /// The interfaces the decision is made for: the device's own class when it has no
    /// interface list (a reader that couldn't see them).
    fn effective_interfaces(&self) -> Vec<Interface> {
        if self.interfaces.is_empty() {
            vec![Interface {
                number: 0,
                class: self.class,
                subclass: 0,
                protocol: 0,
                authorized: None,
            }]
        } else {
            self.interfaces.clone()
        }
    }
}

/// What an interface class is, for the class rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Input,
    Hub,
    Storage,
    PhoneCamera,
    Wireless,
    Network,
    Printer,
    Audio,
    Video,
    SmartCard,
    Other,
}

impl Category {
    pub fn of(class: u8) -> Category {
        match class {
            0x03 => Category::Input,
            0x09 => Category::Hub,
            0x08 => Category::Storage,
            0x06 => Category::PhoneCamera,
            0xE0 => Category::Wireless,
            0x02 | 0x0A => Category::Network,
            0x07 => Category::Printer,
            0x01 => Category::Audio,
            0x0E => Category::Video,
            0x0B => Category::SmartCard,
            _ => Category::Other,
        }
    }
    /// USB class codes of each category with a class rule (Windows denies `USB\Class_xx`).
    pub fn class_codes(self) -> Vec<u8> {
        match self {
            Category::Input => vec![0x03],
            Category::Hub => vec![0x09],
            Category::Storage => vec![0x08],
            Category::PhoneCamera => vec![0x06],
            Category::Wireless => vec![0xE0],
            Category::Network => vec![0x02, 0x0A],
            Category::Printer => vec![0x07],
            Category::Audio => vec![0x01],
            Category::Video => vec![0x0E],
            Category::SmartCard => vec![0x0B],
            // Everything not named above; 0x00 is "see the interfaces" and never an interface's.
            Category::Other => (1..=0xFFu8)
                .filter(|c| Category::of(*c) == Category::Other)
                .collect(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The decision
// ---------------------------------------------------------------------------------------------

/// A device exception from an approved request (`usb_control_allow`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    #[serde(rename = "match")]
    pub matches: DeviceMatch,
    pub until: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

/// What the device knows besides the setting.
#[derive(Debug, Clone, Default)]
pub struct Context<'a> {
    pub now: DateTime<Utc>,
    pub exceptions: &'a [Exception],
    /// The device was present when the setting first applied (`strict_input`).
    pub in_baseline: bool,
}

/// Why a device was decided the way it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// An approved request.
    Exception,
    /// An ID rule (see `rule`).
    Rule,
    /// Keyboards, mice and hubs are allowed (safety default).
    Input,
    /// A new input device under `strict_input`.
    StrictInput,
    /// `storage`.
    Storage,
    /// A class rule.
    Class,
    /// `default`.
    Default,
    #[serde(other)]
    Unknown,
}

/// The decision for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub state: DeviceState,
    /// Per interface, in the device's order: may a driver bind to it.
    pub interfaces: Vec<(u8, bool)>,
    /// Storage interfaces are allowed read-only.
    pub read_only: bool,
    pub rule: Option<String>,
    pub reason: Reason,
}

impl Decision {
    fn whole(
        device: &UsbDevice,
        allow: bool,
        read_only: bool,
        rule: Option<String>,
        reason: Reason,
    ) -> Decision {
        let ifs = device.effective_interfaces();
        let has_storage = ifs
            .iter()
            .any(|i| Category::of(i.class) == Category::Storage);
        let read_only = allow && read_only && has_storage;
        Decision {
            state: if !allow {
                DeviceState::Blocked
            } else if read_only {
                DeviceState::ReadOnly
            } else {
                DeviceState::Allowed
            },
            interfaces: ifs.iter().map(|i| (i.number, allow)).collect(),
            read_only,
            rule,
            reason,
        }
    }
}

/// The decision for `device` under `s` (contract §59.2). The mode is not looked at here: in
/// `monitor` the agent doesn't call this, in `audit` it reports a block as `would_block`.
///
/// Order: an unexpired exception allows the whole device; then the most specific unexpired ID
/// rule decides the whole device (an allow rule wins over a block rule of the same
/// specificity); otherwise each interface by its class: input and hubs are allowed (unless
/// `strict_input` and the device is new), storage by `storage`, the rest by its class rule or
/// `default`.
pub fn decide(s: &Setting, device: &UsbDevice, ctx: &Context) -> Decision {
    if ctx
        .exceptions
        .iter()
        .any(|e| e.until > ctx.now && e.matches.matches(device))
    {
        return Decision::whole(device, true, false, None, Reason::Exception);
    }
    let best = s
        .rules
        .iter()
        .filter(|r| r.action != RuleAction::Unknown)
        .filter(|r| r.until.map(|u| u > ctx.now).unwrap_or(true))
        .filter(|r| r.matches.matches(device))
        .max_by_key(|r| (r.matches.specificity(), r.action == RuleAction::Allow));
    if let Some(r) = best {
        let (allow, ro) = match r.action {
            RuleAction::Allow => (true, false),
            RuleAction::ReadOnly => (true, true),
            _ => (false, false),
        };
        return Decision::whole(device, allow, ro, Some(r.id.clone()), Reason::Rule);
    }

    let ifs = device.effective_interfaces();
    let mut out = Vec::with_capacity(ifs.len());
    let mut read_only = false;
    let mut reason = Reason::Default;
    let mut blocked_reason = None;
    for i in &ifs {
        let cat = Category::of(i.class);
        let (allow, why) = match cat {
            Category::Input | Category::Hub => {
                if s.strict_input && cat == Category::Input && !ctx.in_baseline {
                    (false, Reason::StrictInput)
                } else {
                    (true, Reason::Input)
                }
            }
            Category::Storage => match s.storage {
                StorageAccess::Block => (false, Reason::Storage),
                StorageAccess::ReadOnly => {
                    read_only = true;
                    (true, Reason::Storage)
                }
                _ => (true, Reason::Storage),
            },
            other => {
                let rule = match other {
                    Category::PhoneCamera => s.classes.phone_camera,
                    Category::Wireless => s.classes.wireless,
                    Category::Network => s.classes.network,
                    Category::Printer => s.classes.printer,
                    Category::Audio => s.classes.audio,
                    Category::Video => s.classes.video,
                    Category::SmartCard => s.classes.smart_card,
                    _ => s.classes.other,
                };
                match rule {
                    Some(a) => (a != Access::Block, Reason::Class),
                    None => (s.default != Access::Block, Reason::Default),
                }
            }
        };
        if !allow && blocked_reason.is_none() {
            blocked_reason = Some(why);
        }
        if allow && reason == Reason::Default {
            reason = why;
        }
        out.push((i.number, allow));
    }
    let allowed = out.iter().filter(|(_, a)| *a).count();
    let state = if allowed == 0 {
        DeviceState::Blocked
    } else if allowed < out.len() {
        DeviceState::Partial
    } else if read_only {
        DeviceState::ReadOnly
    } else {
        DeviceState::Allowed
    };
    Decision {
        state,
        interfaces: out,
        read_only,
        rule: None,
        reason: blocked_reason.unwrap_or(reason),
    }
}

// ---------------------------------------------------------------------------------------------
// Windows: static device installation restrictions
// ---------------------------------------------------------------------------------------------

/// What the Windows plugin writes under `...\DeviceInstall\Restrictions` regardless of which
/// devices turn up (contract §59.3). The agent adds instance IDs as devices arrive.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowsStatic {
    /// `DenyDeviceIDs`: `USB\Class_xx` compatible IDs of blocked categories and `USB\VID_x&PID_y`
    /// of product block rules.
    pub deny_device_ids: Vec<String>,
    pub retroactive: bool,
}

/// The `USB\VID_xxxx&PID_yyyy` hardware ID Windows gives a device.
pub fn windows_hardware_id(vendor: &str, product: &str) -> String {
    format!(
        "USB\\VID_{}&PID_{}",
        vendor.to_ascii_uppercase(),
        product.to_ascii_uppercase()
    )
}

/// The static part of the Windows plan. Errors are reasons to report the setting
/// `unsupported` (`layered` = Windows 10 2004 or later, with `AllowDenyLayered`).
pub fn windows_static(s: &Setting, layered: bool) -> Result<WindowsStatic, String> {
    if !s.mode.blocks() {
        return Ok(WindowsStatic::default());
    }
    let mut deny = Vec::new();
    let mut blocked_classes = Vec::new();
    if s.storage == StorageAccess::Block {
        blocked_classes.push(Category::Storage);
    }
    let cls = |c: Option<Access>| c.unwrap_or(s.default) == Access::Block;
    for (cat, rule) in [
        (Category::PhoneCamera, s.classes.phone_camera),
        (Category::Wireless, s.classes.wireless),
        (Category::Network, s.classes.network),
        (Category::Printer, s.classes.printer),
        (Category::Audio, s.classes.audio),
        (Category::Video, s.classes.video),
        (Category::SmartCard, s.classes.smart_card),
        (Category::Other, s.classes.other),
    ] {
        if cls(rule) {
            blocked_classes.push(cat);
        }
    }
    let allow_overrides = s
        .rules
        .iter()
        .any(|r| matches!(r.action, RuleAction::Allow | RuleAction::ReadOnly));
    if !layered && !blocked_classes.is_empty() && (allow_overrides || s.exceptions_allowed) {
        return Err(
            "allowing single devices of a blocked type needs Windows 10 version 2004 or later"
                .into(),
        );
    }
    if !layered
        && s.rules.iter().any(|r| {
            r.matches.serial.is_some()
                || (r.action == RuleAction::Block && r.matches.product_id.is_none())
        })
    {
        return Err(
            "rules by serial number or by vendor alone need Windows 10 version 2004 or later"
                .into(),
        );
    }
    for cat in blocked_classes {
        for c in cat.class_codes() {
            deny.push(format!("USB\\Class_{c:02X}"));
        }
    }
    for r in &s.rules {
        if r.action == RuleAction::Block && r.until.is_none() && r.matches.serial.is_none() {
            if let Some(p) = &r.matches.product_id {
                deny.push(windows_hardware_id(&r.matches.vendor_id, p));
            }
        }
    }
    deny.sort();
    deny.dedup();
    Ok(WindowsStatic {
        deny_device_ids: deny,
        retroactive: s.apply_to_connected,
    })
}

// ---------------------------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Connected,
    Disconnected,
    Blocked,
    WouldBlock,
    AllowedByException,
    #[serde(other)]
    Unknown,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Connected => "connected",
            EventKind::Disconnected => "disconnected",
            EventKind::Blocked => "blocked",
            EventKind::WouldBlock => "would_block",
            EventKind::AllowedByException => "allowed_by_exception",
            EventKind::Unknown => "unknown",
        }
    }
}

fn one() -> u32 {
    1
}

/// One event (`POST /device/v1/usb/events`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Made by the device; the server ignores a repeated id.
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub kind: EventKind,
    pub device: UsbDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    /// `device_install_policy`, `disk_read_only`, `usb_authorized`, `udev_read_only`, `ebpf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
    /// Repeats of the same device and kind within a minute.
    #[serde(default = "one")]
    pub count: u32,
}

/// A user's request to use a blocked device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRequest {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub device: UsbDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EventBatch {
    #[serde(default = "one")]
    pub v: u32,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<DeviceRequest>,
}

/// The server's answer: decisions on earlier requests (same shape as app control's).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EventAnswer {
    #[serde(default)]
    pub accepted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decisions: Vec<RequestDecision>,
}

/// `usb_control_allow` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AllowParams {
    #[serde(rename = "match")]
    pub matches: DeviceMatch,
    pub until: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

/// `usb_control_suspend` params (0 ends it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuspendParams {
    pub minutes: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap()
    }
    fn dev(v: &str, p: &str, serial: Option<&str>, classes: &[u8]) -> UsbDevice {
        UsbDevice {
            vendor_id: v.into(),
            product_id: p.into(),
            serial: serial.map(Into::into),
            interfaces: classes
                .iter()
                .enumerate()
                .map(|(n, c)| Interface {
                    number: n as u8,
                    class: *c,
                    subclass: 0,
                    protocol: 0,
                    authorized: None,
                })
                .collect(),
            ..Default::default()
        }
    }
    fn setting(v: serde_json::Value) -> Setting {
        serde_json::from_value(v).unwrap()
    }
    fn ctx() -> Context<'static> {
        Context {
            now: now(),
            exceptions: &[],
            in_baseline: false,
        }
    }

    #[test]
    fn empty_value_is_the_default() {
        assert_eq!(setting(json!({})), Setting::default());
        assert_eq!(setting(json!({"mode": "later"})).mode, Mode::Unknown);
        assert!(!Mode::Unknown.blocks() && !Mode::Unknown.decides());
    }

    #[test]
    fn keyboards_and_hubs_are_never_blocked_by_default_block() {
        let s = setting(json!({"mode": "enforce", "default": "block", "storage": "block"}));
        assert_eq!(
            decide(&s, &dev("046d", "c52b", None, &[3, 3]), &ctx()).state,
            DeviceState::Allowed
        );
        assert_eq!(
            decide(&s, &dev("05e3", "0610", None, &[9]), &ctx()).state,
            DeviceState::Allowed
        );
        let stick = decide(&s, &dev("0781", "5583", Some("A1"), &[8]), &ctx());
        assert_eq!(
            (stick.state, stick.reason),
            (DeviceState::Blocked, Reason::Storage)
        );
    }

    #[test]
    fn a_stick_that_is_also_a_keyboard_keeps_only_its_keyboard() {
        let s = setting(json!({"mode": "enforce", "storage": "block"}));
        let d = decide(&s, &dev("1234", "5678", None, &[8, 3]), &ctx());
        assert_eq!(d.state, DeviceState::Partial);
        assert_eq!(d.interfaces, vec![(0, false), (1, true)]);
    }

    #[test]
    fn strict_input_blocks_only_new_keyboards() {
        let s = setting(json!({"mode": "enforce", "strict_input": true}));
        let kb = dev("046d", "c52b", None, &[3]);
        assert_eq!(decide(&s, &kb, &ctx()).reason, Reason::StrictInput);
        let known = Context {
            in_baseline: true,
            ..ctx()
        };
        assert_eq!(decide(&s, &kb, &known).state, DeviceState::Allowed);
    }

    #[test]
    fn the_most_specific_rule_wins_and_allow_wins_a_tie() {
        let s = setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "sandisk", "action": "block", "match": {"vendor_id": "0781"}},
            {"id": "model", "action": "read_only", "match": {"vendor_id": "0781", "product_id": "5583"}},
            {"id": "one", "action": "allow", "match": {"vendor_id": "0781", "product_id": "5583", "serial": "A1"}},
            {"id": "tie", "action": "block", "match": {"vendor_id": "0781", "product_id": "5583", "serial": "A1"}}
        ]}));
        let d = decide(&s, &dev("0781", "5583", Some("A1"), &[8]), &ctx());
        assert_eq!(
            (d.state, d.rule.as_deref()),
            (DeviceState::Allowed, Some("one"))
        );
        let d = decide(&s, &dev("0781", "5583", Some("B2"), &[8]), &ctx());
        assert_eq!(
            (d.state, d.read_only, d.rule.as_deref()),
            (DeviceState::ReadOnly, true, Some("model"))
        );
        let d = decide(&s, &dev("0781", "0001", None, &[8]), &ctx());
        assert_eq!(
            (d.state, d.rule.as_deref()),
            (DeviceState::Blocked, Some("sandisk"))
        );
    }

    #[test]
    fn expired_rules_and_exceptions_count_no_more() {
        let s = setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "old", "action": "allow", "match": {"vendor_id": "0781"}, "until": "2026-12-01T00:00:00Z"}]}));
        let d = dev("0781", "5583", None, &[8]);
        assert_eq!(decide(&s, &d, &ctx()).state, DeviceState::Blocked);
        let ex = [Exception {
            matches: DeviceMatch {
                vendor_id: "0781".into(),
                product_id: Some("5583".into()),
                serial: None,
            },
            until: now() + chrono::Duration::hours(1),
            request_id: None,
        }];
        let c = Context {
            exceptions: &ex,
            ..ctx()
        };
        assert_eq!(decide(&s, &d, &c).reason, Reason::Exception);
        let late = Context {
            now: now() + chrono::Duration::hours(2),
            exceptions: &ex,
            in_baseline: false,
        };
        assert_eq!(decide(&s, &d, &late).state, DeviceState::Blocked);
    }

    #[test]
    fn class_rules_win_over_default() {
        let s = setting(
            json!({"mode": "enforce", "default": "block", "classes": {"printer": "allow"}}),
        );
        assert_eq!(
            decide(&s, &dev("03f0", "0001", None, &[7]), &ctx()).state,
            DeviceState::Allowed
        );
        assert_eq!(
            decide(&s, &dev("0bda", "8179", None, &[0xff]), &ctx()).reason,
            Reason::Default
        );
        assert_eq!(
            decide(&s, &dev("0bda", "8179", None, &[0xff]), &ctx()).state,
            DeviceState::Blocked
        );
    }

    #[test]
    fn checks() {
        let ok = setting(
            json!({"rules": [{"id": "a", "action": "allow", "match": {"vendor_id": "0781", "product_id": "5583", "serial": "A1"}}]}),
        );
        assert!(check(&ok, now()).is_ok());
        for bad in [
            json!({"rules": [{"id": "a", "action": "block", "match": {"vendor_id": "1D6B"}}]}),
            json!({"rules": [{"id": "a", "action": "allow", "match": {"vendor_id": "781"}}]}),
            json!({"rules": [{"id": "a", "action": "allow", "match": {"vendor_id": "0781", "serial": "x"}}]}),
            json!({"rules": [{"id": "a", "action": "allow", "match": {"vendor_id": "0781"}}, {"id": "a", "action": "allow", "match": {"vendor_id": "0782"}}]}),
            json!({"rules": [{"id": "a", "action": "allow", "match": {"vendor_id": "0781"}, "until": "2027-06-01T00:00:00Z"}]}),
        ] {
            assert!(check(&setting(bad.clone()), now()).is_err(), "{bad}");
        }
    }

    #[test]
    fn windows_static_plan() {
        let s = setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "b", "action": "block", "match": {"vendor_id": "12ab", "product_id": "00ff"}}]}));
        let p = windows_static(&s, true).unwrap();
        assert!(p.deny_device_ids.contains(&"USB\\Class_08".to_string()));
        assert!(p
            .deny_device_ids
            .contains(&"USB\\VID_12AB&PID_00FF".to_string()));
        assert!(!p
            .deny_device_ids
            .iter()
            .any(|i| i == "USB\\Class_03" || i == "USB\\Class_09"));
        assert!(p.retroactive);
        // Older Windows can't let single devices of a blocked type through.
        assert!(windows_static(&s, false).is_err());
        let monitor = setting(json!({"storage": "block"}));
        assert_eq!(
            windows_static(&monitor, false).unwrap(),
            WindowsStatic::default()
        );
        let other = Category::Other.class_codes();
        assert!(other.contains(&0xFF) && !other.contains(&0x03) && !other.contains(&0x08));
    }
}
