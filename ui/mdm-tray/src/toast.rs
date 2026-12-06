// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows: app store installs as toast notifications with the built-in progress bar, updated in
//! place (PLAN.md, "Progress and notifications on devices"). The notification-area balloons can't
//! carry a bar, so these go through WinRT's `ToastNotificationManager` under the tray's own app ID
//! (registered for the user under `HKCU\Software\Classes\AppUserModelId`, which unpackaged apps
//! need for toasts to show "MyDM" as the sender). Each install is one toast (tag = app id, group
//! "store"): shown once with a silent alert, then only its data changes, and it is taken away
//! when the install ends, when the "installed" or "didn't install" balloon follows.

use crate::progress::Shown;
#[cfg(not(target_vendor = "win7"))]
use windows::core::{HSTRING, PCWSTR};
#[cfg(not(target_vendor = "win7"))]
use windows::Data::Xml::Dom::XmlDocument;
#[cfg(not(target_vendor = "win7"))]
use windows::UI::Notifications::{NotificationData, ToastNotification, ToastNotificationManager};

#[cfg(not(target_vendor = "win7"))]
const APP_ID: &str = "MyDM.Tray";
#[cfg(not(target_vendor = "win7"))]
const GROUP: &str = "store";

#[cfg(not(target_vendor = "win7"))]
fn h(s: &str) -> HSTRING {
    HSTRING::from(s)
}

#[cfg(not(target_vendor = "win7"))]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A size as Explorer writes it ("45.2 MB"), in the user's language and number format.
pub fn size(bytes: u64) -> String {
    use windows_sys::Win32::UI::Shell::{
        StrFormatByteSizeEx, SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
    };
    let mut buf = [0u16; 64];
    let hr = unsafe {
        StrFormatByteSizeEx(
            bytes,
            SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if hr < 0 {
        return mdm_ui_core::text::format_size(bytes);
    }
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

#[cfg(not(target_vendor = "win7"))]
/// Once per thread: WinRT needs COM, and the app ID needs its registry entry.
fn ready() -> bool {
    thread_local!(static READY: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) });
    READY.with(|r| {
        if let Some(v) = r.get() {
            return v;
        }
        let ok = unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(
                None,
                windows::Win32::System::Com::COINIT_MULTITHREADED,
            );
            register_app_id()
        };
        r.set(Some(ok));
        ok
    })
}

#[cfg(not(target_vendor = "win7"))]
/// `HKCU\Software\Classes\AppUserModelId\MyDM.Tray` with `DisplayName`: the name toasts show.
unsafe fn register_app_id() -> bool {
    use windows::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    let key = wide(&format!("Software\\Classes\\AppUserModelId\\{APP_ID}"));
    let name = wide("MyDM"); // product name
    let r = RegSetKeyValueW(
        HKEY_CURRENT_USER,
        PCWSTR(key.as_ptr()),
        PCWSTR(wide("DisplayName").as_ptr()),
        REG_SZ.0,
        Some(name.as_ptr().cast()),
        (name.len() * 2) as u32,
    );
    r.is_ok()
}

#[cfg(not(target_vendor = "win7"))]
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(not(target_vendor = "win7"))]
fn data(s: &Shown, seq: u32) -> windows::core::Result<NotificationData> {
    let d = NotificationData::new()?;
    let v = d.Values()?;
    v.Insert(&h("status"), &h(&s.line))?;
    match s.percent {
        Some(p) => {
            v.Insert(&h("value"), &h(&format!("{:.2}", f64::from(p) / 100.0)))?;
            v.Insert(&h("percent"), &h(&format!("{p} %")))?;
        }
        None => {
            v.Insert(&h("value"), &h("indeterminate"))?;
            v.Insert(&h("percent"), &h(""))?;
        }
    }
    d.SetSequenceNumber(seq)?;
    Ok(d)
}

/// Windows 7 to 8.1 build: no toasts (WinRT would import `combase.dll`, which Windows 7 lacks);
/// the "installed" and "didn't install" balloons still show.
#[cfg(target_vendor = "win7")]
pub fn update(_id: &str, _shown: Option<&Shown>, _seq: u32) {}

#[cfg(not(target_vendor = "win7"))]
/// Show or update the toast of one install (`None`: the install ended, take it away).
pub fn update(id: &str, shown: Option<&Shown>, seq: u32) {
    if !ready() {
        return;
    }
    if let Err(e) = try_update(id, shown, seq) {
        eprintln!("toast: {e}");
    }
}

#[cfg(not(target_vendor = "win7"))]
fn try_update(id: &str, shown: Option<&Shown>, seq: u32) -> windows::core::Result<()> {
    // Tags are at most 64 characters.
    let tag: String = id.chars().take(64).collect();
    let Some(s) = shown else {
        let _ = ToastNotificationManager::History()?.RemoveGroupedTagWithId(
            &h(&tag),
            &h(GROUP),
            &h(APP_ID),
        );
        return Ok(());
    };
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&h(APP_ID))?;
    // Already shown: only its data changes, without a new alert.
    if seq > 1 {
        if let Ok(r) = notifier.UpdateWithTagAndGroup(&data(s, seq)?, &h(&tag), &h(GROUP)) {
            if r == windows::UI::Notifications::NotificationUpdateResult::Succeeded {
                return Ok(());
            }
        }
    }
    let xml = format!(
        r#"<toast scenario="default"><visual><binding template="ToastGeneric"><text>{}</text><progress value="{{value}}" valueStringOverride="{{percent}}" status="{{status}}"/></binding></visual><audio silent="true"/></toast>"#,
        esc(&s.title)
    );
    let doc = XmlDocument::new()?;
    doc.LoadXml(&h(&xml))?;
    let t = ToastNotification::CreateToastNotification(&doc)?;
    t.SetTag(&h(&tag))?;
    t.SetGroup(&h(GROUP))?;
    t.SetData(&data(s, seq)?)?;
    t.SetExpiresOnReboot(true)?;
    notifier.Show(&t)
}
