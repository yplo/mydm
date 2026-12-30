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
    v.Insert(&h("title"), &h(&s.title))?;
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
    // Somebody waits for a check they started: its bar stays for as long as Windows lets it (25 s
    // instead of 5).
    let stay = if id == CHECK { "long" } else { "short" };
    // The title is data too: "Downloading Git" has to go once Git waits or is being installed.
    let xml = format!(
        r#"<toast scenario="default" duration="{stay}"><visual><binding template="ToastGeneric"><text>{{title}}</text><progress value="{{value}}" valueStringOverride="{{percent}}" status="{{status}}"/></binding></visual><audio silent="true"/></toast>"#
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

/// Tag of the check the person started from the menu.
#[cfg(not(target_vendor = "win7"))]
const CHECK: &str = "mydm-check";
/// Tag of its result.
#[cfg(not(target_vendor = "win7"))]
const CHECKED: &str = "mydm-checked";

/// Windows 7 to 8.1 build: no toasts; the caller shows a balloon, which replaces the one before.
#[cfg(target_vendor = "win7")]
pub fn check(_l: &mdm_ui_core::refresh::Look, _seq: u32) -> bool {
    false
}

#[cfg(not(target_vendor = "win7"))]
/// How the check goes that the person started from the menu: a moving bar while it runs, whose text
/// changes in place, then the result in a toast of its own. `seq` counts from 1 with each check. False
/// when no toast could be shown.
pub fn check(l: &mdm_ui_core::refresh::Look, seq: u32) -> bool {
    if !ready() {
        return false;
    }
    if l.busy() {
        if seq == 1 {
            // The result of the check before.
            let _ = try_update(CHECKED, None, 0);
        }
        let s = Shown {
            title: l.title.clone(),
            line: l.body().to_string(),
            percent: None,
        };
        return match try_update(CHECK, Some(&s), seq) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("toast: {e}");
                false
            }
        };
    }
    let xml = format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual><audio silent="true"/></toast>"#,
        esc(&l.title),
        esc(l.body())
    );
    // Windows now and then shows nothing at all when a toast takes the place of one that is on the
    // screen. So the bar goes first, and the result comes once it has slid away.
    let _ = try_update(CHECK, None, 0);
    std::thread::sleep(std::time::Duration::from_millis(700));
    let shown = (|| -> windows::core::Result<()> {
        let doc = XmlDocument::new()?;
        doc.LoadXml(&h(&xml))?;
        let t = ToastNotification::CreateToastNotification(&doc)?;
        t.SetTag(&h(CHECKED))?;
        t.SetGroup(&h(GROUP))?;
        ToastNotificationManager::CreateToastNotifierWithId(&h(APP_ID))?.Show(&t)
    })();
    if let Err(e) = &shown {
        eprintln!("toast: {e}");
    }
    shown.is_ok()
}

/// Group of the messages from IT (contract §60).
#[cfg(not(target_vendor = "win7"))]
const MESSAGES: &str = "messages";

/// Windows 7 to 8.1 build: no toasts; the caller shows a balloon instead.
#[cfg(target_vendor = "win7")]
pub fn message(_id: &str, _title: &str, _body: &str, _from: &str) -> bool {
    false
}

#[cfg(not(target_vendor = "win7"))]
/// A message from IT as a toast that stays on screen until the person dismisses it (scenario
/// `reminder` with the system's own Dismiss button, which needs no activation handler), `from` as
/// its attribution line. The same id again replaces it. False when no toast could be shown.
pub fn message(id: &str, title: &str, body: &str, from: &str) -> bool {
    if !ready() {
        return false;
    }
    match try_message(id, title, body, from) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("toast: {e}");
            false
        }
    }
}

#[cfg(not(target_vendor = "win7"))]
fn try_message(id: &str, title: &str, body: &str, from: &str) -> windows::core::Result<()> {
    let tag: String = id.chars().take(64).collect();
    let xml = format!(
        r#"<toast scenario="reminder"><visual><binding template="ToastGeneric"><text hint-maxLines="2">{}</text><text>{}</text><text placement="attribution">{}</text></binding></visual><actions><action activationType="system" arguments="dismiss" content=""/></actions></toast>"#,
        esc(title),
        esc(body),
        esc(from)
    );
    let doc = XmlDocument::new()?;
    doc.LoadXml(&h(&xml))?;
    let t = ToastNotification::CreateToastNotification(&doc)?;
    t.SetTag(&h(&tag))?;
    t.SetGroup(&h(MESSAGES))?;
    ToastNotificationManager::CreateToastNotifierWithId(&h(APP_ID))?.Show(&t)
}

/// Windows 7 to 8.1 build: no toasts; the caller shows its box.
#[cfg(target_vendor = "win7")]
pub fn note(_title: &str, _body: &str, _warning: bool) -> bool {
    false
}

#[cfg(not(target_vendor = "win7"))]
/// News from a MyDM program that has no notification icon (`--run-as-admin`): an ordinary toast
/// under the tray's app ID. False when no toast could be shown.
pub fn note(title: &str, body: &str, _warning: bool) -> bool {
    if !ready() {
        return false;
    }
    let xml = format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
        esc(title),
        esc(body)
    );
    let shown = (|| -> windows::core::Result<()> {
        let doc = XmlDocument::new()?;
        doc.LoadXml(&h(&xml))?;
        let t = ToastNotification::CreateToastNotification(&doc)?;
        ToastNotificationManager::CreateToastNotifierWithId(&h(APP_ID))?.Show(&t)
    })();
    match shown {
        Ok(()) => true,
        Err(e) => {
            eprintln!("toast: {e}");
            false
        }
    }
}

/// Group and tag of the question before updates and restarts (contract §56.6).
#[cfg(not(target_vendor = "win7"))]
const PROMPT: &str = "prompt";

/// Windows 7 to 8.1 build: no toasts; the caller shows its window.
#[cfg(target_vendor = "win7")]
pub fn prompt(
    _v: &mdm_ui_core::prompt::View,
    _answer: impl Fn(Option<String>) + Send + 'static,
) -> bool {
    false
}

/// Windows 7 to 8.1 build: no toast to take away.
#[cfg(target_vendor = "win7")]
pub fn prompt_gone() {}

#[cfg(not(target_vendor = "win7"))]
/// The question before updates and restarts, on screen until it is answered or closed: a button to
/// go ahead and, where it can be put off, a list of times with **Later**. `answer` gets `None` for
/// "go ahead" or the kind of the chosen time. Closing the toast is no answer. False when no toast
/// could be shown.
pub fn prompt(
    v: &mdm_ui_core::prompt::View,
    answer: impl Fn(Option<String>) + Send + 'static,
) -> bool {
    if !ready() {
        return false;
    }
    match try_prompt(v, answer) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("toast: {e}");
            false
        }
    }
}

#[cfg(not(target_vendor = "win7"))]
/// The buttons are named in the toast itself (`now`, `later`), never by what is asked, so the
/// answer goes to the question this toast was made for.
fn prompt_xml(v: &mdm_ui_core::prompt::View) -> String {
    let button = |label: &str, name: &str| {
        format!(
            r#"<action content="{}" arguments="{name}" activationType="background"/>"#,
            esc(label)
        )
    };
    let mut actions = String::new();
    if let Some((first, _)) = v.later.first() {
        let times: String = v
            .later
            .iter()
            .map(|(kind, l)| format!(r#"<selection id="{}" content="{}"/>"#, esc(kind), esc(l)))
            .collect();
        actions.push_str(&format!(
            r#"<input id="later" type="selection" defaultInput="{}">{times}</input>"#,
            esc(first)
        ));
    }
    if let Some(l) = &v.now {
        actions.push_str(&button(l, "now"));
    }
    if !v.later.is_empty() {
        actions.push_str(&button(&mdm_ui_core::i18n::tr("Later"), "later"));
    }
    if actions.is_empty() {
        actions.push_str(r#"<action activationType="system" arguments="dismiss" content=""/>"#);
    }
    format!(
        r#"<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual><actions>{actions}</actions></toast>"#,
        esc(&v.title),
        esc(&v.body)
    )
}

#[cfg(not(target_vendor = "win7"))]
fn try_prompt(
    v: &mdm_ui_core::prompt::View,
    answer: impl Fn(Option<String>) + Send + 'static,
) -> windows::core::Result<()> {
    use windows::core::{IInspectable, Interface};
    use windows::Foundation::{IReference, TypedEventHandler};
    use windows::UI::Notifications::ToastActivatedEventArgs;
    let doc = XmlDocument::new()?;
    doc.LoadXml(&h(&prompt_xml(v)))?;
    let t = ToastNotification::CreateToastNotification(&doc)?;
    t.SetTag(&h(PROMPT))?;
    t.SetGroup(&h(PROMPT))?;
    t.SetExpiresOnReboot(true)?;
    t.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(
        move |_, args| {
            let args: ToastActivatedEventArgs = args.ok()?.cast()?;
            match args.Arguments()?.to_string().as_str() {
                "now" => answer(None),
                "later" => {
                    let kind = args.UserInput()?.Lookup(&h("later"))?;
                    let kind: IReference<HSTRING> = kind.cast()?;
                    answer(Some(kind.Value()?.to_string()));
                }
                // A click beside the buttons is no answer.
                _ => {}
            }
            Ok(())
        },
    ))?;
    ToastNotificationManager::CreateToastNotifierWithId(&h(APP_ID))?.Show(&t)?;
    // Its answers reach this process only while the object lives.
    *SHOWN_PROMPT.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
    Ok(())
}

#[cfg(not(target_vendor = "win7"))]
static SHOWN_PROMPT: std::sync::Mutex<Option<ToastNotification>> = std::sync::Mutex::new(None);

#[cfg(not(target_vendor = "win7"))]
/// The question no longer waits: take its toast away.
pub fn prompt_gone() {
    let shown = SHOWN_PROMPT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if shown.is_some() && ready() {
        let _ = ToastNotificationManager::History()
            .and_then(|x| x.RemoveGroupedTagWithId(&h(PROMPT), &h(PROMPT), &h(APP_ID)));
    }
}

#[cfg(all(test, not(target_vendor = "win7")))]
mod tests {
    use super::*;
    use mdm_ui_core::prompt::View;

    #[test]
    fn the_question_has_its_answers_and_escapes_names() {
        let mut v = View {
            title: "Updates are ready".into(),
            body: "A & <B>".into(),
            now: Some("Install now".into()),
            later: vec![("one_hour".into(), "In 1 hour".into())],
            countdown: false,
        };
        let x = prompt_xml(&v);
        assert!(x.contains("A &amp; &lt;B&gt;"));
        assert!(x.contains(r#"defaultInput="one_hour""#));
        assert!(x.contains(r#"arguments="now""#) && x.contains(r#"arguments="later""#));
        v.now = None;
        v.later.clear();
        let x = prompt_xml(&v);
        assert!(x.contains(r#"arguments="dismiss""#) && !x.contains("<input"));
    }
}
