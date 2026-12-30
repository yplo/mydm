// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! **Refresh** and **Sync now** in the older Windows windows (`store_native`, `info_win`): the
//! button is off while the agent checks, and a line of text says how it goes
//! (`mdm_ui_core::refresh`).

use mdm_ui_core::refresh::{self, Look};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetNextDlgTabItem, GetParent, KillTimer, SetTimer, SetWindowTextW, OBJID_CLIENT,
};

/// The timer that looks at the check, and the one that takes a good result away again.
pub const TIMER: usize = 91;
pub const TIMER_HIDE: usize = 92;
const EVENT_OBJECT_LIVEREGIONCHANGED: u32 = 0x8019;

#[link(name = "user32")]
extern "system" {
    fn NotifyWinEvent(event: u32, hwnd: HWND, object: i32, child: i32);
}

/// The button was pressed: start a check, or follow the one that runs.
pub unsafe fn start(h: HWND) -> Look {
    KillTimer(h, TIMER_HIDE);
    SetTimer(h, TIMER, 300, None);
    crate::info::check()
}

/// [`TIMER`] ticked: how the check stands. Once it is over the timer ends, and a good result goes
/// away after a while ([`TIMER_HIDE`]).
pub unsafe fn tick(h: HWND) -> Option<Look> {
    let l = refresh::current()?;
    if !l.busy() {
        KillTimer(h, TIMER);
        if !l.bad() {
            SetTimer(h, TIMER_HIDE, refresh::SHOWN.as_millis() as u32, None);
        }
    }
    Some(l)
}

/// The button with its label, off while the check runs.
pub unsafe fn button(b: HWND, label: &str, look: Option<&Look>) {
    let busy = look.is_some_and(Look::busy);
    let words = look.map(|l| l.button.as_str()).filter(|w| !w.is_empty());
    let w: Vec<u16> = words.unwrap_or(label).encode_utf16().chain([0]).collect();
    SetWindowTextW(b, w.as_ptr());
    // A window that is off keeps the keyboard and does nothing with it.
    if busy && GetFocus() == b {
        SetFocus(GetNextDlgTabItem(GetParent(b), b, 0));
    }
    EnableWindow(b, i32::from(!busy));
}

/// The text beside it changed: screen readers read it out.
pub unsafe fn announce(text: HWND) {
    NotifyWinEvent(EVENT_OBJECT_LIVEREGIONCHANGED, text, OBJID_CLIENT, 0);
}
