// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-kde`: the MyDM App Store and the MyDM window for KDE Plasma, with Qt 6 and Kirigami.
//! It runs as the person, holds no secret and asks the agent for everything over its local socket.
//!
//! `mydm-kde --store [--search <text>]` opens the store, `mydm-kde --info [tab]` the MyDM window.
//! The windows are QML (`qml/`); a small C++ file starts Qt and carries JSON between the two
//! (`cpp/window.cpp`), and [`api`] answers it. Ends with 3 when Kirigami is not there.

mod api;

use mdm_linux_common::Open;
use mdm_ui_core::i18n::tr;
use std::ffi::{c_char, c_int, CString};

extern "C" {
    fn mydm_resources();
    fn mydm_run(
        id: *const c_char,
        launcher: *const c_char,
        title: *const c_char,
        page: *const c_char,
        start: *const c_char,
        version: *const c_char,
    ) -> c_int;
}

/// Text for C; one with a NUL inside becomes empty.
fn c(text: &str) -> CString {
    CString::new(text).unwrap_or_default()
}

/// One question from the window, as JSON; the answer is freed with [`mydm_free`].
///
/// # Safety
/// `json` points to `len` readable bytes.
#[no_mangle]
unsafe extern "C" fn mydm_call(json: *const c_char, len: usize) -> *mut c_char {
    // SAFETY: the caller's promise above.
    let bytes = unsafe { std::slice::from_raw_parts(json.cast::<u8>(), len) };
    // A panic must not cross into C++.
    let answer = std::panic::catch_unwind(|| api::answer(bytes)).unwrap_or_default();
    c(&answer).into_raw()
}

/// # Safety
/// `answer` comes from [`mydm_call`] and is freed once.
#[no_mangle]
unsafe extern "C" fn mydm_free(answer: *mut c_char) {
    // SAFETY: the caller's promise above.
    drop(unsafe { CString::from_raw(answer) });
}

fn main() {
    let Some(what) = Open::from_args("mydm-kde") else {
        return;
    };
    let (title, page, start) = match &what {
        Open::Info(tab) => ("MyDM".into(), "Info.qml", tab),
        Open::Store(search) => (tr("App Store"), "Store.qml", search),
    };
    let (id, title, page, start) = (c(what.app_id()), c(&title), c(page), c(start));
    let launcher = c(what.launcher());
    let version = c(mdm_ui_core::about::VERSION);
    // SAFETY: the strings outlive the call, which returns when the window is closed.
    let code = unsafe {
        mydm_resources();
        mydm_run(
            id.as_ptr(),
            launcher.as_ptr(),
            title.as_ptr(),
            page.as_ptr(),
            start.as_ptr(),
            version.as_ptr(),
        )
    };
    std::process::exit(code);
}
