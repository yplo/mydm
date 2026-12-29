// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows shortcuts (`.lnk`) for web apps (docs/contracts/v1.md §28.4) and
//! `windows.shortcuts@1` (§74): the Shell's own `IShellLinkW`, with the AppUserModelID, where
//! there is one, set through its property store so the app's window can group under its own
//! taskbar icon. Runs on a thread of its own so COM is set up and torn down there, whatever the
//! caller's thread did.

use crate::sys::Shortcut;
use std::io;
use windows::core::{Interface, HSTRING};
use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

pub fn write(s: &Shortcut) -> io::Result<()> {
    if let Some(dir) = s.path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let s = s.clone();
    std::thread::spawn(move || write_here(&s))
        .join()
        .map_err(|_| io::Error::other("the shortcut thread stopped"))?
}

fn write_here(s: &Shortcut) -> io::Result<()> {
    // SAFETY: COM is initialised on this thread only and torn down below.
    let init = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let r = (|| -> windows::core::Result<()> {
        // SAFETY: plain COM calls on objects this function owns.
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(s.target.as_str()))?;
            link.SetArguments(&HSTRING::from(s.arguments.as_str()))?;
            if !s.icon.as_os_str().is_empty() {
                link.SetIconLocation(&HSTRING::from(s.icon.as_os_str()), i32::from(s.icon_index))?;
            }
            if !s.working_dir.is_empty() {
                link.SetWorkingDirectory(&HSTRING::from(s.working_dir.as_str()))?;
            }
            if !s.description.is_empty() {
                let d: String = s.description.chars().take(259).collect();
                link.SetDescription(&HSTRING::from(d))?;
            }
            if !s.app_user_model_id.is_empty() {
                let store: IPropertyStore = link.cast()?;
                store.SetValue(
                    &PKEY_AppUserModel_ID,
                    &PROPVARIANT::from(s.app_user_model_id.as_str()),
                )?;
                store.Commit()?;
            }
            let file: IPersistFile = link.cast()?;
            file.Save(&HSTRING::from(s.path.as_os_str()), true)?;
        }
        Ok(())
    })();
    if init.is_ok() {
        // SAFETY: pairs the successful CoInitializeEx above.
        unsafe { CoUninitialize() };
    }
    r.map_err(|e| io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes a real shortcut into a temp folder (`cargo test -p mdm-agent shortcut -- --ignored`
    /// on Windows); the file must be a Shell Link (header 0x4C, LinkCLSID 00021401-…).
    #[test]
    #[ignore]
    fn writes_a_real_shortcut() {
        let dir = std::env::temp_dir().join(format!("mdm-lnk-{}", std::process::id()));
        let s = Shortcut {
            path: dir.join("Test app.lnk"),
            target: r"C:\Windows\System32\notepad.exe".into(),
            arguments: "\"--app=https://example.com/a b\" --class=x".into(),
            icon: r"C:\Windows\System32\shell32.dll".into(),
            app_user_model_id: "MyDM.WebApp.test".into(),
            description: "A test".into(),
            ..Default::default()
        };
        write(&s).unwrap();
        let b = std::fs::read(&s.path).unwrap();
        assert_eq!(&b[..4], &[0x4c, 0, 0, 0]);
        assert_eq!(&b[4..8], &[0x01, 0x14, 0x02, 0x00]);
        let needle: Vec<u8> = "MyDM.WebApp.test"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(
            b.windows(needle.len()).any(|w| w == needle.as_slice()),
            "the AppUserModelID is in the property store"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
