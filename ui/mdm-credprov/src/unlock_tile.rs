// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The "Admin unlock" tile on the Windows sign-in screen of a kiosk (`windows.kiosk@1`
//! `offline_exit_minutes`; `mdm_agent::kiosk_unlock`). A third COM class in `mdm-credprov.dll`,
//! loaded by LogonUI for the sign-in scenario only.
//!
//! **Security-relevant** (owner's review). The tile shows the device ID and a fresh challenge from
//! the agent and takes the 8-digit code IT reads back from the console (`unlock@1`), or a
//! break-glass code from the vault (contract §27.3). A list picks what the code is for: leaving
//! the kiosk, unenrolling, or either with a break-glass code, as the agent offers them
//! (`offline_actions`, `breakglass_actions`; an older agent offers only leaving the kiosk). It
//! never signs anyone in and never returns a credential to Windows: a right code only makes the
//! agent pause the kiosk (an administrator then signs in the usual way) or unenroll the device.
//! The agent checks the code, spends the challenge either way and locks the prompt after wrong
//! codes. The tile also shows on a device that isn't a kiosk when the policy allows an offline
//! unenroll.

#![allow(non_snake_case)]

use crate::signin_text as text;
use mdm_core::user_signin::{LocalOp, LocalRequest, LocalResponse, LocalResult, LOCAL_VERSIONS};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, MutexGuard};
use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, NTSTATUS,
};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::{CoTaskMemAlloc, IClassFactory, IClassFactory_Impl};
use windows::Win32::UI::Shell::*;
use windows_core::{implement, IUnknown, Interface, Ref, Result, BOOL, GUID, PCWSTR, PWSTR};

const F_TITLE: u32 = 0;
const F_INFO: u32 = 1;
const F_CHOICE: u32 = 2;
const F_CODE: u32 = 3;
const F_SUBMIT: u32 = 4;
const F_STATUS: u32 = 5;
const FIELDS: u32 = 6;

/// One entry of the list: an action, by challenge code or by break-glass code.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Choice {
    action: String,
    breakglass: bool,
}

/// The list from what the agent offers: challenge codes first, then break-glass codes.
fn choices(offered: &[String], breakglass: &[String]) -> Vec<Choice> {
    let offered: Vec<String> = if offered.is_empty() {
        vec!["exit_kiosk".into()]
    } else {
        offered.to_vec()
    };
    offered
        .iter()
        .map(|a| Choice {
            action: a.clone(),
            breakglass: false,
        })
        .chain(breakglass.iter().map(|a| Choice {
            action: a.clone(),
            breakglass: true,
        }))
        .collect()
}

pub fn clsid() -> GUID {
    // Same as crate::UNLOCK_CLSID (checked by a test).
    GUID::from_u128(0x3e9d2a71_5c84_4b0f_8e16_a2d74c9b05e8)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn co_str(s: &str) -> Result<PWSTR> {
    let w: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
    let p = unsafe { CoTaskMemAlloc(w.len() * 2) } as *mut u16;
    if p.is_null() {
        return Err(E_OUTOFMEMORY.into());
    }
    unsafe { std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len()) };
    Ok(PWSTR(p))
}

fn ask(
    op: LocalOp,
    challenge: Option<String>,
    code: Option<String>,
    action: Option<String>,
) -> Option<LocalResponse> {
    let mut line = serde_json::to_string(&LocalRequest {
        v: LOCAL_VERSIONS[0],
        op,
        username: String::new(),
        password: String::new(),
        new_password: None,
        challenge,
        code,
        action,
        surface: None,
        pin: None,
        request_id: None,
    })
    .ok()?;
    line.push('\n');
    text::ask(&line)
}

#[derive(Default)]
struct Shared {
    /// The agent offers offline exit (a kiosk with it on).
    shown: bool,
    device_id: String,
    challenge: String,
    code: String,
    status: String,
    choices: Vec<Choice>,
    selected: usize,
}

impl Shared {
    fn refresh(&mut self) {
        // Ask as for leaving the kiosk; a device that only allows unenroll answers for that.
        let mut r = ask(LocalOp::UnlockChallenge, None, None, None);
        if r.as_ref()
            .is_some_and(|r| r.result == LocalResult::NotEnabled)
        {
            r = ask(
                LocalOp::UnlockChallenge,
                None,
                None,
                Some("unenroll".into()),
            );
        }
        match r {
            Some(r) if r.result == LocalResult::Challenge => {
                self.shown = true;
                self.device_id = r.device_id.unwrap_or_default();
                self.challenge = r.challenge.unwrap_or_default();
                let list = choices(&r.offline_actions, &r.breakglass_actions);
                let keep = self.choices.get(self.selected).cloned();
                self.selected = keep
                    .and_then(|k| list.iter().position(|c| *c == k))
                    .unwrap_or(0);
                self.choices = list;
            }
            Some(r) if r.result == LocalResult::Locked => {
                self.shown = true;
                self.challenge.clear();
                self.status = text::locked_codes(r.retry_after_secs.unwrap_or(60));
            }
            _ => self.shown = false,
        }
    }
    fn info(&self) -> String {
        if self.challenge.is_empty() {
            return String::new();
        }
        let (a, b) = self.challenge.split_at(4.min(self.challenge.len()));
        text::challenge_info(&self.device_id, &format!("{a} {b}"))
    }
    fn choice(&self) -> Choice {
        self.choices.get(self.selected).cloned().unwrap_or(Choice {
            action: "exit_kiosk".into(),
            breakglass: false,
        })
    }
}

#[implement(ICredentialProvider)]
struct Provider {
    shared: Arc<Mutex<Shared>>,
    tile: Mutex<Option<ICredentialProviderCredential>>,
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _: u32) -> Result<()> {
        if cpus != CPUS_LOGON {
            return Err(E_NOTIMPL.into());
        }
        lock(&self.shared).refresh();
        Ok(())
    }
    fn SetSerialization(
        &self,
        _: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn Advise(&self, _: Ref<'_, ICredentialProviderEvents>, _: usize) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        Ok(FIELDS)
    }
    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        let (ty, label) = match i {
            F_TITLE => (CPFT_LARGE_TEXT, text::unlock_title()),
            F_INFO => (CPFT_SMALL_TEXT, String::new()),
            F_CHOICE => (CPFT_COMBOBOX, text::unlock_choice_label()),
            F_CODE => (CPFT_EDIT_TEXT, text::code_label()),
            F_SUBMIT => (CPFT_SUBMIT_BUTTON, String::new()),
            F_STATUS => (CPFT_SMALL_TEXT, String::new()),
            _ => return Err(E_INVALIDARG.into()),
        };
        let d =
            unsafe { CoTaskMemAlloc(std::mem::size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>()) }
                as *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR;
        if d.is_null() {
            return Err(E_OUTOFMEMORY.into());
        }
        unsafe {
            d.write(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                dwFieldID: i,
                cpft: ty,
                pszLabel: co_str(&label)?,
                guidFieldType: GUID::zeroed(),
            })
        };
        Ok(d)
    }
    fn GetCredentialCount(
        &self,
        count: *mut u32,
        default: *mut u32,
        auto: *mut BOOL,
    ) -> Result<()> {
        if count.is_null() || default.is_null() || auto.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *count = u32::from(lock(&self.shared).shown);
            // Never the default tile: it is for IT.
            *default = CREDENTIAL_PROVIDER_NO_DEFAULT;
            *auto = BOOL(0);
        }
        Ok(())
    }
    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        if i != 0 || !lock(&self.shared).shown {
            return Err(E_INVALIDARG.into());
        }
        let mut t = lock(&self.tile);
        if t.is_none() {
            *t = Some(
                Tile {
                    shared: self.shared.clone(),
                }
                .into(),
            );
        }
        t.clone().ok_or_else(|| E_INVALIDARG.into())
    }
}

#[implement(ICredentialProviderCredential)]
struct Tile {
    shared: Arc<Mutex<Shared>>,
}

impl ICredentialProviderCredential_Impl for Tile_Impl {
    fn Advise(&self, _: Ref<'_, ICredentialProviderCredentialEvents>) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    fn SetSelected(&self) -> Result<BOOL> {
        Ok(BOOL(0))
    }
    fn SetDeselected(&self) -> Result<()> {
        Ok(())
    }
    fn GetFieldState(
        &self,
        id: u32,
        state: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        interactive: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        if state.is_null() || interactive.is_null() {
            return Err(E_POINTER.into());
        }
        let (s, i) = match id {
            F_TITLE => (CPFS_DISPLAY_IN_BOTH, CPFIS_NONE),
            F_CODE => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED),
            F_INFO | F_CHOICE | F_SUBMIT | F_STATUS => (CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE),
            _ => return Err(E_INVALIDARG.into()),
        };
        unsafe {
            *state = s;
            *interactive = i;
        }
        Ok(())
    }
    fn GetStringValue(&self, id: u32) -> Result<PWSTR> {
        let s = lock(&self.shared);
        let v = match id {
            F_TITLE => text::unlock_title(),
            F_INFO => s.info(),
            F_CODE => s.code.clone(),
            F_STATUS => s.status.clone(),
            F_SUBMIT | F_CHOICE => String::new(),
            _ => return Err(E_INVALIDARG.into()),
        };
        co_str(&v)
    }
    fn GetBitmapValue(&self, _: u32) -> Result<HBITMAP> {
        Err(E_NOTIMPL.into())
    }
    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetSubmitButtonValue(&self, id: u32) -> Result<u32> {
        if id != F_SUBMIT {
            return Err(E_INVALIDARG.into());
        }
        Ok(F_CODE)
    }
    fn GetComboBoxValueCount(&self, id: u32, items: *mut u32, selected: *mut u32) -> Result<()> {
        if id != F_CHOICE {
            return Err(E_INVALIDARG.into());
        }
        if items.is_null() || selected.is_null() {
            return Err(E_POINTER.into());
        }
        let s = lock(&self.shared);
        unsafe {
            *items = s.choices.len().max(1) as u32;
            *selected = s.selected as u32;
        }
        Ok(())
    }
    fn GetComboBoxValueAt(&self, id: u32, item: u32) -> Result<PWSTR> {
        if id != F_CHOICE {
            return Err(E_INVALIDARG.into());
        }
        let s = lock(&self.shared);
        let c = s.choices.get(item as usize).cloned().unwrap_or(Choice {
            action: "exit_kiosk".into(),
            breakglass: false,
        });
        co_str(&text::unlock_choice(&c.action, c.breakglass))
    }
    fn SetStringValue(&self, id: u32, psz: &PCWSTR) -> Result<()> {
        if id != F_CODE {
            return Err(E_INVALIDARG.into());
        }
        let v = if psz.is_null() {
            String::new()
        } else {
            unsafe { psz.to_string() }.unwrap_or_default()
        };
        let mut s = lock(&self.shared);
        s.code = if s.choice().breakglass {
            // Break-glass codes: 20 letters and digits, groups of five (the agent normalises).
            v.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == ' ')
                .take(40)
                .collect()
        } else {
            v.chars().filter(|c| c.is_ascii_digit()).take(8).collect()
        };
        Ok(())
    }
    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn SetComboBoxSelectedValue(&self, id: u32, item: u32) -> Result<()> {
        let mut s = lock(&self.shared);
        if id != F_CHOICE || item as usize >= s.choices.len() {
            return Err(E_INVALIDARG.into());
        }
        s.selected = item as usize;
        s.code.clear();
        Ok(())
    }
    fn CommandLinkClicked(&self, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetSerialization(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        _serialization: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if response.is_null() || status.is_null() || icon.is_null() {
            return Err(E_POINTER.into());
        }
        let (challenge, code, choice) = {
            let s = lock(&self.shared);
            (s.challenge.clone(), s.code.clone(), s.choice())
        };
        let answer = if choice.breakglass {
            (mdm_core::unlock::breakglass_normalise(&code).is_some()).then(|| {
                ask(
                    LocalOp::Breakglass,
                    None,
                    Some(code),
                    Some(choice.action.clone()),
                )
            })
        } else {
            (!challenge.is_empty() && code.len() == 8).then(|| {
                ask(
                    LocalOp::Unlock,
                    Some(challenge),
                    Some(code),
                    Some(choice.action.clone()),
                )
            })
        };
        let (msg, ic) = match answer {
            None if choice.breakglass => (text::enter_breakglass(), CPSI_ERROR),
            None => (text::enter_code(), CPSI_ERROR),
            Some(Some(r)) if r.result == LocalResult::Unlocked => {
                if choice.action == "unenroll" {
                    (text::unenrolling(), CPSI_SUCCESS)
                } else {
                    (text::paused(r.suspended_until), CPSI_SUCCESS)
                }
            }
            Some(Some(r)) if r.result == LocalResult::Locked => (
                text::locked_codes(r.retry_after_secs.unwrap_or(60)),
                CPSI_ERROR,
            ),
            Some(Some(_)) if choice.breakglass => (text::wrong_breakglass(), CPSI_ERROR),
            Some(Some(_)) => (text::wrong_code(), CPSI_ERROR),
            Some(None) => (text::agent_missing(), CPSI_ERROR),
        };
        {
            let mut s = lock(&self.shared);
            s.code.clear();
            // Every attempt spends the challenge: show a new one.
            s.refresh();
            s.status = msg.clone();
        }
        unsafe {
            // Never a credential: the agent pauses the kiosk or unenrolls; people sign in as usual.
            *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            *status = co_str(&msg)?;
            *icon = ic;
        }
        Ok(())
    }
    fn ReportResult(
        &self,
        _: NTSTATUS,
        _: NTSTATUS,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        unsafe {
            if !status.is_null() {
                *status = PWSTR::null();
            }
            if !icon.is_null() {
                *icon = CPSI_NONE;
            }
        }
        Ok(())
    }
}

#[implement(IClassFactory)]
pub struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        riid: *const GUID,
        out: *mut *mut c_void,
    ) -> Result<()> {
        if out.is_null() || riid.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe { *out = std::ptr::null_mut() };
        if outer.ok().is_ok() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let p: ICredentialProvider = Provider {
            shared: Arc::new(Mutex::new(Shared::default())),
            tile: Mutex::new(None),
        }
        .into();
        unsafe { p.query(riid, out).ok() }
    }
    fn LockServer(&self, _: BOOL) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_follow_the_agent() {
        // An older agent sends no lists: leaving the kiosk only.
        assert_eq!(
            choices(&[], &[]),
            vec![Choice {
                action: "exit_kiosk".into(),
                breakglass: false
            }]
        );
        let c = choices(
            &["exit_kiosk".into(), "unenroll".into()],
            &["unenroll".into()],
        );
        assert_eq!(c.len(), 3);
        assert!(c[2].breakglass && c[2].action == "unenroll");
    }

    #[test]
    fn clsid_matches() {
        assert_eq!(
            format!("{:?}", super::clsid()).to_uppercase(),
            crate::UNLOCK_CLSID.to_uppercase()
        );
    }
}
