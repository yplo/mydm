// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Ask IT tile in the Windows administrator prompt (`desktop.temporary_admin@1` `uac_tile`,
//! docs/contracts/v1.md §18, PLAN.md "Temporary admin rights"): a credential provider that
//! Windows loads into `consent.exe` (SYSTEM, secure desktop) for the credentials prompt a
//! standard user sees.
//!
//! **Security-relevant** (owner's review). The tile holds no secret and no credential: it never
//! returns a serialized credential to Windows. It asks the agent over `agent_local@1`
//! (`admin_prompt`), which names the user and reads the program from Windows itself; once the
//! request is granted the agent starts the program, and the tile only closes the prompt with a
//! message. It shows only while the agent says the policy turns it on and the prompt names a
//! program; with no agent, an older agent or the setting off, the prompt is Windows' own.
//!
//! The agent registers the DLL (COM class [`CLSID`] and the credential UI entry) only while the
//! setting is on; the MSI only installs the file.

// rustc passes the COM entry points to the MSVC linker as plain exports; it asks for PRIVATE.
#![allow(linker_messages)]

pub mod factor_text;
pub mod signin_text;
pub mod text;

#[cfg(windows)]
mod factor_tile;
#[cfg(windows)]
mod picture;
#[cfg(windows)]
mod signin_tile;
#[cfg(windows)]
mod tile;
#[cfg(windows)]
mod unlock_tile;

/// The provider's COM class, the same as `mdm_agent::admin_access::PROVIDER_CLSID`.
pub const CLSID: &str = "E2CA05E5-9BF4-453E-BD0C-F9C536F14437";

/// The sign-in screen's work-account tile (`desktop.user_signin@1`), the same as
/// `mdm_agent::plugins::user_signin::PROVIDER_CLSID`.
pub const SIGNIN_CLSID: &str = "7B0C6F4E-3D1A-4F7E-9A52-6C1E8D2B9F30";

/// The kiosk's Admin unlock tile (`windows.kiosk@1` offline exit), the same as
/// `mdm_agent::plugins::kiosk::UNLOCK_PROVIDER_CLSID`.
pub const UNLOCK_CLSID: &str = "3E9D2A71-5C84-4B0F-8E16-A2D74C9B05E8";

/// The wrapper of Windows' password provider that asks for the second factor
/// (`desktop.signin_factor@1`), the same as `mdm_agent::plugins::signin_factor::PROVIDER_CLSID`.
pub const FACTOR_CLSID: &str = "5A1F3C2E-8B47-4D19-A6E0-3C9B2F71D846";

/// The filter that hides the unwrapped password provider while the wrapper is registered, the
/// same as `mdm_agent::plugins::signin_factor::FILTER_CLSID`.
pub const FACTOR_FILTER_CLSID: &str = "9D4E7B10-2C63-4A8F-B1D5-E07A6C3F2984";

#[cfg(windows)]
pub use tile::{DllCanUnloadNow, DllGetClassObject};
