// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-sync`: the person's own settings sync client (docs/design/user-settings-sync.md,
//! "Where the code runs"; contract docs/contracts/v1.md §36).
//!
//! It runs as the signed-in person, never as a service. It holds the sync password only while
//! it derives the key, keeps the opened key in memory (or remembered through the OS credential
//! store when the policy allows), encrypts and decrypts every item itself, merges, and reads and
//! writes the providers' local data. The agent service only relays ciphertext over
//! `agent_local@1` ([`transport`]); the server only stores it.
//!
//! - [`transport`]: the relayed calls, and an in-memory server for tests.
//! - [`store`]: the device's local state (bases for the three-way merge, cursor, pending
//!   conflicts, vault-backed provider values), all sealed under the data key.
//! - [`keystore`]: remembering the opened key on this device.
//! - [`engine`]: unlock or create the vault, one sync round, password change, reset.
//! - [`providers`]: what is synced, one module per provider.
//! - [`choices`]: the person's own choices of what syncs, within the policy.
//! - [`summary`]: names and counts for the tray's settings sync tab.

pub mod choices;
pub mod engine;
pub mod keystore;
pub mod providers;
pub mod store;
pub mod summary;
pub mod transport;

/// The platform name items use on this device.
pub fn platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}
