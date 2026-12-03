// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared types for the MDM server and agents: platforms, device states,
//! secrets, inventory normalisation and diffing, and the device API contract.
//!
//! This crate must stay free of server-only dependencies (HTTP, database) so
//! the Rust agent can share it.

pub mod admin_access;
pub mod api;
pub mod app_control;
pub mod arch;
pub mod canonical;
pub mod compliance;
pub mod containers;
pub mod disk_encryption;
pub mod drivers;
pub mod envelope;
pub mod install;
pub mod inventory;
pub mod keys;
pub mod local;
pub mod platform;
pub mod policy;
pub mod release;
pub mod secrets;
pub mod security_tools;
pub mod store;
pub mod unlock;
pub mod updates;
pub mod user_signin;
pub mod vault;
pub mod versions;
pub mod web_apps;

pub use platform::{DeviceStatus, Platform};

/// The single tenant every install starts with (PLAN.md, Multi-tenancy).
pub const DEFAULT_TENANT_ID: uuid::Uuid = uuid::uuid!("00000000-0000-0000-0000-000000000001");
