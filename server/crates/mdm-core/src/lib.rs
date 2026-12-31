// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Shared types for the MDM server and agents: platforms, device states,
//! secrets, inventory normalisation and diffing, and the device API contract.
//!
//! This crate must stay free of server-only dependencies (HTTP, database) so
//! the Rust agent can share it.

pub mod admin_access;
pub mod android_privacy;
pub mod api;
pub mod apk_pkg;
pub mod app_choices;
pub mod app_control;
pub mod app_elevation;
pub mod app_icon;
pub mod arch;
pub mod archive_app;
pub mod backoff;
pub mod canonical;
pub mod company_admin;
pub mod compliance;
pub mod contact_loss;
pub mod container_update;
pub mod containers;
pub mod device_address;
pub mod device_name;
pub mod device_setup;
pub mod device_sso;
pub mod directory_signin;
pub mod disk_encryption;
pub mod downloads;
pub mod driver_store;
pub mod drivers;
pub mod envelope;
pub mod erase;
pub mod evidence;
pub mod fido;
pub mod firmware;
pub mod fwupd;
pub mod games;
pub mod hardware;
pub mod helm_release;
pub mod icon_pack;
pub mod image_ref;
pub mod install;
pub mod install_plan;
pub mod install_prompts;
pub mod installed_name;
pub mod inventory;
pub mod k3s;
pub mod keys;
pub mod linux_pkg;
pub mod local;
pub mod location;
pub mod mapped_drives;
pub mod msi;
pub mod msix_app;
pub mod netcheck;
pub mod network_access;
pub mod network_boot;
pub mod otp;
pub mod pairing;
pub mod password_reset;
pub mod picture;
pub mod platform;
pub mod policy;
pub mod policy_stack;
pub mod ports;
pub mod pq;
pub mod provenance;
pub mod quiet;
pub mod ransomware;
pub mod readiness;
pub mod regpol;
pub mod release;
pub mod removal;
pub mod removal_tools;
pub mod runtimes;
pub mod scripts;
pub mod secrets;
pub mod security_tools;
pub mod serial_console;
pub mod server_access;
pub mod server_trust;
pub mod services;
pub mod shortcuts;
pub mod signed_time;
pub mod signin;
pub mod signin_factor;
pub mod storage;
pub mod store;
pub mod store_failure;
pub mod store_icons;
pub mod systemd_units;
pub mod uninstall;
pub mod unlock;
pub mod update_schedule;
pub mod updates;
pub mod usb_control;
pub mod user_signin;
pub mod user_sync;
pub mod vault;
pub mod versions;
pub mod virtualization;
pub mod web_apps;

pub use platform::{DeviceStatus, Platform};

/// The single tenant every install starts with (PLAN.md, Multi-tenancy).
pub const DEFAULT_TENANT_ID: uuid::Uuid = uuid::uuid!("00000000-0000-0000-0000-000000000001");
