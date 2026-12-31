// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! MyDM agent for Windows and Linux (README phase 5; PLAN.md, "Agent core").
//!
//! One binary: `mdm-agent enroll` (called by the hash-checked `/mdm/install.*` scripts), `run`
//! (the service), `sync` (one round now) and `status`. It shares the wire contract, signature
//! checks and the policy merge with the server through `mdm-core`, so a desktop verifies and
//! merges byte-for-byte like the server and the Android agent.
//!
//! Interim (replaced later in phase 5): the device key is a file readable only by the service
//! account (TPM next); Windows lock disconnects the
//! console session.

/// The repository's NOTICE (copyright, LGPL-3.0-only, the GPL-3.0 section 7(b) attribution
/// terms), built into the binary so every copy carries it; printed by `mydm-agent notices`.
pub const NOTICE: &str = include_str!("../../../NOTICE");

pub mod account_picture;
pub mod admin_access;
pub mod aero;
pub mod agent;
pub mod app_control;
pub mod app_elevation;
pub mod app_files;
pub mod app_icons;
pub mod app_origin;
pub mod appstore;
pub mod archive;
pub mod bitlocker;
pub mod cert;
pub mod clock;
pub mod compliance;
pub mod compliance_profile;
pub mod contact_loss;
pub mod containers;
pub mod content;
pub mod cpu;
pub mod credentials;
pub mod desktop_app;
pub mod device_setup;
pub mod device_sso;
pub mod discovery;
pub mod disk_encryption;
pub mod driver_store;
pub mod drivers;
pub mod drivers_unix;
pub mod ebpf;
pub mod elevate;
pub mod erase;
pub mod fido_hid;
pub mod fwupd;
pub mod games;
pub mod host_name;
pub mod image;
pub mod install_plan;
pub mod install_prompts;
pub mod install_trace;
pub mod inventory;
pub mod kept;
pub mod kiosk_unlock;
pub mod local;
pub mod names;
pub mod net;
pub mod netcheck;
pub mod network;
pub mod network_boot;
pub mod overwrite;
pub mod password_reset;
pub mod pe;
pub mod plugins;
pub mod pnp_nodes;
pub mod ports;
pub mod progress;
pub mod protection;
pub mod provenance;
pub mod public_files;
pub mod push;
pub mod ransomware;
pub mod removal;
pub mod round_status;
pub mod runtimes;
pub mod schedule;
pub mod script_exec;
pub mod scripts;
pub mod security_tools;
pub mod selfremove;
pub mod server_trust;
pub mod service;
#[cfg(windows)]
pub mod shortcut;
pub mod signin;
pub mod signin_broker;
pub mod signin_factors;
pub mod state;
pub mod storage;
pub mod store_details;
pub mod store_history;
pub mod store_launcher;
pub mod store_restart;
pub mod store_updates;
pub mod sync;
pub mod sys;
pub mod tray_start;
pub mod tray_watch;
pub mod uninstall_guard;
pub mod update;
pub mod usb_control;
pub mod user_messages;
pub mod usersync;
pub mod virtualization;
#[cfg(windows)]
pub mod winaccounts;
#[cfg(windows)]
pub mod winsvc;
pub mod winver;
pub mod work_account;
