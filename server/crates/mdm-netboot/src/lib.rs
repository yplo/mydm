// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network boot installs and recovery (PLAN.md, Network boot installs and recovery (PXE)):
//! the TFTP server that hands netboot.xyz loaders and the generated iPXE files to PXE clients,
//! the proxyDHCP server that tells them where it is,
//! a reader for files inside vendor ISOs, and the iPXE scripts and answer files the boot API
//! returns. Server-only: no database access here (that lives in `mdm-device`'s `/boot/v1`).

pub mod arch;
pub mod debian;
pub mod iso;
pub mod media;
pub mod proxydhcp;
pub mod render;
pub mod tftp;
pub mod udf;
