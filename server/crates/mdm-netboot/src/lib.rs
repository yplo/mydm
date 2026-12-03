// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-2.1-only
//! Network boot installs and recovery (PLAN.md, Network boot installs and recovery (PXE)):
//! the TFTP server that hands netboot.xyz loaders and the generated iPXE files to PXE clients,
//! a reader for files inside vendor ISOs, and the iPXE scripts and answer files the boot API
//! returns. Server-only: no database access here (that lives in `mdm-device`'s `/boot/v1`).

pub mod arch;
pub mod iso;
pub mod media;
pub mod render;
pub mod tftp;
pub mod udf;
