// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Answer types several handlers share. A handler answers with a type, never with free-form JSON,
//! so the OpenAPI document describes it (docs/design/rest-api-and-webhooks.md, "Spec").

use serde::Serialize;

/// A whole list, without paging.
#[derive(Serialize)]
pub struct Items<T> {
    pub items: Vec<T>,
}
