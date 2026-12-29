// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The list of what is sealed under the key-encryption key (`mdm_db::sealed`) against the
//! schema: a column that looks sealed must be listed, every listed column must exist, and every
//! entry's queries must run. Columns whose name says that they keep a secret or something back,
//! and every JSON column of a table of requests, are listed there too or in [`PLAIN`] after a look
//! at what goes into them: a waiting request can carry a sealed value under an ordinary name.
//! A sealed value in any other column with an ordinary name can't be seen here;
//! `mdm-device/tests/key_drill_flow.rs` looks through every table for the old key's name.

use mdm_db::sealed::{self, Form, Row, NOT_KEK, SEALED};
use sqlx::PgPool;
use std::collections::BTreeSet;

/// Columns that were looked at and hold nothing sealed.
const PLAIN: &[(&str, &str)] = &[
    ("admin_access_requests", "command"),
    ("admin_access_requests", "launches"),
    ("admin_users", "password_hash"),
    ("app_control_requests", "program"),
    // Names of the items a plan holds back.
    ("device_install_plans", "held"),
    ("end_users", "password_hash"),
    ("key_requests", "body"),
    ("key_requests", "state"),
    ("key_requests", "summary"),
    ("role_requests", "body"),
    ("role_requests", "state"),
    ("role_requests", "summary"),
    // Where a script seems to contain a secret, not the secret.
    ("script_versions", "secret_hints"),
    ("setting_change_requests", "summary"),
    ("setting_change_requests", "versions"),
    ("unenroll_requests", "options"),
    ("usb_requests", "usb_device"),
];

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn every_sealed_column_is_listed(pool: PgPool) {
    let looks_sealed: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.table_name::text, c.column_name::text
           FROM information_schema.columns c
           JOIN information_schema.tables t USING (table_schema, table_name)
          WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'
            AND c.data_type IN ('text', 'bytea', 'jsonb')
            AND (c.column_name ~
                 '(_enc$|sealed|wrapped|ciphertext|encrypted|kek|held|secret|private|password)'
                 OR (c.data_type = 'jsonb' AND c.table_name ~ 'request'))
          ORDER BY 1, 2",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(looks_sealed.len() > 10, "{looks_sealed:?}");
    let mut listed: BTreeSet<(&str, &str)> = NOT_KEK.iter().map(|(t, c, _)| (*t, *c)).collect();
    listed.extend(PLAIN);
    for s in SEALED {
        listed.insert((s.table, s.column));
        if let Form::Split { kid_column } | Form::Bytes { kid_column } = s.form {
            listed.insert((s.table, kid_column));
        }
    }
    let missing: Vec<_> = looks_sealed
        .iter()
        .filter(|(t, c)| !listed.contains(&(t.as_str(), c.as_str())))
        .collect();
    assert!(
        missing.is_empty(),
        "columns that may hold something sealed: add them to SEALED in mdm-db/src/sealed.rs \
         (sealed under MDM_KEK), to NOT_KEK (sealed to another key) or, if nothing sealed ever \
         goes into them, to PLAIN here: {missing:?}"
    );

    for (table, column) in listed {
        let there: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns
              WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(there, "{table}.{column} is listed but not in the schema");
    }
}

/// The queries are put together from the entries: run each against the real tables, and check
/// that the name of an item names one row.
#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn every_entry_makes_valid_queries(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    for s in SEALED {
        let counts = sealed::count(&mut conn, s).await;
        assert!(counts.is_ok(), "{}: {counts:?}", s.id);
        let found = sealed::batch(&mut conn, s, &["kek-1".into()], &["x".into()], 10).await;
        assert!(found.is_ok_and(|b| b.is_empty()), "{}", s.id);
        let id = uuid::Uuid::nil();
        let old = sealed::Item {
            key: match (s.form, s.row) {
                (Form::Members, _) | (_, Row::TenantAnd(_)) => format!("{id}/name"),
                _ => id.to_string(),
            },
            tenant_id: id,
            kid: "kek-1".into(),
            aad: String::new(),
            value: "kek-1$old".into(),
        };
        let done = sealed::replace(&mut conn, s, &old, "kek-2$new", "kek-2").await;
        assert!(matches!(done, Ok(false)), "{}: {done:?}", s.id);

        let key: Vec<String> = sqlx::query_scalar(
            "SELECT a.attname::text FROM pg_index i
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
              WHERE i.indrelid = $1::regclass AND i.indisprimary ORDER BY 1",
        )
        .bind(s.table)
        .fetch_all(&mut *conn)
        .await
        .unwrap();
        let mut want = match s.row {
            Row::Id(c) => vec![c],
            Row::TenantAnd(c) => vec!["tenant_id", c],
        };
        want.sort();
        assert_eq!(key, want, "{}: primary key", s.id);
    }
}
