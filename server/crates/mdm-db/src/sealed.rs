// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Every place in the database that holds something sealed under the key-encryption key
//! (`MDM_KEK`), as one list ([`SEALED`]), with the queries that count it by key and move it to a
//! new key (docs/design/key-inventory-and-rotation.md, "What is sealed under the KEK"). The
//! engine that opens and seals is `mdm_api::kek_rewrap`; this module never sees a key.
//!
//! **Anything new that is sealed under the KEK gets one entry here.** `tests/sealed_columns.rs`
//! fails for a column that looks sealed and is in neither [`SEALED`] nor [`NOT_KEK`].
//!
//! Security-relevant: a wrong associated data expression makes an item unopenable for the engine
//! (it is then counted and left alone), and an entry left out would make the console say that an
//! old key can go while something still needs it.

use sqlx::{FromRow, PgConnection};
use uuid::Uuid;

/// How a sealed value is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// `kid$<base64url>` in a text column (`Kek::seal`).
    Text,
    /// The same text in a `bytea` column, with its key ID once more in a column of its own.
    Bytes { kid_column: &'static str },
    /// Only `<base64url>`, its key ID in a column of its own (`Kek::wrap`).
    Split { kid_column: &'static str },
    /// `{"<name>": {"sealed": "kid$<base64url>"}, …}` in a `jsonb` column: one item per name.
    Members,
    /// The same text as one `member` of a `jsonb` column that nothing may change: a request's
    /// digest covers it. Counted, so its key isn't given up while the request waits, never moved.
    Waiting { member: &'static str },
}

/// What names a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    /// A `uuid` primary key.
    Id(&'static str),
    /// The primary key `(tenant_id, <text column>)`.
    TenantAnd(&'static str),
}

/// One column with values sealed under the KEK. `aad` and `filter` are SQL over the table as
/// `t` (and, for [`Form::Members`], the member as `e.key`).
#[derive(Debug)]
pub struct Sealed {
    /// Name in the API, the audit log and the server log. Never renamed.
    pub id: &'static str,
    pub table: &'static str,
    pub column: &'static str,
    pub form: Form,
    pub row: Row,
    /// The associated data the value was sealed with.
    pub aad: &'static str,
    /// Which rows hold a sealed value, where the column alone doesn't tell.
    pub filter: Option<&'static str>,
}

/// Everything stored that is sealed under the KEK.
pub const SEALED: &[Sealed] = &[
    // Online policy and command keys, their ML-DSA partners, and vault keys
    // (`mdm_signer::material_aad`).
    Sealed {
        id: "signing_keys",
        table: "signing_key_material",
        column: "wrapped",
        form: Form::Split {
            kid_column: "kek_kid",
        },
        row: Row::TenantAnd("kid"),
        aad: "'signing_key:' || t.tenant_id::text || ':' || t.kid",
        filter: None,
    },
    // Keys of the intermediate CAs (`mdm_api::pki`); the RSA chain uses the same form.
    Sealed {
        id: "certificate_authorities",
        table: "cert_authorities",
        column: "key_wrapped",
        form: Form::Split {
            kid_column: "key_kek_kid",
        },
        row: Row::Id("id"),
        aad: "'ca_key:' || t.tenant_id::text || ':' || t.role",
        filter: None,
    },
    // Code-signing and time-stamping certificates (`codesign::key_aad`).
    Sealed {
        id: "code_signing",
        table: "signing_certs",
        column: "key_wrapped",
        form: Form::Split {
            kid_column: "key_kek_kid",
        },
        row: Row::Id("id"),
        aad: "'signing_cert:' || t.tenant_id::text || ':' || t.id::text",
        filter: None,
    },
    // Keys of single sign-on (`sso_oidc`), SAML (`saml_sp`) and the client keys at the
    // identity provider (`oidc_client`): the purpose starts the
    // associated data. A new purpose keeps that form.
    Sealed {
        id: "sign_on_keys",
        table: "secret_keys",
        column: "wrapped_key",
        form: Form::Bytes {
            kid_column: "wrapped_by_kid",
        },
        row: Row::Id("id"),
        aad: "t.purpose || ':' || t.tenant_id::text || ':' || t.kid",
        filter: None,
    },
    // Secret settings (`settings::secret_aad`).
    Sealed {
        id: "settings",
        table: "server_settings",
        column: "secret_sealed",
        form: Form::Text,
        row: Row::TenantAnd("key"),
        aad: "'server_setting:' || t.tenant_id::text || ':' || t.key",
        filter: None,
    },
    // Secret settings in a change that waits (or waited) for a second Owner.
    Sealed {
        id: "setting_requests",
        table: "setting_change_requests",
        column: "changes",
        form: Form::Members,
        row: Row::Id("id"),
        aad: "'server_setting:' || t.tenant_id::text || ':' || e.key",
        filter: None,
    },
    // Client secret at the organization's identity provider (`mdm_api::oidc`).
    Sealed {
        id: "identity_provider",
        table: "identity_providers",
        column: "client_secret_enc",
        form: Form::Text,
        row: Row::Id("tenant_id"),
        aad: "'oidc_client_secret:' || t.tenant_id::text",
        filter: None,
    },
    // The client secret in a single sign-on change that waits for a second Owner
    // (`mdm_api::role_approval`). It is deleted when the request closes; approved, it becomes
    // `identity_provider` and moves from there.
    Sealed {
        id: "role_requests",
        table: "role_requests",
        column: "held",
        form: Form::Waiting {
            member: "client_secret_enc",
        },
        row: Row::Id("id"),
        aad: "'oidc_client_secret:' || t.tenant_id::text",
        filter: None,
    },
    // Second factors of console accounts, bound to the account (`mdm_api::accounts`).
    Sealed {
        id: "console_factors",
        table: "user_factors",
        column: "secret_enc",
        form: Form::Text,
        row: Row::Id("id"),
        aad: "'user_factor:' || t.user_id::text",
        filter: None,
    },
    // Offline secrets of devices (unlock codes), the current and the one before.
    Sealed {
        id: "offline_secrets",
        table: "devices",
        column: "offline_secret_enc",
        form: Form::Text,
        row: Row::Id("id"),
        aad: "'offline_secret:' || t.id::text",
        filter: None,
    },
    Sealed {
        id: "previous_offline_secrets",
        table: "devices",
        column: "offline_secret_prev_enc",
        form: Form::Text,
        row: Row::Id("id"),
        aad: "'offline_secret:' || t.id::text",
        filter: None,
    },
    // Second factors at the devices' sign-in, and seeds of imported hardware tokens.
    Sealed {
        id: "signin_factors",
        table: "signin_factors",
        column: "secret_sealed",
        form: Form::Text,
        row: Row::Id("id"),
        aad: "'signin_factor:' || t.id::text",
        filter: None,
    },
    Sealed {
        id: "signin_tokens",
        table: "signin_tokens",
        column: "secret_sealed",
        form: Form::Text,
        row: Row::Id("id"),
        aad: "'signin_token:' || t.id::text",
        filter: None,
    },
    // Output of script runs (`scripts::output_aad`); plain where `sealed` is false.
    Sealed {
        id: "script_output",
        table: "script_run_output",
        column: "stdout",
        form: Form::Text,
        row: Row::Id("run_id"),
        aad: "'script-output:' || t.run_id::text",
        filter: Some("t.sealed"),
    },
    Sealed {
        id: "script_errors",
        table: "script_run_output",
        column: "stderr",
        form: Form::Text,
        row: Row::Id("run_id"),
        aad: "'script-output:' || t.run_id::text",
        filter: Some("t.sealed"),
    },
    // Recognises keys from the environment that have no name (`mdm_api::environment_keys`).
    Sealed {
        id: "environment_keys",
        table: "environment_keys",
        column: "mark",
        form: Form::Text,
        row: Row::Id("id"),
        aad: "'environment_key:' || t.tenant_id::text || ':' || t.kind",
        filter: None,
    },
];

/// Columns that look sealed but don't depend on the KEK: `(table, column, what it is sealed to)`.
pub const NOT_KEK: &[(&str, &str, &str)] = &[
    ("app_feeds", "credential_enc", "feed-credential key"),
    ("app_feeds", "credential_prev_enc", "feed-credential key"),
    ("staging_secrets", "sealed", "feed-credential key"),
    ("credential_versions", "sealed", "tenant's vault key"),
    (
        "user_sync_items",
        "ciphertext",
        "the person's sync password; the server can't open it",
    ),
];

impl Sealed {
    fn source(&self) -> String {
        match self.form {
            Form::Members => format!(
                "{} t CROSS JOIN LATERAL jsonb_each(t.{}) e(key, value)",
                self.table, self.column
            ),
            _ => format!("{} t", self.table),
        }
    }

    /// The stored value as text.
    fn value(&self) -> String {
        match self.form {
            Form::Text | Form::Split { .. } => format!("t.{}", self.column),
            Form::Bytes { .. } => format!("encode(t.{}, 'escape')", self.column),
            Form::Members => "(e.value ->> 'sealed')".into(),
            Form::Waiting { member } => format!("(t.{} ->> '{member}')", self.column),
        }
    }

    /// The key ID of a value. Where the text has none, `''`: the value itself never gets out.
    fn kid(&self) -> String {
        match self.form {
            Form::Split { kid_column } => format!("coalesce(t.{kid_column}, '')"),
            _ => {
                let v = self.value();
                format!("CASE WHEN strpos({v}, '$') > 0 THEN split_part({v}, '$', 1) ELSE '' END")
            }
        }
    }

    fn holds(&self) -> String {
        format!(
            "{} IS NOT NULL AND ({})",
            self.value(),
            self.filter.unwrap_or("true")
        )
    }

    /// The item's name within its entry: the row's key, and the member for [`Form::Members`].
    fn key(&self) -> String {
        let row = match self.row {
            Row::Id(c) => format!("t.{c}::text"),
            Row::TenantAnd(c) => format!("t.tenant_id::text || '/' || t.{c}"),
        };
        match self.form {
            Form::Members => format!("{row} || '/' || e.key"),
            _ => row,
        }
    }

    /// The row of the item named `$1`. A `uuid` is 36 characters, then `/`.
    fn find(&self) -> String {
        match self.row {
            Row::Id(c) => format!("t.{c} = left($1, 36)::uuid"),
            Row::TenantAnd(c) => {
                format!("t.tenant_id = left($1, 36)::uuid AND t.{c} = substr($1, 38)")
            }
        }
    }
}

/// How many items of one entry are under one key.
#[derive(Debug, Clone, FromRow)]
pub struct Count {
    /// Empty when the stored value names no key.
    pub kid: String,
    pub tenant_id: Uuid,
    pub items: i64,
}

/// Items of `s` per key and tenant. Inside a request's tenant scope only that tenant's.
pub async fn count(conn: &mut PgConnection, s: &Sealed) -> sqlx::Result<Vec<Count>> {
    sqlx::query_as(&format!(
        "SELECT x.kid, x.tenant_id, count(*) AS items
           FROM (SELECT {} AS kid, t.tenant_id FROM {} WHERE {}) x
          GROUP BY 1, 2 ORDER BY 1, 2",
        s.kid(),
        s.source(),
        s.holds()
    ))
    .fetch_all(conn)
    .await
}

/// One sealed value to move.
#[derive(FromRow)]
pub struct Item {
    /// Names the item for [`replace`]; no secret.
    pub key: String,
    pub tenant_id: Uuid,
    pub kid: String,
    pub aad: String,
    /// As stored: `kid$…`, or without the key ID for [`Form::Split`].
    pub value: String,
}

/// The next items under one of `kids`, without those named in `skip`, locked until the
/// transaction ends. A row another transaction holds is left out: the next round takes it.
/// Nothing for [`Form::Waiting`], which never moves.
pub async fn batch(
    conn: &mut PgConnection,
    s: &Sealed,
    kids: &[String],
    skip: &[String],
    limit: i64,
) -> sqlx::Result<Vec<Item>> {
    if matches!(s.form, Form::Waiting { .. }) {
        return Ok(vec![]);
    }
    let key = s.key();
    sqlx::query_as(&format!(
        "SELECT {key} AS key, t.tenant_id, {kid} AS kid, {aad} AS aad, {value} AS value
           FROM {from}
          WHERE {holds} AND {kid} = ANY($1) AND ({key}) <> ALL($2)
          LIMIT $3
            FOR NO KEY UPDATE OF t SKIP LOCKED",
        kid = s.kid(),
        aad = s.aad,
        value = s.value(),
        from = s.source(),
        holds = s.holds(),
    ))
    .bind(kids)
    .bind(skip)
    .bind(limit)
    .fetch_all(conn)
    .await
}

/// Store `new` (made by the key `kid`) in place of the value read as `old`; false when it isn't
/// that value any more, and then nothing is changed.
pub async fn replace(
    conn: &mut PgConnection,
    s: &Sealed,
    old: &Item,
    new: &str,
    kid: &str,
) -> sqlx::Result<bool> {
    let c = s.column;
    // $1 the item, $2 the new value, $3 its key ID, $4 the old value, $5 the old key ID.
    let (set, unchanged) = match s.form {
        Form::Text => (format!("{c} = $2"), format!("t.{c} = $4")),
        Form::Split { kid_column } => (
            format!("{c} = $2, {kid_column} = $3"),
            format!("t.{c} = $4 AND t.{kid_column} = $5"),
        ),
        Form::Bytes { kid_column } => (
            format!("{c} = convert_to($2, 'UTF8'), {kid_column} = $3"),
            format!("encode(t.{c}, 'escape') = $4"),
        ),
        Form::Members => (
            format!("{c} = jsonb_set(t.{c}, ARRAY[substr($1, 38), 'sealed'], to_jsonb($2::text))"),
            format!("t.{c} #>> ARRAY[substr($1, 38), 'sealed'] = $4"),
        ),
        Form::Waiting { .. } => return Ok(false),
    };
    let r = sqlx::query(&format!(
        "UPDATE {} t SET {set} WHERE {} AND {unchanged}",
        s.table,
        s.find()
    ))
    .bind(&old.key)
    .bind(new)
    .bind(kid)
    .bind(&old.value)
    .bind(&old.kid)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_distinct() {
        for (i, a) in SEALED.iter().enumerate() {
            for b in &SEALED[i + 1..] {
                assert_ne!(a.id, b.id);
                assert_ne!((a.table, a.column), (b.table, b.column));
            }
            assert!(!NOT_KEK
                .iter()
                .any(|(t, c, _)| (*t, *c) == (a.table, a.column)));
        }
    }
}
