// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The server's side of exchanging bundles with a paired remote staging machine
//! (docs/design/network-edge-and-staging-sites.md, "Remote staging: design (phase 2)"), shared by
//! `mdm-api` (an admin carries the bundles) and `mdm-device` (`/staging/v1`: the machine syncs by
//! itself), so a bundle is made and checked by the same code whichever way it travels:
//! [`make_work`], [`import_results`] and the fixed-size upload parts ([`start_upload`],
//! [`put_part`], [`complete_upload`], [`discard_upload`]).

use chrono::{Duration, Utc};
use mdm_db::{audit, staging_bundles as bundles, staging_machines as db};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Digest;
use sqlx::PgPool;
use uuid::Uuid;

/// Who is exchanging, and with what: the tenant's database, settings and content store.
#[derive(Clone)]
pub struct Exchange {
    pub pool: PgPool,
    pub tenant_id: Uuid,
    pub content: Option<mdm_content::ContentStore>,
    pub settings: mdm_db::settings::Cache,
    /// Who the audit log names: the admin, or `staging:<id>` for a machine syncing by itself.
    pub actor: String,
}

impl Exchange {
    fn store(&self) -> ApiResult<&mdm_content::ContentStore> {
        self.content
            .as_ref()
            .ok_or_else(|| ApiError::Unavailable("MDM_CONTENT_DIR is not set".into()))
    }

    async fn values(&self) -> ApiResult<std::sync::Arc<mdm_db::settings::Values>> {
        Ok(self.settings.get(&self.pool, self.tenant_id).await?)
    }
}

/// A work bundle as made: its number, the tar file and the tag of what it carries.
pub struct Work {
    pub number: u64,
    pub tar: Vec<u8>,
    /// Hash of its rows: the same tag means the same content under another number.
    pub etag: String,
}

/// Table of a work bundle with every published key manifest (signed envelopes), so the machine
/// follows key and trust-root rotations; each is checked against the root it trusts, never
/// because it came in a bundle. A machine that doesn't know the table ignores it.
pub const KEY_MANIFESTS: &str = "key_manifests";
/// Table of a results bundle announcing the machine's next bundle key (`kid`, `public_key` in
/// hex), signed with the key in use; the first bundle signed with the new key switches to it.
pub const BUNDLE_KEYS: &str = "bundle_keys";

fn content_err(e: mdm_content::ContentError) -> ApiError {
    match e {
        mdm_content::ContentError::Io(e) => ApiError::Internal(e.into()),
        e => ApiError::BadRequest(e.to_string()),
    }
}

fn signer_err(e: mdm_signer::SignerError) -> ApiError {
    use mdm_signer::SignerError as S;
    match e {
        S::Db(e) => ApiError::Db(e),
        S::NoActiveKey(_) | S::NotInManifest(_) => ApiError::Conflict(e.to_string()),
        S::Manifest(_) | S::ManifestRule(_) => ApiError::BadRequest(e.to_string()),
        other => ApiError::Internal(anyhow::anyhow!(other)),
    }
}

/// `POST /api/v1/staging-machines/{id}/work`: a new work bundle for the machine (step c of the
/// design): its inputs ([`mdm_db::staging_bundles::WORK`]) with driver lookups refreshed from the
/// fleet first (hardware IDs only), numbered after the last one, acknowledging the last results
/// imported, and signed with the command key. `have`: the tag of the work the machine holds;
/// nothing is made (`None`) while there is nothing new.
pub async fn make_work(
    st: &Exchange,
    signer: &mdm_signer::Signer,
    id: Uuid,
    have: Option<&str>,
) -> ApiResult<Option<Work>> {
    bundles::refresh_driver_lookups(&st.pool, st.tenant_id).await?;
    bundles::refresh_firmware_lookups(&st.pool, st.tenant_id).await?;
    let actor = st.actor.clone();
    let mut tx = st.pool.begin().await?;
    let (number, acknowledged) = bundles::next_work_number(&mut tx, st.tenant_id, id)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("the staging machine isn't paired (or was revoked)".into())
        })?;
    let mut tables = bundles::work_rows(&mut tx, st.tenant_id).await?;
    let manifests = mdm_db::keys::manifests_after(&st.pool, st.tenant_id, 0).await?;
    tables.insert(
        KEY_MANIFESTS.into(),
        manifests.into_iter().map(|m| m.body).collect(),
    );
    let etag = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&tables).map_err(|e| ApiError::Internal(e.into()))?,
    ));
    if have == Some(etag.as_str()) {
        return Ok(None); // rolled back: the number isn't used up
    }
    let created = Utc::now();
    let manifest = mdm_bundle::Manifest {
        format: mdm_bundle::FORMAT,
        kind: mdm_bundle::Kind::Work,
        tenant: st.tenant_id.to_string(),
        staging_id: id.to_string(),
        number: number as u64,
        acknowledged: acknowledged as u64,
        created: created.to_rfc3339(),
        tables,
        files: vec![],
        sender_version: Some(mdm_http::SERVER_VERSION.into()),
    };
    let bytes = mdm_bundle::manifest_bytes(&manifest).map_err(bundle_err)?;
    let (kid, sig) = signer
        .sign_bundle(st.tenant_id, &mdm_bundle::signing_input(&bytes))
        .await
        .map_err(signer_err)?;
    let tar = mdm_bundle::write_signed(Vec::new(), &manifest, &bytes, &kid, &sig, |_| {
        std::path::PathBuf::new()
    })
    .map_err(bundle_err)?;
    let rows: serde_json::Map<String, Value> = manifest
        .tables
        .iter()
        .map(|(t, r)| (t.clone(), json!(r.len())))
        .collect();
    let summary = json!({ "rows": rows, "bytes": tar.len() });
    let sha = hex::encode(sha2::Sha256::digest(&bytes));
    bundles::record(
        &mut tx,
        st.tenant_id,
        id,
        "work",
        number,
        acknowledged,
        created,
        &sha,
        &summary,
        &kid,
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "staging_machine.work_export",
        &format!("staging:{id}"),
        json!({ "number": number, "acknowledged": acknowledged, "kid": kid, "manifest_sha256": sha, "summary": summary }),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(Work {
        number: number as u64,
        tar,
        etag,
    }))
}

/// The upload limit, from the settings.
async fn max_upload(st: &Exchange) -> ApiResult<u64> {
    Ok(st.values().await?.int("content.max_upload_mb") as u64 * 1024 * 1024)
}

/// The largest results bundle as a whole (`staging.bundle_max_gb`).
async fn max_bundle(st: &Exchange) -> ApiResult<u64> {
    Ok(st.values().await?.int("staging.bundle_max_gb") as u64 * (1 << 30))
}

/// The last results number imported from the machine; 404 when there is no such machine, 409 when
/// it isn't paired.
async fn last_results(st: &Exchange, id: Uuid) -> ApiResult<i64> {
    mdm_db::staging_machines::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut conn = st.pool.acquire().await?;
    bundles::lock_results_number(&mut conn, st.tenant_id, id)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("the staging machine isn't paired (or was revoked)".into())
        })
}

/// `POST /api/v1/staging-machines/{id}/results`: take in a results bundle from the machine (the
/// tar file as the body, in one request; large bundles go in parts through `…/results/uploads`).
/// It must be signed by one of the machine's valid bundle keys, numbered after the last one
/// imported, and every file must match; then the files go into the content store and the rows
/// are taken in one transaction ([`mdm_db::staging_bundles::import_results`]).
pub async fn import_results(st: &Exchange, id: Uuid, body: axum::body::Body) -> ApiResult<Value> {
    let store = st.store()?.clone();
    let max = max_upload(st).await?;
    last_results(st, id).await?;
    // The archive goes through the content store (streamed, size-limited) and is removed again.
    let tarball = store
        .put_stream(body.into_data_stream(), max_bundle(st).await?, None)
        .await
        .map_err(content_err)?;
    let path = store
        .path(&tarball.sha256)
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("stored bundle has no path")))?;
    let result = import_file(st, &store, id, vec![path], None, max).await;
    let _ = store.remove(&tarball.sha256).await;
    result
}

/// Check the results bundle made of `parts` (one file, or an upload's parts read in place, in
/// order) and take it in, shared by the one-request and the multipart import. With `whole`, the
/// bundle's bytes must also hash to it. `max`: the largest file inside.
async fn import_file(
    st: &Exchange,
    store: &mdm_content::ContentStore,
    id: Uuid,
    parts: Vec<std::path::PathBuf>,
    whole: Option<String>,
    max: u64,
) -> ApiResult<Value> {
    let keys = db::bundle_keys(&st.pool, st.tenant_id, id).await?;
    let last = last_results(st, id).await?;
    let dir = store.tmp_path().map_err(|e| ApiError::Internal(e.into()))?;
    let (tenant, staging) = (st.tenant_id.to_string(), id.to_string());
    let read_dir = dir.clone();
    let checked = tokio::task::spawn_blocking(move || -> Result<mdm_bundle::Checked, ApiError> {
        let chain =
            mdm_bundle::parts::Chain::new(parts).map_err(|e| ApiError::Internal(e.into()))?;
        let mut r = Hashing {
            inner: std::io::BufReader::with_capacity(1 << 20, chain),
            h: sha2::Sha256::new(),
        };
        let c = mdm_bundle::read(
            &mut r,
            &mdm_bundle::Expect {
                kind: mdm_bundle::Kind::Results,
                tenant: &tenant,
                staging_id: &staging,
                last_number: last as u64,
                keys: &keys,
            },
            &read_dir,
        )
        .map_err(bundle_err)?;
        if let Some(w) = whole {
            // The tar reader stops at its end marker: hash the rest too.
            std::io::copy(&mut r, &mut std::io::sink())
                .map_err(|e| ApiError::Internal(e.into()))?;
            if hex::encode(r.h.finalize()) != w {
                return Err(ApiError::BadRequest(
                    "the bundle doesn't match its `sha256`; the upload was discarded".into(),
                ));
            }
        }
        Ok(c)
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    let checked = match checked {
        Ok(c) => c,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return Err(e);
        }
    };
    let result = take_results(st, store, id, checked, max).await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
}

/// A reader that hashes what passes through it.
struct Hashing<R> {
    inner: R,
    h: sha2::Sha256,
}

impl<R: std::io::Read> std::io::Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.h.update(&buf[..n]);
        Ok(n)
    }
}

/// Where an upload's parts wait: the content store's temporary folder, one folder per upload.
pub fn parts_dir(store: &mdm_content::ContentStore, upload: Uuid) -> std::path::PathBuf {
    store
        .root()
        .join("tmp")
        .join(format!("staging-upload-{upload}"))
}

#[derive(Deserialize)]
pub struct NewUpload {
    pub size: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    /// Bytes per part (1 MiB to 4 GiB); default: the setting `staging.bundle_part_mb`.
    #[serde(default)]
    pub part_size: Option<u64>,
}

/// `POST /api/v1/staging-machines/{id}/results/uploads`: start sending a results bundle in parts.
/// The answer fixes the part size (setting `staging.bundle_part_mb`) and the number of parts;
/// every part but the last is exactly that size.
pub async fn start_upload(st: &Exchange, id: Uuid, body: NewUpload) -> ApiResult<bundles::Upload> {
    st.store()?;
    last_results(st, id).await?;
    let max = max_bundle(st).await?;
    if body.size == 0 || body.size > max {
        return Err(ApiError::BadRequest(format!(
            "`size` must be between 1 and {max} bytes (setting `staging.bundle_max_gb`)"
        )));
    }
    if let Some(p) = body.part_size {
        if !(1 << 20..=mdm_bundle::parts::MAX_PART).contains(&p) {
            return Err(ApiError::BadRequest(
                "`part_size` must be between 1 MiB and 4 GiB".into(),
            ));
        }
    }
    if let Some(h) = &body.sha256 {
        if !mdm_content::is_sha256(h) {
            return Err(ApiError::BadRequest(
                "`sha256` must be 64 lower-case hex digits".into(),
            ));
        }
    }
    let filename = body.filename.as_deref().map(|f| {
        f.chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    });
    let v = st.values().await?;
    let part_size = body
        .part_size
        .unwrap_or(v.int("staging.bundle_part_mb") as u64 * 1024 * 1024)
        .min(mdm_bundle::parts::MAX_PART);
    let parts = mdm_bundle::parts::count(body.size, part_size);
    let expires = Utc::now() + Duration::hours(v.int("staging.upload_keep_hours").max(1));
    let actor = st.actor.clone();
    let mut tx = st.pool.begin().await?;
    let up = bundles::create_upload(
        &mut tx,
        st.tenant_id,
        id,
        body.size as i64,
        body.sha256.as_deref(),
        filename.as_deref(),
        part_size as i64,
        parts as i32,
        &actor,
        expires,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "staging_machine.results_upload_start",
        &format!("staging:{id}"),
        json!({ "upload": up.id, "size": body.size, "part_size": part_size, "parts": parts }),
    )
    .await?;
    tx.commit().await?;
    Ok(up)
}

/// `PUT /api/v1/staging-machines/{id}/results/uploads/{upload}/parts/{n}`: part `n` (from 0),
/// exactly the part size (the last: the rest). With `Mdm-Part-Sha256` the part's hash is checked
/// too. Sending a part again replaces it.
pub async fn put_part(
    st: &Exchange,
    (id, upload, n): (Uuid, Uuid, u64),
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> ApiResult<()> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let store = st.store()?.clone();
    let up = bundles::upload(&st.pool, st.tenant_id, id, upload)
        .await?
        .ok_or(ApiError::NotFound)?;
    let want = mdm_bundle::parts::len(up.size as u64, up.part_size as u64, n).ok_or_else(|| {
        ApiError::BadRequest(format!("this upload has parts 0 to {}", up.parts - 1))
    })?;
    let expect_sha = match headers.get("mdm-part-sha256") {
        Some(h) => {
            let h = h.to_str().unwrap_or_default().to_ascii_lowercase();
            if !mdm_content::is_sha256(&h) {
                return Err(ApiError::BadRequest(
                    "`Mdm-Part-Sha256` must be a SHA-256 in hex".into(),
                ));
            }
            Some(h)
        }
        None => None,
    };
    let dir = parts_dir(&store, upload);
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let tmp = dir.join(format!("{n}.part"));
    let mut f = tokio::fs::File::create(&tmp)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut h = sha2::Sha256::new();
    let mut got = 0u64;
    let mut stream = body.into_data_stream();
    let fail = |tmp: std::path::PathBuf, e: ApiError| async move {
        let _ = tokio::fs::remove_file(tmp).await;
        Err(e)
    };
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                return fail(
                    tmp,
                    ApiError::BadRequest(format!("the part broke off: {e}")),
                )
                .await
            }
        };
        got += chunk.len() as u64;
        if got > want {
            return fail(
                tmp,
                ApiError::BadRequest(format!("part {n} must be {want} bytes")),
            )
            .await;
        }
        h.update(&chunk);
        if let Err(e) = f.write_all(&chunk).await {
            return fail(tmp, ApiError::Internal(e.into())).await;
        }
    }
    if got != want {
        return fail(
            tmp,
            ApiError::BadRequest(format!("part {n} must be {want} bytes, not {got}")),
        )
        .await;
    }
    if let Some(e) = expect_sha {
        if hex::encode(h.finalize()) != e {
            return fail(
                tmp,
                ApiError::BadRequest(format!("part {n} doesn't match its `Mdm-Part-Sha256`")),
            )
            .await;
        }
    }
    f.sync_all()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    drop(f);
    tokio::fs::rename(&tmp, dir.join(n.to_string()))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    bundles::mark_part(&st.pool, st.tenant_id, upload, n as i32).await?;
    Ok(())
}

/// `POST /api/v1/staging-machines/{id}/results/uploads/{upload}/complete`: join the parts (all
/// must be there), check the whole against `sha256` when it was given, and take the bundle in as
/// `POST …/results` does. The upload is gone afterwards whether the bundle was taken or refused;
/// a missing part answers 409 and keeps it.
pub async fn complete_upload(st: &Exchange, (id, upload): (Uuid, Uuid)) -> ApiResult<Value> {
    let store = st.store()?.clone();
    let max = max_upload(st).await?;
    let up = bundles::upload(&st.pool, st.tenant_id, id, upload)
        .await?
        .ok_or(ApiError::NotFound)?;
    let missing: Vec<i32> = (0..up.parts).filter(|n| !up.received.contains(n)).collect();
    if !missing.is_empty() {
        return Err(ApiError::Conflict(format!(
            "parts still missing: {}",
            missing
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let dir = parts_dir(&store, upload);
    // The parts are read in place, in order (no joined copy: parts can be 4 GiB each).
    let mut paths = vec![];
    let mut bad = None;
    for n in 0..up.parts as u64 {
        let p = dir.join(n.to_string());
        let want = mdm_bundle::parts::len(up.size as u64, up.part_size as u64, n).unwrap_or(0);
        match tokio::fs::metadata(&p).await {
            Ok(m) if m.len() == want => paths.push(p),
            _ => bad = Some(n),
        }
    }
    let result = match bad {
        Some(n) => Err(ApiError::Internal(anyhow::anyhow!(
            "part {n} of upload {upload} is gone or has the wrong size"
        ))),
        None => import_file(st, &store, id, paths, up.sha256.clone(), max).await,
    };
    // Gone either way: a refused bundle won't pass on a second try either.
    let mut conn = st.pool.acquire().await?;
    bundles::delete_upload(&mut conn, st.tenant_id, upload).await?;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
}

/// `DELETE /api/v1/staging-machines/{id}/results/uploads/{upload}`: discard an unfinished upload.
pub async fn discard_upload(st: &Exchange, (id, upload): (Uuid, Uuid)) -> ApiResult<()> {
    let store = st.store()?.clone();
    if bundles::upload(&st.pool, st.tenant_id, id, upload)
        .await?
        .is_none()
    {
        return Err(ApiError::NotFound);
    }
    let mut conn = st.pool.acquire().await?;
    bundles::delete_upload(&mut conn, st.tenant_id, upload).await?;
    let _ = tokio::fs::remove_dir_all(parts_dir(&store, upload)).await;
    Ok(())
}

async fn take_results(
    st: &Exchange,
    store: &mdm_content::ContentStore,
    id: Uuid,
    checked: mdm_bundle::Checked,
    max: u64,
) -> ApiResult<Value> {
    let m = &checked.manifest;
    let created = chrono::DateTime::parse_from_rfc3339(&m.created)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|_| ApiError::BadRequest("the bundle's `created` isn't a date".into()))?;
    let mut stored = std::collections::HashSet::new();
    let mut bytes = 0u64;
    for (sha, path) in &checked.files {
        let s = store.adopt(path, max).await.map_err(content_err)?;
        bytes += s.size;
        stored.insert(sha.clone());
    }
    let actor = st.actor.clone();
    let mut tx = st.pool.begin().await?;
    // Locked again inside the transaction: a second import of the same number waits, then fails.
    let last = bundles::lock_results_number(&mut tx, st.tenant_id, id)
        .await?
        .ok_or_else(|| {
            ApiError::Conflict("the staging machine isn't paired (or was revoked)".into())
        })?;
    if m.number as i64 <= last {
        return Err(ApiError::Conflict(format!(
            "results bundle {} was already imported (the last was {last})",
            m.number
        )));
    }
    let seen = bundles::work_created(&mut tx, st.tenant_id, id, m.acknowledged as i64).await?;
    let before = bundles::results_created(&mut tx, st.tenant_id, id, last).await?;
    let mut tables = m.tables.clone();
    let announced = tables.remove(BUNDLE_KEYS).unwrap_or_default();
    let sum =
        bundles::import_results(&mut tx, st.tenant_id, id, &tables, &stored, seen, before).await?;
    rotate_key(st, &mut tx, id, &checked.kid, &announced).await?;
    let manifest_bytes = mdm_bundle::manifest_bytes(m).map_err(bundle_err)?;
    let sha = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let summary = json!({ "import": sum, "files": stored.len(), "bytes": bytes });
    bundles::set_results_number(&mut tx, st.tenant_id, id, m.number as i64).await?;
    if let Some(v) = m.sender_version.as_deref().filter(|v| !v.is_empty()) {
        db::set_version(
            &mut tx,
            st.tenant_id,
            id,
            &v.chars().take(40).collect::<String>(),
        )
        .await?;
    }
    let kid = checked.kid.clone();
    bundles::record(
        &mut tx,
        st.tenant_id,
        id,
        "results",
        m.number as i64,
        m.acknowledged as i64,
        created,
        &sha,
        &summary,
        &kid,
        &actor,
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "staging_machine.results_import",
        &format!("staging:{id}"),
        json!({ "number": m.number, "acknowledged": m.acknowledged, "kid": kid, "manifest_sha256": sha, "summary": summary }),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({ "number": m.number, "summary": summary }))
}

/// Rotation of the machine's bundle key through its bundles, the same whichever way they travel:
/// a bundle signed with the announced key makes it the active one (the one before stays accepted
/// while retiring), and a new key named in a bundle is registered as the next.
async fn rotate_key(
    st: &Exchange,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    signed_with: &str,
    announced: &[Value],
) -> ApiResult<()> {
    let target = format!("staging:{id}");
    if db::activate_key(conn, st.tenant_id, id, signed_with).await? {
        let detail = json!({ "kid": signed_with });
        audit::append(
            conn,
            st.tenant_id,
            &st.actor,
            "staging_machine.key_activate",
            &target,
            detail,
        )
        .await?;
    }
    for k in announced.iter().take(1) {
        let kid = k["kid"].as_str().unwrap_or_default();
        let pk = check_bundle_key(kid, k["public_key"].as_str().unwrap_or_default())?;
        // Known already: the machine names it until it hears that the bundle arrived.
        if db::announce_key(conn, st.tenant_id, id, kid, &pk).await? {
            let detail = json!({ "kid": kid });
            audit::append(
                conn,
                st.tenant_id,
                &st.actor,
                "staging_machine.key_announce",
                &target,
                detail,
            )
            .await?;
        }
    }
    Ok(())
}

/// A bundle key as a machine sends it: `kid` and the Ed25519 public key in hex, returned in
/// lower case.
pub fn check_bundle_key(kid: &str, public_key: &str) -> ApiResult<String> {
    let ok_kid = !kid.is_empty()
        && kid.len() <= 64
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    let pk = public_key.trim().to_ascii_lowercase();
    let ok_pk = hex::decode(&pk)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .is_some_and(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).is_ok());
    if !ok_kid || !ok_pk {
        return Err(ApiError::BadRequest(
            "`bundle_key` needs a `kid` (letters, digits, - _ .) and a 32-byte Ed25519 `public_key` in hex".into(),
        ));
    }
    Ok(pk)
}

fn bundle_err(e: mdm_bundle::BundleError) -> ApiError {
    use mdm_bundle::BundleError as B;
    match e {
        B::Replay { .. } => ApiError::Conflict(e.to_string()),
        B::Io(e) => ApiError::Internal(e.into()),
        e => ApiError::BadRequest(e.to_string()),
    }
}
