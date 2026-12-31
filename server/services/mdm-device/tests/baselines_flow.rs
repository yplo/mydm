// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Import of a Microsoft security baseline (PLAN.md, "Compliance configuration", Microsoft
//! security baselines): a GPO backup zip becomes a template whose settings pass the publish
//! validation, picking GPOs works, bad uploads are refused, the import is audited, and the
//! published profile's rules are indexed for the framework view.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use mdm_core::envelope::{Envelope, KeyManifest};
use mdm_core::keys::PayloadType;
use mdm_core::regpol::{self, Entry};
use mdm_core::DEFAULT_TENANT_ID;
use serde_json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::io::Write;
use tower::ServiceExt;

const ADMIN: &str = "test-admin-token-0123456789abcdef0123456789";

async fn call(
    app: &Router,
    m: Method,
    uri: &str,
    body: Body,
    json_body: bool,
) -> (StatusCode, Value) {
    let mut r = Request::builder()
        .method(m)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"));
    if json_body {
        r = r.header(header::CONTENT_TYPE, "application/json");
    }
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn admin(app: &Router, m: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    match body {
        Some(b) => call(app, m, uri, Body::from(b.to_string()), true).await,
        None => call(app, m, uri, Body::empty(), false).await,
    }
}

async fn signing(app: &Router) {
    let root = SigningKey::from_bytes(&[9; 32]);
    let (_, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests/trust-roots",
        Some(json!({"public_key": mdm_core::envelope::b64(root.verifying_key().as_bytes())})),
    )
    .await;
    let root_kid = v["kid"].as_str().unwrap().to_string();
    let (_, k) = admin(
        app,
        Method::POST,
        "/api/v1/keys",
        Some(json!({"role": "policy"})),
    )
    .await;
    let (_, draft) = admin(app, Method::GET, "/api/v1/key-manifests/draft", None).await;
    let m: KeyManifest = serde_json::from_value(draft).unwrap();
    let env = Envelope::sign(PayloadType::KeyManifest, &root_kid, &root, &m).unwrap();
    let (s, v) = admin(
        app,
        Method::POST,
        "/api/v1/key-manifests",
        Some(json!({"envelope": env})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    admin(
        app,
        Method::POST,
        &format!("/api/v1/keys/{}/activate", k["kid"].as_str().unwrap()),
        None,
    )
    .await;
}

fn utf16_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xff, 0xfe];
    out.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
    out
}

fn dword(key: &str, name: &str, v: u32) -> Entry {
    Entry {
        key: key.into(),
        value: name.into(),
        ty: regpol::REG_DWORD,
        data: v.to_le_bytes().to_vec(),
    }
}

/// A Security Compliance Toolkit-like zip with two GPO backups (computer, Defender).
fn sct_zip() -> Vec<u8> {
    let inf = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\nLockoutBadCount = 3\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544\r\n[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse=4,1\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\n";
    let csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3\r\n";
    let gpo = |guid: &str, name: &str, files: Vec<(&str, Vec<u8>)>| {
        let mut out = vec![(
            format!("Windows 11 Security Baseline/GPOs/{{{guid}}}/bkupInfo.xml"),
            format!(r#"<?xml version="1.0"?><BackupInst><GPODisplayName><![CDATA[{name}]]></GPODisplayName></BackupInst>"#).into_bytes(),
        )];
        for (f, b) in files {
            out.push((
                format!("Windows 11 Security Baseline/GPOs/{{{guid}}}/DomainSysvol/GPO/{f}"),
                b,
            ));
        }
        out
    };
    let mut files = gpo(
        "AAAA",
        "MSFT Windows 11 25H2 - Computer",
        vec![
            (
                "Machine/registry.pol",
                regpol::encode(&[dword(
                    r"Software\Policies\Microsoft\Windows\Personalization",
                    "NoLockScreenCamera",
                    1,
                )]),
            ),
            (
                "Machine/microsoft/windows nt/SecEdit/GptTmpl.inf",
                utf16_bom(inf),
            ),
            (
                "Machine/microsoft/windows nt/Audit/audit.csv",
                csv.as_bytes().to_vec(),
            ),
        ],
    );
    files.extend(gpo(
        "BBBB",
        "MSFT Windows 11 25H2 - Defender Antivirus",
        vec![(
            "Machine/registry.pol",
            regpol::encode(&[dword(
                r"Software\Policies\Microsoft\Windows Defender",
                "PUAProtection",
                1,
            )]),
        )],
    ));
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        for (name, data) in files {
            z.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(&data).unwrap();
        }
        z.finish().unwrap();
    }
    buf.into_inner()
}

#[sqlx::test(migrator = "mdm_db::MIGRATOR")]
async fn baseline_import_to_policy(opts: PgPoolOptions, connect: PgConnectOptions) {
    // Row-level security on, as in the services (mdm_db::tenant_scope).
    let pool = mdm_db::tenant_scope::guard(opts)
        .connect_with(connect)
        .await
        .unwrap();
    let kek = mdm_signer::Kek::parse(&mdm_signer::Kek::generate_spec("kek-1")).unwrap();
    let api = mdm_api::router(
        mdm_api::AppState::new(pool.clone(), DEFAULT_TENANT_ID, &[ADMIN.to_string()]).with_kek(kek),
    );
    signing(&api).await;
    let zip = sct_zip();
    let url = "/api/v1/compliance/baselines/import";

    let (s, v) = call(&api, Method::POST, url, Body::from(zip.clone()), false).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["available"],
        json!([
            "MSFT Windows 11 25H2 - Computer",
            "MSFT Windows 11 25H2 - Defender Antivirus"
        ])
    );
    assert_eq!(v["release"], "Windows 11 25H2");
    assert_eq!(v["template"]["id"], "ms-baseline-windows-11-25h2");
    assert_eq!(
        v["invalid"],
        json!([]),
        "every setting passes the publish validation: {v}"
    );
    assert_eq!(v["rules"], 7, "{v}");
    let gp = v["template"]["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["id"]
                .as_str()
                .is_some_and(|i| i.starts_with("ms-admin-templates-"))
        })
        .unwrap()
        .clone();
    assert_eq!(
        gp["value"]["values"].as_array().unwrap().len(),
        2,
        "both GPOs: {gp}"
    );

    // Only one GPO.
    let (s, v1) = call(
        &api,
        Method::POST,
        &format!("{url}?gpos=MSFT%20Windows%2011%2025H2%20-%20Defender%20Antivirus&id=defender-only&release=W11"),
        Body::from(zip.clone()),
        false,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v1}");
    assert_eq!(
        v1["gpos"],
        json!(["MSFT Windows 11 25H2 - Defender Antivirus"])
    );
    assert_eq!(v1["rules"], 1);
    // Unknown GPO, not a zip, empty body, bad id.
    for (q, body) in [
        ("?gpos=Nope", zip.clone()),
        ("", b"PK not really".to_vec()),
        ("", vec![]),
        ("?id=Bad%20Id", zip.clone()),
    ] {
        let (s, e) = call(
            &api,
            Method::POST,
            &format!("{url}{q}"),
            Body::from(body),
            false,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}: {e}");
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'compliance.baseline_imported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 2);

    // Publish it the way the console uses a template.
    let (_, p) = admin(
        &api,
        Method::POST,
        "/api/v1/policies",
        Some(json!({"name": v["template"]["name"]})),
    )
    .await;
    let pid = p["id"].as_str().unwrap().to_string();
    let (s, pv) = admin(
        &api,
        Method::POST,
        &format!("/api/v1/policies/{pid}/versions"),
        Some(json!({"settings": v["template"]["settings"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{pv}");
    let refs: Vec<(String, String)> = sqlx::query_as(
        "SELECT framework, ref_id FROM compliance_rule_refs WHERE policy_id = $1::uuid ORDER BY ref_id",
    )
    .bind(&pid)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(refs.len(), 7, "{refs:?}");
    assert!(refs
        .iter()
        .all(|(f, id)| f == "ms_security_baseline" && id.starts_with("Windows 11 25H2 / ")));
    let (s, f) = admin(&api, Method::GET, "/api/v1/compliance/frameworks", None).await;
    assert_eq!(s, StatusCode::OK, "{f}");
    assert_eq!(
        f["items"],
        json!([]),
        "not assigned to any group: nothing to report yet"
    );
}
