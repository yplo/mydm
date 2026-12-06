// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed compliance evidence reports (docs/design/compliance-configuration.md, "Signed
//! evidence reports"; contract §30).
//!
//! `POST /api/v1/compliance/evidence` reads each device's latest rule results (in the caller's
//! scope, optionally one group, profile or framework), writes them as `results.csv`, signs a
//! `compliance_evidence@1` payload listing the file's SHA-256 with the tenant's command key and
//! answers a zip: `results.csv`, `report.pdf` (the same results for people: totals, a line per
//! device and every rule not passed; also covered by the signature), `evidence.json` (the
//! signed payload and every key manifest up to the current one) and `README.txt` (how to
//! check it). Auditors check it offline with
//! `mydmctl compliance verify-evidence` and the tenant's trust root public key
//! (`mdm_core::evidence::verify_bundle`). Each report is audited (`compliance.evidence`) with
//! its hash, so the audit log also says which reports the server issued.

use crate::AppState;
use axum::{
    extract::State,
    http::header,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{SecondsFormat, Utc};
use mdm_core::envelope::Envelope;
use mdm_core::evidence::{
    csv_line, Bundle, EvidenceFile, EvidencePayload, BUNDLE_FILE, BUNDLE_FORMAT,
};
use mdm_core::keys::PayloadType;
use mdm_core::secrets::sha256_hex;
use mdm_db::{audit, compliance as db, keys as dbkeys};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use uuid::Uuid;

/// Most rows in one report; larger fleets narrow it by group, profile or framework.
pub const MAX_ROWS: i64 = 250_000;

const RESULTS_FILE: &str = "results.csv";
const PDF_FILE: &str = "report.pdf";
/// Most rule results listed one by one in the PDF; the CSV always holds every one.
const PDF_MAX_FINDINGS: usize = 20_000;
const README_FILE: &str = "README.txt";

const HEADER: [&str; 15] = [
    "device_id",
    "hostname",
    "serial",
    "platform",
    "group",
    "profile_id",
    "profile_version",
    "device_state",
    "score",
    "rule_id",
    "outcome",
    "actual",
    "detail",
    "checked_at",
    "references",
];

#[derive(Deserialize, Default)]
pub struct EvidenceBody {
    #[serde(default)]
    group_id: Option<Uuid>,
    #[serde(default)]
    profile_id: Option<String>,
    /// Only rules citing this framework (`cis`, `ms_security_baseline`, `pci_dss_4`, …).
    #[serde(default)]
    framework: Option<String>,
}

/// The CSV and its totals.
fn results_csv(rows: &[db::EvidenceRow]) -> (String, BTreeMap<String, u64>) {
    let mut out = csv_line(HEADER);
    let mut states: BTreeMap<Uuid, BTreeMap<String, String>> = BTreeMap::new();
    for r in rows {
        states
            .entry(r.device_id)
            .or_default()
            .insert(r.profile_id.clone(), r.device_state.clone());
        out.push_str(&csv_line([
            r.device_id.to_string(),
            r.hostname.clone().unwrap_or_default(),
            r.serial.clone().unwrap_or_default(),
            r.platform.clone(),
            r.group_name.clone().unwrap_or_default(),
            r.profile_id.clone(),
            r.profile_version.to_string(),
            r.device_state.clone(),
            r.score.map(|s| s.to_string()).unwrap_or_default(),
            r.rule_id.clone(),
            r.outcome.clone(),
            r.actual.clone().unwrap_or_default(),
            r.detail.clone().unwrap_or_default(),
            r.checked_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            r.references.clone().unwrap_or_default(),
        ]));
    }
    // A device counts as compliant only when every profile in the report says so.
    let mut totals = BTreeMap::from([
        ("devices".to_string(), states.len() as u64),
        ("compliant".to_string(), 0),
        ("non_compliant".to_string(), 0),
        ("unknown".to_string(), 0),
        ("rule_results".to_string(), rows.len() as u64),
    ]);
    for profiles in states.values() {
        let key = if profiles.values().any(|s| s == "non_compliant") {
            "non_compliant"
        } else if profiles.values().all(|s| s == "compliant") {
            "compliant"
        } else {
            "unknown"
        };
        *totals.get_mut(key).unwrap() += 1;
    }
    (out, totals)
}

/// Rule outcomes the PDF lists one by one (the rest are counted only).
fn is_finding(outcome: &str) -> bool {
    matches!(outcome, "fail" | "error")
}

/// What the PDF says about the report before the signature exists (it is signed with it).
struct PdfFacts<'a> {
    generated_at: chrono::DateTime<Utc>,
    generated_by: &'a str,
    key_manifest_version: i64,
    filters: &'a BTreeMap<String, serde_json::Value>,
    totals: &'a BTreeMap<String, u64>,
}

/// `report.pdf`: totals, one line per device and every rule result that failed or errored.
fn report_pdf(f: &PdfFacts, rows: &[db::EvidenceRow]) -> Vec<u8> {
    use crate::pdf::{Cell, Doc, Font};
    let mut d = Doc::new("MyDM compliance evidence report");
    d.text(Font::Bold, 16.0, "MyDM compliance evidence report");
    d.gap(6.0);
    let total = |k: &str| f.totals.get(k).copied().unwrap_or(0).to_string();
    let mut facts = vec![
        (
            "Generated",
            f.generated_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        ("By", f.generated_by.to_string()),
        ("Key manifest version", f.key_manifest_version.to_string()),
    ];
    let filters: Vec<String> = f
        .filters
        .iter()
        .map(|(k, v)| match v.as_str() {
            Some(s) => format!("{k} = {s}"),
            None => format!("{k} = {v}"),
        })
        .collect();
    facts.push((
        "Filters",
        if filters.is_empty() {
            "none (every device in scope)".into()
        } else {
            filters.join("; ")
        },
    ));
    facts.push(("Devices", total("devices")));
    facts.push(("Compliant", total("compliant")));
    facts.push(("Not compliant", total("non_compliant")));
    facts.push(("Unknown", total("unknown")));
    facts.push(("Rule results", total("rule_results")));
    for (k, v) in &facts {
        d.row(
            Font::Regular,
            10.0,
            &[
                Cell {
                    x: 0.0,
                    width: 30,
                    text: k,
                },
                Cell {
                    x: 130.0,
                    width: 70,
                    text: v,
                },
            ],
        );
    }
    d.gap(8.0);
    d.text(
        Font::Regular,
        9.0,
        "This file and results.csv are covered by the signature in evidence.json. Check them \
         offline with: mydmctl compliance verify-evidence <zip> --root <kid>:<public key>, \
         using the trust root public key the tenant's owner gave you. results.csv holds every \
         rule result with the exact values; this PDF shows text outside Latin-1 as ?.",
    );

    // One line per device: the worst state and lowest score over its profiles.
    struct Dev<'a> {
        row: &'a db::EvidenceRow,
        state: &'a str,
        score: Option<i16>,
        results: usize,
        failed: usize,
    }
    let mut devices: BTreeMap<Uuid, Dev> = BTreeMap::new();
    for r in rows {
        let e = devices.entry(r.device_id).or_insert(Dev {
            row: r,
            state: &r.device_state,
            score: r.score,
            results: 0,
            failed: 0,
        });
        if r.device_state == "non_compliant"
            || (r.device_state != "compliant" && e.state == "compliant")
        {
            e.state = &r.device_state;
        }
        e.score = match (e.score, r.score) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        e.results += 1;
        if is_finding(&r.outcome) {
            e.failed += 1;
        }
    }
    d.gap(10.0);
    d.keep(60.0);
    d.text(Font::Bold, 12.0, "Devices");
    let head = [
        ("Device", 0.0, 26),
        ("Serial", 140.0, 16),
        ("Platform", 225.0, 9),
        ("Group", 275.0, 18),
        ("State", 370.0, 14),
        ("Score", 440.0, 5),
        ("Failed", 470.0, 7),
    ];
    let cells = |vals: &[&str]| -> Vec<(f32, usize, String)> {
        head.iter()
            .zip(vals)
            .map(|((_, x, w), v)| (*x, *w, v.to_string()))
            .collect()
    };
    let header: Vec<&str> = head.iter().map(|h| h.0).collect();
    let hc = cells(&header);
    d.table_header(
        8.0,
        &hc.iter()
            .map(|(x, w, t)| Cell {
                x: *x,
                width: *w,
                text: t,
            })
            .collect::<Vec<_>>(),
    );
    for dev in devices.values() {
        let name = dev
            .row
            .hostname
            .clone()
            .unwrap_or_else(|| dev.row.device_id.to_string());
        let score = dev.score.map(|s| s.to_string()).unwrap_or_default();
        let failed = format!("{} of {}", dev.failed, dev.results);
        let vals = [
            name.as_str(),
            dev.row.serial.as_deref().unwrap_or(""),
            dev.row.platform.as_str(),
            dev.row.group_name.as_deref().unwrap_or(""),
            dev.state,
            score.as_str(),
            failed.as_str(),
        ];
        let c = cells(&vals);
        d.row(
            Font::Regular,
            8.0,
            &c.iter()
                .map(|(x, w, t)| Cell {
                    x: *x,
                    width: *w,
                    text: t,
                })
                .collect::<Vec<_>>(),
        );
    }
    d.end_table();

    let findings: Vec<&db::EvidenceRow> = rows.iter().filter(|r| is_finding(&r.outcome)).collect();
    d.gap(12.0);
    d.keep(60.0);
    d.text(Font::Bold, 12.0, "Rules not passed");
    if findings.is_empty() {
        d.text(
            Font::Regular,
            9.0,
            "Every rule result in this report passed or did not apply.",
        );
    } else {
        let fh = [
            ("Device", 0.0, 20),
            ("Profile", 110.0, 14),
            ("Rule", 185.0, 30),
            ("Outcome", 340.0, 8),
            ("Found", 385.0, 20),
            ("Checked", 480.0, 10),
        ];
        let row_cells = |vals: [&str; 6]| -> Vec<(f32, usize, String)> {
            fh.iter()
                .zip(vals)
                .map(|((_, x, w), v)| (*x, *w, v.to_string()))
                .collect()
        };
        let hc = row_cells(fh.map(|h| h.0));
        d.table_header(
            8.0,
            &hc.iter()
                .map(|(x, w, t)| Cell {
                    x: *x,
                    width: *w,
                    text: t,
                })
                .collect::<Vec<_>>(),
        );
        for r in findings.iter().take(PDF_MAX_FINDINGS) {
            let name = r
                .hostname
                .clone()
                .unwrap_or_else(|| r.device_id.to_string());
            let checked = r.checked_at.format("%Y-%m-%d").to_string();
            let c = row_cells([
                name.as_str(),
                r.profile_id.as_str(),
                r.rule_id.as_str(),
                r.outcome.as_str(),
                r.actual.as_deref().unwrap_or(""),
                checked.as_str(),
            ]);
            d.row(
                Font::Regular,
                8.0,
                &c.iter()
                    .map(|(x, w, t)| Cell {
                        x: *x,
                        width: *w,
                        text: t,
                    })
                    .collect::<Vec<_>>(),
            );
        }
        d.end_table();
        if findings.len() > PDF_MAX_FINDINGS {
            d.gap(6.0);
            d.text(
                Font::Regular,
                9.0,
                &format!(
                    "{} more rule results not passed are in results.csv.",
                    findings.len() - PDF_MAX_FINDINGS
                ),
            );
        }
    }
    d.finish()
}

fn readme(p: &EvidencePayload, kid: &str) -> String {
    format!(
        "MyDM compliance evidence report\r\n\
         ===============================\r\n\r\n\
         Generated: {at}\r\nBy: {by}\r\nSigning key: {kid} (key manifest version {mv})\r\n\
         Devices: {devices}, rule results: {rows}\r\n\r\n\
         {results} holds each device's latest result of every compliance rule; {pdf} shows\r\n\
         the same for people (totals, devices, rules not passed). {bundle} is the server's\r\n\
         signed statement of both files' SHA-256 and size (compliance_evidence@1), with the\r\n\
         key manifests that list the signing key.\r\n\r\n\
         To check this report, get the tenant's trust root public key from its owner (not from\r\n\
         this file) and run, on any computer:\r\n\r\n\
         \x20   mydmctl compliance verify-evidence <this zip> --root <kid>:<public key>\r\n\r\n\
         It checks the trust root -> key manifest -> signing key -> statement -> file chain\r\n\
         and refuses a changed, missing or added file. This README is not covered by the\r\n\
         signature and is ignored by the check.\r\n",
        at = p.generated_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        by = p.generated_by,
        mv = p.key_manifest_version,
        devices = p.totals.get("devices").copied().unwrap_or(0),
        rows = p.totals.get("rule_results").copied().unwrap_or(0),
        results = RESULTS_FILE,
        pdf = PDF_FILE,
        bundle = BUNDLE_FILE,
    )
}

fn zip_files(files: &[(&str, &[u8])]) -> anyhow::Result<Vec<u8>> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in files {
        w.start_file(*name, opts)?;
        w.write_all(bytes)?;
    }
    Ok(w.finish()?.into_inner())
}

/// `POST /api/v1/compliance/evidence`: the signed evidence zip (see the module docs).
pub async fn create(
    State(st): State<AppState>,
    body: Option<Json<EvidenceBody>>,
) -> ApiResult<Response> {
    let b = body.map(|Json(b)| b).unwrap_or_default();
    check_len("profile_id", b.profile_id.as_deref(), 200)?;
    check_len("framework", b.framework.as_deref(), 100)?;
    let signer = crate::policy::signer(&st)?;
    let groups = crate::rbac::PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .ok()
        .flatten();
    if let (Some(gs), Some(g)) = (&groups, b.group_id) {
        if !gs.contains(&g) {
            return Err(ApiError::NotFound);
        }
    }
    let rows = db::evidence_rows(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        b.group_id,
        b.profile_id.as_deref(),
        b.framework.as_deref(),
        MAX_ROWS + 1,
    )
    .await?;
    if rows.len() as i64 > MAX_ROWS {
        return Err(ApiError::BadRequest(format!(
            "the report would hold more than {MAX_ROWS} rule results: narrow it to a group, \
             profile or framework"
        )));
    }
    let (csv, totals) = results_csv(&rows);
    let manifests = dbkeys::manifests_after(&st.pool, st.tenant_id, 0).await?;
    let manifest_version = manifests.last().map_or(0, |m| m.version);
    let key_manifests = manifests
        .into_iter()
        .map(|m| serde_json::from_value::<Envelope>(m.body))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut filters = BTreeMap::new();
    if let Some(g) = b.group_id {
        filters.insert("group_id".to_string(), json!(g));
    }
    if let Some(p) = &b.profile_id {
        filters.insert("profile_id".to_string(), json!(p));
    }
    if let Some(f) = &b.framework {
        filters.insert("framework".to_string(), json!(f));
    }
    if let Some(gs) = &groups {
        filters.insert("scope_groups".to_string(), json!(gs));
    }
    let actor = crate::rbac::actor();
    let generated_at = Utc::now();
    let pdf = report_pdf(
        &PdfFacts {
            generated_at,
            generated_by: &actor,
            key_manifest_version: manifest_version,
            filters: &filters,
            totals: &totals,
        },
        &rows,
    );
    let payload = EvidencePayload {
        v: 1,
        tenant_id: st.tenant_id,
        kind: "compliance_results".into(),
        generated_at,
        generated_by: actor.clone(),
        filters,
        totals,
        files: vec![
            EvidenceFile {
                name: RESULTS_FILE.into(),
                sha256: sha256_hex(csv.as_bytes()),
                size: csv.len() as u64,
                rows: rows.len() as u64,
            },
            EvidenceFile {
                name: PDF_FILE.into(),
                sha256: sha256_hex(&pdf),
                size: pdf.len() as u64,
                rows: 0,
            },
        ],
        key_manifest_version: manifest_version,
    };
    let env = signer
        .sign(st.tenant_id, PayloadType::ComplianceEvidence, &payload)
        .await
        .map_err(crate::policy::signer_err)?;
    let bundle = Bundle {
        format: BUNDLE_FORMAT.into(),
        evidence: env.clone(),
        key_manifests,
    };
    let bundle_json =
        serde_json::to_vec_pretty(&bundle).map_err(|e| ApiError::Internal(e.into()))?;
    let readme = readme(&payload, &env.kid);
    let zip = zip_files(&[
        (RESULTS_FILE, csv.as_bytes()),
        (PDF_FILE, &pdf),
        (BUNDLE_FILE, &bundle_json),
        (README_FILE, readme.as_bytes()),
    ])?;
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "compliance.evidence",
        "compliance_evidence",
        json!({"kid": env.kid, "payload_sha256": sha256_hex(&env.payload_bytes().map_err(|e| ApiError::Internal(e.into()))?),
               "files": payload.files, "filters": payload.filters, "totals": payload.totals,
               "key_manifest_version": manifest_version}),
    )
    .await?;
    tx.commit().await?;
    let name = format!(
        "mydm-compliance-evidence-{}.zip",
        payload.generated_at.format("%Y%m%d-%H%M%S")
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        zip,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn row(device: u128, state: &str, rule: &str, outcome: &str) -> db::EvidenceRow {
        db::EvidenceRow {
            device_id: Uuid::from_u128(device),
            hostname: Some(format!("pc-{device}")),
            serial: None,
            platform: "windows".into(),
            group_name: Some("Office, 2nd floor".into()),
            profile_id: "cis".into(),
            profile_version: 3,
            device_state: state.into(),
            score: Some(90),
            rule_id: rule.into(),
            outcome: outcome.into(),
            actual: Some("=1+1".into()),
            detail: None,
            checked_at: Utc.with_ymd_and_hms(2026, 12, 5, 1, 0, 0).unwrap(),
            references: Some("cis:1.1.1".into()),
        }
    }

    #[test]
    fn csv_has_a_header_quotes_and_totals() {
        let rows = [
            row(1, "compliant", "r1", "pass"),
            row(1, "compliant", "r2", "pass"),
            row(2, "non_compliant", "r1", "fail"),
        ];
        let (csv, totals) = results_csv(&rows);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert!(lines[0].starts_with("device_id,hostname,serial"));
        assert!(lines[1].contains("\"Office, 2nd floor\""));
        assert!(lines[1].contains(",'=1+1,"));
        assert!(lines[1].ends_with("2026-12-05T01:00:00Z,cis:1.1.1"));
        assert_eq!(lines.len(), 5);
        assert_eq!(totals["devices"], 2);
        assert_eq!(totals["compliant"], 1);
        assert_eq!(totals["non_compliant"], 1);
        assert_eq!(totals["rule_results"], 3);
    }

    #[test]
    fn pdf_lists_devices_and_only_failed_rules() {
        let mut rows = vec![
            row(1, "compliant", "r1", "pass"),
            row(2, "non_compliant", "r1", "fail"),
            row(2, "non_compliant", "r2", "not_applicable"),
            row(2, "non_compliant", "r3", "error"),
        ];
        rows[1].hostname = Some("Büro (PC)".into());
        rows[2].hostname = rows[1].hostname.clone();
        rows[3].hostname = rows[1].hostname.clone();
        let (_, totals) = results_csv(&rows);
        let filters = BTreeMap::from([("framework".to_string(), json!("cis"))]);
        let facts = PdfFacts {
            generated_at: Utc.with_ymd_and_hms(2026, 12, 5, 2, 0, 0).unwrap(),
            generated_by: "local:1",
            key_manifest_version: 4,
            filters: &filters,
            totals: &totals,
        };
        let pdf = report_pdf(&facts, &rows);
        assert_eq!(pdf, report_pdf(&facts, &rows), "deterministic");
        let s: String = pdf
            .iter()
            .map(|&b| if b < 0x80 { b as char } else { '?' })
            .collect();
        assert!(s.starts_with("%PDF-1.4"));
        assert!(s.contains("(2026-12-05T02:00:00Z) Tj"));
        assert!(s.contains("(framework = cis) Tj"));
        assert!(s.contains(r"(B\374ro \(PC\)) Tj"));
        assert!(s.contains("(0 of 1) Tj"));
        assert!(s.contains("(2 of 3) Tj"));
        assert!(s.contains("(r1) Tj") && s.contains("(r3) Tj"));
        assert!(!s.contains("(r2) Tj"), "not_applicable is not listed");
        assert_eq!(s.matches("(fail) Tj").count(), 1);
    }
}
