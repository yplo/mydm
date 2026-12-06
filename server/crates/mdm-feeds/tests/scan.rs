// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Malware scan clients against local mocks: a clamd speaking INSTREAM that flags the EICAR test
//! string, and a VirusTotal API with a rate limit, a rolled key and an unknown file.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use mdm_feeds::scan::{Clamd, ClamdAddr, Verdict, VirusTotal};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// A clamd that answers zVERSION and zINSTREAM (EICAR inside = FOUND), and counts streams.
async fn mock_clamd(limit: usize) -> (String, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let streams = Arc::new(AtomicUsize::new(0));
    let count = streams.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                let mut cmd = Vec::new();
                loop {
                    let b = s.read_u8().await.unwrap();
                    if b == 0 {
                        break;
                    }
                    cmd.push(b);
                }
                if cmd == b"zVERSION" {
                    s.write_all(b"ClamAV 1.4.1/27500/Tue Dec  2 09:15:44 2026\0")
                        .await
                        .unwrap();
                    return;
                }
                count.fetch_add(1, Ordering::SeqCst);
                let mut data = Vec::new();
                loop {
                    let n = s.read_u32().await.unwrap() as usize;
                    if n == 0 {
                        break;
                    }
                    let mut chunk = vec![0; n];
                    s.read_exact(&mut chunk).await.unwrap();
                    data.extend(chunk);
                }
                let reply: &[u8] = if data.len() > limit {
                    b"INSTREAM size limit exceeded. ERROR\0"
                } else if data.windows(EICAR.len()).any(|w| w == EICAR) {
                    b"stream: Win.Test.EICAR_HDB-1 FOUND\0"
                } else {
                    b"stream: OK\0"
                };
                s.write_all(reply).await.unwrap();
            });
        }
    });
    (addr, streams)
}

fn temp(name: &str, data: &[u8]) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("mdm-scan-{}-{name}", std::process::id()));
    std::fs::write(&p, data).unwrap();
    p
}

#[tokio::test]
async fn clamd_streams_files_and_reports_verdicts() {
    let (addr, streams) = mock_clamd(1 << 20).await;
    let c = Clamd {
        addr: ClamdAddr::parse(&format!("tcp://{addr}")).unwrap(),
        max_bytes: 1 << 20,
        timeout: Duration::from_secs(5),
    };
    // A file larger than one 64 KiB chunk with the test string at the end.
    let mut big = vec![b'a'; 200_000];
    big.extend_from_slice(EICAR);
    let bad = temp("eicar", &big);
    let r = c.scan_file(&bad).await;
    assert_eq!(r.verdict, Verdict::Detected);
    assert_eq!(r.names, vec!["Win.Test.EICAR_HDB-1".to_string()]);
    assert_eq!(r.engine_version.as_deref(), Some("ClamAV 1.4.1"));
    assert_eq!(r.signature_version.as_deref(), Some("27500"));
    let ok = temp("clean", b"just a package");
    assert_eq!(c.scan_file(&ok).await.verdict, Verdict::Clean);
    // Over our limit: never sent, never clean.
    let small = Clamd { max_bytes: 10, ..c };
    let r = small.scan_file(&ok).await;
    assert_eq!(
        (r.verdict, r.detail.as_deref()),
        (Verdict::Error, Some("too_large"))
    );
    assert_eq!(streams.load(Ordering::SeqCst), 2);
    // Nobody listening: error.
    let down = Clamd {
        addr: ClamdAddr::Tcp("127.0.0.1:1".into()),
        max_bytes: 1 << 20,
        timeout: Duration::from_secs(5),
    };
    assert_eq!(down.scan_file(&ok).await.verdict, Verdict::Error);
    for p in [bad, ok] {
        let _ = std::fs::remove_file(p);
    }
}

#[derive(Clone)]
struct Vt {
    calls: Arc<AtomicUsize>,
    urls: Arc<std::sync::Mutex<Vec<String>>>,
}

async fn file(
    State(vt): State<Vt>,
    Path(sha): Path<String>,
    h: HeaderMap,
) -> (StatusCode, Json<serde_json::Value>) {
    vt.calls.fetch_add(1, Ordering::SeqCst);
    if h.get("x-apikey").and_then(|v| v.to_str().ok()) != Some("new-key") {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    match &sha[..1] {
        "a" => (
            StatusCode::OK,
            Json(json!({"data": {"attributes": {
            "last_analysis_stats": {"malicious": 5, "suspicious": 0, "undetected": 55, "harmless": 0},
            "last_analysis_results": {"E1": {"category": "malicious", "result": "EICAR-Test-File"}}}}})),
        ),
        "b" => (
            StatusCode::OK,
            Json(json!({"data": {"attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 0}}}})),
        ),
        "c" => (StatusCode::TOO_MANY_REQUESTS, Json(json!({}))),
        _ => (StatusCode::NOT_FOUND, Json(json!({}))),
    }
}

async fn urls(State(vt): State<Vt>, body: String) -> StatusCode {
    vt.urls.lock().unwrap().push(body);
    StatusCode::OK
}

#[tokio::test]
async fn virustotal_lookups_roll_keys_and_submit_urls() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let vt = Vt {
        calls: Arc::new(AtomicUsize::new(0)),
        urls: Default::default(),
    };
    let app = Router::new()
        .route("/api/v3/files/{sha}", get(file))
        .route("/api/v3/urls", post(urls))
        .with_state(vt.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    // The old key is refused; the new one (second during a change) is used.
    let client = VirusTotal {
        base: url::Url::parse(&base).unwrap(),
        keys: vec!["old-key".into(), "new-key".into()],
        threshold: 3,
        trusted: vec![],
        client: reqwest::Client::new(),
    };
    let r = client.lookup(&"a".repeat(64)).await;
    assert_eq!(r.verdict, Verdict::Detected);
    assert_eq!(r.names, vec!["E1: EICAR-Test-File".to_string()]);
    assert_eq!(vt.calls.load(Ordering::SeqCst), 2);
    assert!(r.report_url.unwrap().ends_with(&"a".repeat(64)));
    assert_eq!(client.lookup(&"b".repeat(64)).await.verdict, Verdict::Clean);
    let r = client.lookup(&"c".repeat(64)).await;
    assert_eq!(
        (r.verdict, r.detail.as_deref()),
        (Verdict::Pending, Some("rate_limited"))
    );
    assert_eq!(
        client.lookup(&"d".repeat(64)).await.verdict,
        Verdict::Unknown
    );
    assert_eq!(client.lookup("not-a-hash").await.verdict, Verdict::Error);
    // Only refused keys: error, never clean.
    let refused = VirusTotal {
        keys: vec!["x".into()],
        ..client
    };
    let r = refused.lookup(&"b".repeat(64)).await;
    assert_eq!(
        (r.verdict, r.detail.as_deref()),
        (Verdict::Error, Some("key"))
    );
    let client = VirusTotal {
        keys: vec!["new-key".into()],
        ..refused
    };
    assert!(client.submit_url("https://example.com/pkg.msi").await);
    assert_eq!(
        vt.urls.lock().unwrap()[0],
        "url=https%3A%2F%2Fexample.com%2Fpkg.msi"
    );
}
