// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Large downloads that resume (`mdm_feeds::resume`) against a local server that honours `Range`,
//! `If-Range` and `If-None-Match`, and breaks connections off half way.

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use mdm_feeds::resume::{download, Outcome, Room, Validators};
use mdm_feeds::{FeedClient, FeedConfig, FeedError, FeedKind};
use std::sync::{Arc, Mutex};

struct File {
    body: Vec<u8>,
    etag: String,
    /// Break the connection off after this many bytes of an answer.
    cut: Option<usize>,
    /// (`Range`, status) of every request.
    seen: Vec<(Option<String>, u16)>,
}

type Shared = Arc<Mutex<File>>;

async fn serve(State(f): State<Shared>, h: HeaderMap) -> Response {
    let text = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(String::from);
    let mut f = f.lock().unwrap();
    let range = text("range");
    if text("if-none-match").as_deref() == Some(&f.etag) {
        f.seen.push((range, 304));
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap();
    }
    let from = range
        .as_deref()
        .filter(|_| text("if-range").as_deref() == Some(&f.etag))
        .and_then(|r| r.strip_prefix("bytes=")?.strip_suffix('-')?.parse().ok());
    let (status, from) = match from {
        Some(n) => (206, n),
        None => (200, 0usize),
    };
    f.seen.push((range, status));
    let part = f.body[from..].to_vec();
    let mut r = Response::builder()
        .status(status)
        .header("etag", &f.etag)
        .header("content-length", part.len());
    if status == 206 {
        let size = f.body.len();
        r = r.header("content-range", format!("bytes {from}-{}/{size}", size - 1));
    }
    let body = match f.cut.take() {
        Some(n) => {
            let first = Bytes::from(part[..n].to_vec());
            Body::from_stream(futures_util::stream::unfold(0, move |step| {
                let first = first.clone();
                async move {
                    match step {
                        0 => Some((Ok(first), 1)),
                        1 => {
                            // Let the first bytes leave before the connection drops.
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            Some((Err(std::io::Error::other("cut")), 2))
                        }
                        _ => None,
                    }
                }
            }))
        }
        None => Body::from(part),
    };
    r.body(body).unwrap()
}

async fn start(body: &[u8]) -> (Shared, String, FeedClient) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let f: Shared = Arc::new(Mutex::new(File {
        body: body.to_vec(),
        etag: "\"one\"".into(),
        cut: None,
        seen: vec![],
    }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/wsusscn2.cab", l.local_addr().unwrap());
    let app = Router::new()
        .route("/wsusscn2.cab", get(serve))
        .with_state(f.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let c = FeedClient::new(
        FeedKind::Unknown,
        FeedConfig {
            url: url.clone(),
            ..Default::default()
        },
    );
    (f, url, c)
}

const ROOM: Room = Room {
    max: 1 << 20,
    free: None,
};

fn folder(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("mdm-resume-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn goes_on_where_it_broke_off_and_skips_an_unchanged_file() {
    let body: Vec<u8> = (0..100_000u32).flat_map(|n| n.to_le_bytes()).collect();
    let (f, url, c) = start(&body).await;
    let dir = folder("cut");
    let path = dir.join("part");
    let none = Validators::default();

    f.lock().unwrap().cut = Some(150_000);
    let e = download(&c, &url, &path, &none, ROOM, |_, _| ()).await;
    assert!(e.is_err(), "{e:?}");
    let have = std::fs::metadata(&path).unwrap().len();
    assert!(have > 0, "what arrived is kept");

    let mut last = (0, None);
    let r = download(&c, &url, &path, &none, ROOM, |d, t| last = (d, t))
        .await
        .unwrap();
    let Outcome::Complete(v) = r else {
        panic!("{r:?}")
    };
    assert_eq!(std::fs::read(&path).unwrap(), body);
    assert_eq!(last, (body.len() as u64, Some(body.len() as u64)));
    assert_eq!(v.etag.as_deref(), Some("\"one\""));
    assert_eq!(
        f.lock().unwrap().seen.last().unwrap(),
        &(Some(format!("bytes={have}-")), 206)
    );

    // Complete but not taken yet (staging stopped): only its last byte is asked for.
    download(&c, &url, &path, &none, ROOM, |_, _| ())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), body);
    assert_eq!(
        f.lock().unwrap().seen.last().unwrap(),
        &(Some(format!("bytes={}-", body.len() - 1)), 206)
    );

    mdm_feeds::resume::discard(&path).await;
    let r = download(&c, &url, &path, &v, ROOM, |_, _| ())
        .await
        .unwrap();
    assert_eq!(r, Outcome::Unchanged);
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_file_that_changed_meanwhile_is_downloaded_whole() {
    let (f, url, c) = start(&[1; 50_000]).await;
    let dir = folder("changed");
    let path = dir.join("part");
    let none = Validators::default();
    f.lock().unwrap().cut = Some(20_000);
    assert!(download(&c, &url, &path, &none, ROOM, |_, _| ())
        .await
        .is_err());
    {
        let mut f = f.lock().unwrap();
        f.body = vec![2; 30_000];
        f.etag = "\"two\"".into();
    }
    let r = download(&c, &url, &path, &none, ROOM, |_, _| ())
        .await
        .unwrap();
    assert!(matches!(r, Outcome::Complete(v) if v.etag.as_deref() == Some("\"two\"")));
    assert_eq!(std::fs::read(&path).unwrap(), vec![2; 30_000]);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn too_large_or_no_room() {
    let (_, url, c) = start(&[1; 50_000]).await;
    let dir = folder("room");
    let path = dir.join("part");
    let none = Validators::default();
    let room = Room {
        max: 49_999,
        free: None,
    };
    let e = download(&c, &url, &path, &none, room, |_, _| ()).await;
    assert!(matches!(e, Err(FeedError::TooLarge(49_999))), "{e:?}");
    let room = Room {
        max: 1 << 20,
        free: Some(10_000),
    };
    let e = download(&c, &url, &path, &none, room, |_, _| ()).await;
    assert!(
        e.as_ref()
            .is_err_and(|e| e.to_string().contains("disk space")),
        "{e:?}"
    );
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(dir);
}
