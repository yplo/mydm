// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Feed traffic through a forward proxy, with proxy authentication and a no-proxy list
//! (PLAN.md, "Internet access through a proxy").

use mdm_feeds::{fetch, net, FeedClient, FeedConfig, FeedKind};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A stand-in proxy: records each request head and answers "via-proxy".
async fn fake_proxy(seen: Arc<Mutex<Vec<String>>>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nvia-proxy")
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

async fn direct_server() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\ndirect",
                    )
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

fn client(feed: &str, proxy: &str, no_proxy: Option<&str>) -> FeedClient {
    FeedClient::new(
        FeedKind::NugetV2,
        FeedConfig {
            kind: Some(FeedKind::NugetV2),
            url: format!("{feed}/api/v2/"),
            egress: net::Egress {
                proxy: Some(net::ProxySettings {
                    url: proxy.into(),
                    auth: Some(("staging".into(), "proxy-pass".into())),
                    no_proxy: no_proxy.map(str::to_string),
                }),
                extra_roots_pem: vec![],
            },
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn goes_through_the_proxy_with_its_credentials() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = fake_proxy(seen.clone()).await;
    let feed = direct_server().await;
    let d = fetch::download(
        &client(&feed, &proxy, None),
        &format!("{feed}/api/v2/package/a/1"),
        1 << 20,
    )
    .await
    .unwrap();
    assert_eq!(d.bytes, b"via-proxy");
    let head = seen.lock().unwrap()[0].clone();
    // Absolute-form request line, and basic auth for the proxy ("staging:proxy-pass").
    assert!(
        head.starts_with(&format!("GET {feed}/api/v2/package/a/1 ")),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&"proxy-authorization: Basic c3RhZ2luZzpwcm94eS1wYXNz".to_ascii_lowercase()),
        "{head}"
    );

    // Hosts on the no-proxy list go direct.
    let d = fetch::download(
        &client(&feed, &proxy, Some("127.0.0.1")),
        &format!("{feed}/api/v2/package/a/1"),
        1 << 20,
    )
    .await
    .unwrap();
    assert_eq!(d.bytes, b"direct");
    assert_eq!(seen.lock().unwrap().len(), 1);

    // Through the proxy, a feed-supplied link into the network is still refused before anything is sent.
    let c = client(&feed, &proxy, None);
    assert!(
        fetch::download(&c, "https://10.1.2.3/installer.exe", 1 << 20)
            .await
            .is_err()
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}
