// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `store_details.rs`: when it asks, what it keeps, and what the store then shows.

use super::*;
use axum::http::StatusCode;
use mdm_core::local::StoreState;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// A server that answers with what `answer` says now, and remembers what it was asked.
struct Server {
    answer: Arc<Mutex<(StatusCode, Value)>>,
    asked: Arc<Mutex<Vec<Value>>>,
    client: crate::net::Client,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Server {
    async fn new() -> Server {
        crate::net::install_crypto();
        let answer = Arc::new(Mutex::new((StatusCode::OK, json!({}))));
        let asked: Arc<Mutex<Vec<Value>>> = Default::default();
        let (a, q) = (answer.clone(), asked.clone());
        let app = axum::Router::new().route(
            "/device/v1/store/details",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                q.lock().unwrap().push(body);
                let (s, v) = a.lock().unwrap().clone();
                async move { (s, axum::Json(v)) }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let dir = std::env::temp_dir().join(format!("mydm-details-{}", Uuid::new_v4()));
        Server {
            answer,
            asked,
            client: crate::net::Client::new(&url, None, Some("c".into())).unwrap(),
            dir,
        }
    }

    async fn ask(&self, ids: &[Uuid], status: StatusCode, answer: Value) -> Held {
        *self.answer.lock().unwrap() = (status, answer);
        refresh(&self.client, &self.dir, ids.iter().copied().collect()).await;
        load(&self.dir)
    }
}

#[tokio::test]
async fn what_the_server_says_is_kept_and_only_changes_are_sent_again() {
    let s = Server::new().await;
    let both = [id(1), id(2)];
    let first = json!({"apps": [
        {"app_id": id(1), "hash": "h1", "description": "Packs files", "later": 1},
        {"app_id": id(2), "hash": "h2", "description": "Edits text", "website": "http://plain.example"},
        // Never asked for.
        {"app_id": id(9), "hash": "h9", "description": "Not here"},
    ]});
    let h = s.ask(&both, StatusCode::OK, first).await;
    assert_eq!(h.apps.len(), 2);
    assert_eq!(h.apps[&id(2)].website, None);

    let next = json!({"unchanged": [id(1)], "apps": [{"app_id": id(2), "hash": "h3", "description": "Edits it all"}]});
    let h = s.ask(&both, StatusCode::OK, next).await;
    assert_eq!(s.asked.lock().unwrap()[1]["apps"][0]["hash"], "h1");
    assert_eq!(h.apps[&id(1)].description.as_deref(), Some("Packs files"));
    assert_eq!(h.apps[&id(2)].description.as_deref(), Some("Edits it all"));

    // Offline, or a server in trouble: what is held stays, and it is tried again soon.
    let was = h.apps.clone();
    let h = s
        .ask(&both, StatusCode::INTERNAL_SERVER_ERROR, json!({}))
        .await;
    assert!(h.failed && h.apps == was);
    // A server that doesn't have the route isn't asked every few minutes.
    let h = s.ask(&both, StatusCode::NOT_FOUND, json!({})).await;
    assert!(!h.failed && h.apps == was);
    // An app that left the policy leaves the list.
    let h = s
        .ask(&both, StatusCode::OK, json!({"unchanged": [id(1)]}))
        .await;
    assert_eq!(h.apps.keys().copied().collect::<Vec<_>>(), [id(1)]);
}

#[tokio::test]
async fn many_apps_are_asked_for_in_parts() {
    let s = Server::new().await;
    let ids: Vec<Uuid> = (1..=450).map(id).collect();
    s.ask(&ids, StatusCode::OK, json!({})).await;
    let n: Vec<usize> = s
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|b| b["apps"].as_array().unwrap().len())
        .collect();
    assert_eq!(n, [200, 200, 50]);
}

#[test]
fn it_asks_at_once_for_a_new_app_and_seldom_otherwise() {
    let now: DateTime<Utc> = "2026-12-30T12:00:00Z".parse().unwrap();
    let ago = |minutes| Some(now - Duration::minutes(minutes));
    let one: BTreeSet<Uuid> = [id(1)].into();
    let two: BTreeSet<Uuid> = [id(1), id(2)].into();
    let held = |tried_at, failed| Held {
        tried_at,
        failed,
        asked: one.clone(),
        ..Default::default()
    };
    assert_eq!(due(&Held::default(), &one, now), Due::New);
    assert_eq!(due(&Held::default(), &BTreeSet::new(), now), Due::No);
    assert_eq!(due(&held(ago(60), false), &one, now), Due::No);
    assert_eq!(due(&held(ago(241), false), &one, now), Due::Old);
    assert_eq!(due(&held(ago(1), false), &two, now), Due::New);
    assert_eq!(due(&held(ago(1), true), &two, now), Due::No);
    assert_eq!(due(&held(ago(6), true), &two, now), Due::New);
    assert_eq!(due(&held(ago(-600), false), &one, now), Due::Old);
}

#[test]
fn the_servers_description_goes_first_and_gaps_are_filled() {
    let app = |n: u128, text: Option<&str>| StoreApp {
        id: format!("a{n}"),
        name: "Name of the policy".into(),
        state: StoreState::Installed,
        description: text.map(String::from),
        category: text.map(|_| "Tools".into()),
        app_id: Some(id(n).to_string()),
        ..Default::default()
    };
    let mut held = Held::default();
    for n in [1, 2] {
        let d = AppDetails {
            app_id: id(n),
            name: Some("Other name".into()),
            publisher: Some("Maker".into()),
            category: Some("Office".into()),
            description: (n == 1).then(|| "New text".into()),
            ..Default::default()
        };
        held.apps.insert(id(n), d);
    }
    // An offer, one the server has no text for, a required app, and one it knows nothing about.
    let mut apps = vec![
        app(1, Some("Old")),
        app(2, Some("Old")),
        app(1, None),
        app(3, None),
    ];
    fill(&mut apps, &held);
    let of = |n: usize| (apps[n].description.as_deref(), apps[n].category.as_deref());
    assert_eq!(of(0), (Some("New text"), Some("Tools")));
    assert_eq!(of(1), (Some("Old"), Some("Tools")));
    assert_eq!(of(2), (Some("New text"), Some("Office")));
    assert_eq!(of(3), (None, None));
    assert_eq!(apps[2].publisher.as_deref(), Some("Maker"));
    assert!(apps.iter().all(|a| a.name == "Name of the policy"));
}
