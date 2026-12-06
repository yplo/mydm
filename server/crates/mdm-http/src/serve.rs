// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Serving a router so that a response marked [`Silence`] is never sent: the connection is
//! closed without a byte instead (PLAN.md, "Quiet answers to unrecognised traffic";
//! `protection.answer` = `drop`). Use [`serve`] instead of `axum::serve`; TLS listeners wrap
//! their router with [`service`].
//!
//! How: the per-connection service returns an error for a silenced response, and hyper then
//! closes the connection without writing a response (HTTP/1) or resets the stream (HTTP/2).

use crate::guard::Silence;
use axum::{body::Body, extract::ConnectInfo, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{convert::Infallible, future::Future, net::SocketAddr};
use tower::ServiceExt;

/// The error that makes hyper drop the connection.
#[derive(Debug)]
pub struct Silenced;

impl std::fmt::Display for Silenced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection closed without an answer")
    }
}

impl std::error::Error for Silenced {}

/// Run `app` for one request; a [`Silence`]d response becomes [`Silenced`].
pub async fn call(
    app: Router,
    req: axum::http::Request<Body>,
) -> Result<axum::response::Response, Silenced> {
    let resp = match app.oneshot(req).await {
        Ok(r) => r,
        Err(e) => match e {},
    };
    if resp.extensions().get::<Silence>().is_some() {
        Err(Silenced)
    } else {
        Ok(resp)
    }
}

/// The hyper service for one connection from `peer`: adds `ConnectInfo` and `extra` to every
/// request and drops silenced answers.
pub fn service<E: Clone + Send + Sync + 'static>(
    app: Router,
    peer: SocketAddr,
    extra: Option<E>,
) -> impl hyper::service::Service<
    hyper::Request<hyper::body::Incoming>,
    Response = axum::response::Response,
    Error = Silenced,
    Future = impl Future<Output = Result<axum::response::Response, Silenced>> + Send,
> + Clone {
    hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        if let Some(x) = extra.clone() {
            req.extensions_mut().insert(x);
        }
        call(app.clone(), req.map(Body::new))
    })
}

/// Like `axum::serve` with connection info and graceful shutdown: stops accepting when
/// `shutdown` resolves; connections already open finish their requests.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    // Out of file descriptors and similar: wait a moment instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => return Ok(()),
        };
        let svc = service::<Infallible>(app.clone(), peer, None);
        tokio::spawn(async move {
            if let Err(e) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tcp), svc)
                .await
            {
                tracing::debug!(%peer, error = %e, "connection ended");
            }
        });
    }
}
