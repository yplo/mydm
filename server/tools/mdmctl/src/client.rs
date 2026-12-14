// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! HTTP client for the admin API (`/api/v1`). Uses only the public API, like the web console
//! (PLAN.md, "Versioned APIs and backward compatibility"): every request goes to `/api/v1/…`, and
//! answers are read leniently (unknown fields are kept and shown, never refused).

use anyhow::{anyhow, bail, Context, Result};
use reqwest::{Method, StatusCode};
use serde_json::Value;
use std::path::Path;

/// The admin API major this tool speaks. A future `/api/v2` gets its own client paths beside it.
pub const API: &str = "/api/v1";

pub struct Client {
    http: reqwest::Client,
    base: url::Url,
    token: Option<String>,
}

/// An error the server answered with (`{"error":{"code","message"}}`), kept apart from transport
/// errors so `main` can pick the exit code.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.code,
            self.status.as_u16(),
            self.message
        )?;
        if self.status == StatusCode::UNAUTHORIZED {
            write!(f, "\nsign in with `mydmctl login` (or check MYDMCTL_TOKEN)")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

/// Server address as typed: `mdm.example.com`, `https://mdm.example.com/`, `http://localhost:8080`.
/// A bare host gets `https://`; plain `http://` is only for the local machine and lab networks.
pub fn parse_server(s: &str) -> Result<url::Url> {
    let s = s.trim();
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else {
        format!("https://{s}")
    };
    let mut u = url::Url::parse(&with_scheme).with_context(|| format!("server address {s:?}"))?;
    if u.scheme() != "https" && u.scheme() != "http" {
        bail!("server address must be http:// or https://");
    }
    if u.host_str().is_none() {
        bail!("server address has no host name");
    }
    if !u.username().is_empty() || u.password().is_some() {
        bail!("put the token in `mydmctl login`, not in the server address");
    }
    u.set_query(None);
    u.set_fragment(None);
    // Keep a path prefix (a reverse proxy may serve MyDM under /mdm), without the trailing slash.
    let p = u.path().trim_end_matches('/').to_string();
    u.set_path(&p);
    Ok(u)
}

impl Client {
    pub fn new(server: &str, token: Option<String>, ca_cert: Option<&Path>) -> Result<Client> {
        let base = parse_server(server)?;
        // reqwest is built without a default provider (workspace setting); a second install is a no-op.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut b = reqwest::Client::builder()
            .user_agent(concat!("mydmctl/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(std::time::Duration::from_secs(15));
        if let Some(p) = ca_cert {
            let pem = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("{} is not a PEM certificate", p.display()))?;
            if certs.is_empty() {
                bail!("{} holds no certificate", p.display());
            }
            b = b.tls_certs_merge(certs);
        }
        Ok(Client {
            http: b.build().context("setting up HTTPS")?,
            base,
            token,
        })
    }

    pub fn server(&self) -> &url::Url {
        &self.base
    }

    /// `path` is either absolute on the server (`/api/v1/devices`, `/healthz`) or relative to
    /// `/api/v1` (`devices`).
    pub fn url(&self, path: &str, query: &[(String, String)]) -> Result<url::Url> {
        let full = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("{API}/{path}")
        };
        if full.contains("..") || full.contains('?') || full.contains('#') {
            bail!("path {path:?}: use --query for parameters, and no `..`");
        }
        let mut u = self.base.clone();
        let joined = format!("{}{}", self.base.path().trim_end_matches('/'), full);
        u.set_path(&joined);
        if !query.is_empty() {
            let mut q = u.query_pairs_mut();
            for (k, v) in query {
                q.append_pair(k, v);
            }
        }
        Ok(u)
    }

    fn request(&self, method: Method, url: url::Url) -> reqwest::RequestBuilder {
        let mut r = self.http.request(method, url);
        if let Some(t) = &self.token {
            r = r.bearer_auth(t);
        }
        r
    }

    /// JSON call; `Value::Null` for an empty answer (204).
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        let mut r = self.request(method, self.url(path, query)?);
        if let Some(b) = body {
            r = r.json(b);
        }
        self.finish(r).await
    }

    pub async fn get(&self, path: &str, query: &[(String, String)]) -> Result<Value> {
        self.call(Method::GET, path, query, None).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::POST, path, &[], Some(body)).await
    }

    pub async fn patch(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::PATCH, path, &[], Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Result<Value> {
        self.call(Method::DELETE, path, &[], None).await
    }

    /// Upload a file as the raw request body, streamed from disk, with its SHA-256 in
    /// `X-Content-SHA256` (the server refuses the upload if what arrived differs) and its name in
    /// `X-Filename`.
    pub async fn upload(
        &self,
        path: &str,
        query: &[(String, String)],
        file: &Path,
        content_type: &str,
        extra_headers: &[(&str, String)],
    ) -> Result<Value> {
        let sha = sha256_file(file).await?;
        let f = tokio::fs::File::open(file)
            .await
            .with_context(|| format!("opening {}", file.display()))?;
        let len = f.metadata().await?.len();
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("upload")
            .to_string();
        let mut r = self
            .request(Method::POST, self.url(path, query)?)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header(reqwest::header::CONTENT_LENGTH, len)
            .header("x-content-sha256", sha)
            .header("x-filename", name);
        for (k, v) in extra_headers {
            r = r.header(*k, v);
        }
        r = r.body(reqwest::Body::from(f));
        self.finish(r).await
    }

    /// PUT raw bytes (one part of a multipart upload) with extra headers.
    pub async fn put_bytes(
        &self,
        path: &str,
        data: impl Into<reqwest::Body>,
        headers: &[(&str, String)],
    ) -> Result<Value> {
        let mut r = self
            .request(Method::PUT, self.url(path, &[])?)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
        for (k, v) in headers {
            r = r.header(*k, v);
        }
        self.finish(r.body(data)).await
    }

    /// POST with a JSON body and the raw answer (a file such as a zip).
    pub async fn post_bytes(&self, path: &str, body: &Value) -> Result<Vec<u8>> {
        let r = self.request(Method::POST, self.url(path, &[])?).json(body);
        self.finish_bytes(r).await
    }

    async fn finish(&self, r: reqwest::RequestBuilder) -> Result<Value> {
        let bytes = self.finish_bytes(r).await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())))
    }

    async fn finish_bytes(&self, r: reqwest::RequestBuilder) -> Result<Vec<u8>> {
        let resp = r
            .send()
            .await
            .map_err(|e| anyhow!("{}: {}", self.base, error_chain(&e)))?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("reading the answer")?;
        if status.is_success() {
            return Ok(bytes.to_vec());
        }
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let code = v["error"]["code"]
            .as_str()
            .unwrap_or_else(|| status.canonical_reason().unwrap_or("error"))
            .to_string();
        let message = v["error"]["message"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| {
                let t = String::from_utf8_lossy(&bytes);
                t.chars().take(300).collect()
            });
        Err(ApiError {
            status,
            code,
            message,
        }
        .into())
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        cur = c.source();
    }
    s
}

pub async fn sha256_file(p: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut f = tokio::fs::File::open(p)
        .await
        .with_context(|| format!("opening {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        assert_eq!(
            parse_server("mdm.example.com").unwrap().as_str(),
            "https://mdm.example.com/"
        );
        assert_eq!(
            parse_server("http://localhost:8080/").unwrap().as_str(),
            "http://localhost:8080/"
        );
        assert_eq!(
            parse_server("https://proxy.example/mdm/").unwrap().path(),
            "/mdm"
        );
        assert!(parse_server("ftp://x").is_err());
        assert!(parse_server("https://user:pw@x").is_err());
    }

    #[test]
    fn urls() {
        let c = Client::new("https://proxy.example/mdm", None, None).unwrap();
        assert_eq!(
            c.url("devices", &[("q".into(), "a b&c".into())])
                .unwrap()
                .as_str(),
            "https://proxy.example/mdm/api/v1/devices?q=a+b%26c"
        );
        assert_eq!(
            c.url("/healthz", &[]).unwrap().as_str(),
            "https://proxy.example/mdm/healthz"
        );
        assert!(c.url("devices/../../x", &[]).is_err());
        assert!(c.url("devices?x=1", &[]).is_err());
    }
}
