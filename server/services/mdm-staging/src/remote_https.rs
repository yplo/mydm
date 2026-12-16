// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How a remote staging machine talks to the server by itself (`/staging/v1`; docs/design/
//! network-edge-and-staging-sites.md, "Paired over HTTPS"): pairing with the setup file's token,
//! its certificate, fetching work, and sending results in parts that survive a broken connection.
//! The server is trusted through the pinned root CA, as an edge trusts it; what it sends is
//! believed only for its signature (`remote.rs`).

use crate::remote::{exclusive, export_into, import_work_into, results_name, Certificate, State};
use crate::Staging;
use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Largest work bundle taken over HTTPS (rows only, no files).
const MAX_WORK: u64 = 1 << 30;

/// A refusal by the server, with its message.
#[derive(Debug)]
struct Refused {
    status: u16,
    message: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server answered {} {}", self.status, self.message)
    }
}

impl std::error::Error for Refused {}

fn refused_with(e: &anyhow::Error, statuses: &[u16]) -> bool {
    e.downcast_ref::<Refused>()
        .is_some_and(|r| statuses.contains(&r.status))
}

/// The JSON of a good answer (`Null` without a body), or [`Refused`].
async fn answer(r: reqwest::Response) -> Result<Value> {
    let status = r.status();
    let b = r.bytes().await?;
    if status.is_success() {
        return Ok(if b.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&b)?
        });
    }
    let v: Value = serde_json::from_slice(&b).unwrap_or_default();
    Err(Refused {
        status: status.as_u16(),
        message: v["error"]["message"].as_str().unwrap_or("").to_string(),
    }
    .into())
}

fn url(server: &str, path: &str) -> String {
    format!("{}/staging/v1{path}", server.trim_end_matches('/'))
}

/// A new P-256 key (PKCS#8 PEM) and a CSR for it (the server sets the subject).
fn new_key_and_csr() -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    Ok((key.serialize_pem(), csr))
}

/// The server's certificate answer with the key it was made for; `None` without one.
fn certificate(v: &Value, key: String) -> Result<Option<Certificate>> {
    if !v.is_object() {
        return Ok(None);
    }
    let date = |k: &str| -> Result<DateTime<Utc>> {
        serde_json::from_value(v[k].clone()).with_context(|| format!("the certificate's {k}"))
    };
    let chain: Vec<&str> = v["certificate_chain"]
        .as_array()
        .context("no certificate chain")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    Ok(Some(Certificate {
        chain: chain.concat(),
        key,
        not_before: date("not_before")?,
        not_after: date("not_after")?,
    }))
}

/// Pair with the one-time token in `body` (the join request); the credential and, once the
/// server has a certificate authority for staging machines, the certificate go into the state.
pub(crate) async fn join(st: &mut State, dir: &Path, mut body: Value) -> Result<()> {
    let server = st.server_url.clone().context("no server address")?;
    let (key, csr) = new_key_and_csr()?;
    body["csr"] = json!(csr);
    let http = mdm_edge::tls::client(&server, st.ca_sha256.as_deref(), dir, None).await?;
    let r = http
        .post(url(&server, "/join"))
        .json(&body)
        .send()
        .await
        .context("cannot reach the server (without a connection to it: setup --offline)")?;
    let v = answer(r).await.context("the server refused to pair")?;
    ensure!(
        v["staging_id"] == json!(st.staging_id),
        "the server paired this as another machine"
    );
    let credential = v["credential"]
        .as_str()
        .context("no credential in the answer")?;
    st.credential = Some(credential.into());
    // The credential first: the token is used up now, whatever the certificate looks like.
    st.save(dir)?;
    st.certificate = certificate(&v["certificate"], key)?;
    st.save(dir)
}

/// The server as this machine reaches it: pinned HTTPS, signed in by certificate, else by its
/// credential.
struct Server {
    http: reqwest::Client,
    base: String,
    bearer: Option<String>,
}

impl Server {
    async fn new(st: &State, dir: &Path) -> Result<Server> {
        let base = st
            .server_url
            .clone()
            .context("this machine was set up without a connection to the server")?;
        let credential = st
            .credential
            .clone()
            .context("this machine isn't paired yet: run setup")?;
        // An expired certificate (the machine was off for long) is no use: the credential is.
        let now = Utc::now();
        let cert = st
            .certificate
            .as_ref()
            .filter(|c| base.starts_with("https://") && now >= c.not_before && now < c.not_after);
        let identity = cert.map(|c| (c.chain.as_str(), c.key.as_str()));
        Ok(Server {
            http: mdm_edge::tls::client(&base, st.ca_sha256.as_deref(), dir, identity).await?,
            bearer: cert.is_none().then_some(credential),
            base,
        })
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        let r = self.http.request(method, url(&self.base, path));
        match &self.bearer {
            Some(b) => r.bearer_auth(b),
            None => r,
        }
    }

    async fn get(&self, path: &str) -> Result<Value> {
        answer(self.request(Method::GET, path).send().await?).await
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        answer(self.request(Method::POST, path).json(body).send().await?).await
    }

    /// Fetch work into `file` unless it is what `etag` names. `Some(tag)` when there was some.
    async fn work(&self, etag: Option<&str>, file: &Path) -> Result<Option<Option<String>>> {
        use futures_util::StreamExt;
        use tokio::io::AsyncWriteExt;
        let mut r = self.request(Method::GET, "/work");
        if let Some(t) = etag {
            r = r.header("if-none-match", format!("\"{t}\""));
        }
        let r = r.send().await?;
        if r.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !r.status().is_success() {
            answer(r).await?;
            bail!("no work bundle in the answer");
        }
        let tag = r
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim_matches('"').to_string());
        let mut out = tokio::fs::File::create(file).await?;
        let mut body = r.bytes_stream();
        let mut n = 0u64;
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            n += chunk.len() as u64;
            ensure!(
                n <= MAX_WORK,
                "the work bundle is larger than {MAX_WORK} bytes"
            );
            out.write_all(&chunk).await?;
        }
        out.flush().await?;
        Ok(Some(tag))
    }

    /// Send a results bundle in the server's parts, going on where an earlier try stopped.
    async fn send(&self, file: &Path) -> Result<Value> {
        let size = tokio::fs::metadata(file).await?.len();
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("results.tar")
            .to_string();
        let open = self.get("/results/uploads").await?;
        let found = open["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|u| u["size"] == json!(size) && u["filename"] == json!(name))
            .cloned();
        let up = match found {
            Some(u) => u,
            None => {
                let f = file.to_path_buf();
                let sha = tokio::task::spawn_blocking(move || mdm_bundle::parts::file_sha256(&f))
                    .await??;
                let body = json!({ "size": size, "sha256": sha, "filename": name });
                self.post("/results/uploads", &body).await?
            }
        };
        let id = up["id"].as_str().context("the server sent no upload id")?;
        let part_size = up["part_size"]
            .as_u64()
            .filter(|p| *p > 0)
            .context("the server sent no part size")?;
        let have: Vec<u64> = up["received"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_u64)
            .collect();
        for n in 0..mdm_bundle::parts::count(size, part_size) {
            if have.contains(&n) {
                continue;
            }
            let len = mdm_bundle::parts::len(size, part_size, n).unwrap_or(0);
            let sha = part_sha256(file, n * part_size, len).await?;
            let body = tokio_util::io::ReaderStream::with_capacity(
                part(file, n * part_size, len).await?,
                1 << 18,
            );
            let put = self
                .request(Method::PUT, &format!("/results/uploads/{id}/parts/{n}"))
                .header("mdm-part-sha256", sha)
                .header("content-length", len)
                .body(reqwest::Body::wrap_stream(body));
            answer(put.send().await?).await?;
        }
        self.post(&format!("/results/uploads/{id}/complete"), &json!({}))
            .await
    }
}

/// `len` bytes of the file from `offset`.
async fn part(
    file: &Path,
    offset: u64,
    len: u64,
) -> std::io::Result<tokio::io::Take<tokio::fs::File>> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut f = tokio::fs::File::open(file).await?;
    f.seek(std::io::SeekFrom::Start(offset)).await?;
    Ok(f.take(len))
}

async fn part_sha256(file: &Path, offset: u64, len: u64) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut r = part(file, offset, len).await?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let k = r.read(&mut buf).await?;
        if k == 0 {
            return Ok(hex::encode(h.finalize()));
        }
        h.update(&buf[..k]);
    }
}

/// Renew the certificate at 70 % of its lifetime, with a new key (or get the first one, once the
/// server has a certificate authority for staging machines).
async fn renew_if_due(st: &mut State, dir: &Path) -> Result<()> {
    let https = st
        .server_url
        .as_deref()
        .is_some_and(|s| s.starts_with("https://"));
    let fresh = st
        .certificate
        .as_ref()
        .is_some_and(|c| Utc::now() < c.not_before + (c.not_after - c.not_before) * 7 / 10);
    if !https || fresh {
        return Ok(());
    }
    let (key, csr) = new_key_and_csr()?;
    let server = Server::new(st, dir).await?;
    match server
        .post("/certificate/renew", &json!({ "csr": csr }))
        .await
    {
        Ok(v) => {
            st.certificate = certificate(&v, key)?;
            st.save(dir)?;
            tracing::info!("staging certificate issued");
            Ok(())
        }
        // No certificate authority for staging machines: the credential stays in use.
        Err(e) if refused_with(&e, &[404]) => Ok(()),
        Err(e) => Err(e),
    }
}

/// One exchange over HTTPS: take in new work, then send what is new here. A bundle whose
/// sending broke off is finished first, part by part; one the server refuses is made anew.
pub async fn sync(staging: &Staging, dir: &Path) -> Result<Value> {
    let _one = exclusive(&staging.pool).await?;
    let mut st = State::load(dir)?;
    if let Err(e) = renew_if_due(&mut st, dir).await {
        tracing::warn!(error = %format!("{e:#}"), "certificate renewal failed; trying again next time");
    }
    let server = Server::new(&st, dir).await?;
    let out = dir.join("sending");
    std::fs::create_dir_all(&out)?;

    // Did the last bundle arrive although its answer was lost?
    let status = server.get("/status").await?;
    // Used from the next exchange on.
    if let Err(e) = mdm_edge::tls::learn_roots(&server.base, dir, &status["server_roots"]).await {
        tracing::warn!(error = %format!("{e:#}"), "the server's root CAs were not updated");
    }
    if let Some(n) = status["last_results_number"].as_u64() {
        if st.waiting.iter().any(|s| s.number <= n) {
            st.acknowledged(n);
            st.save(dir)?;
        }
    }

    let file = dir.join("work.tar");
    let mut taken_in = Value::Null;
    if let Some(tag) = server.work(st.work_etag.as_deref(), &file).await? {
        let r = import_work_into(&mut st, &staging.pool, dir, &file).await;
        let _ = std::fs::remove_file(&file);
        taken_in = r.context("the work bundle was refused")?["number"].clone();
        st.work_etag = tag;
        st.save(dir)?;
    }

    // The newest bundle not yet taken, if its file is still there; older ones are part of it.
    let pending = st.waiting.last().and_then(|s| {
        let f = out.join(results_name(&st, s.number));
        f.exists().then_some((s.number, f))
    });
    let next = match pending {
        Some(p) => Some(p),
        None => {
            // A bundle whose file is gone can't arrive any more.
            st.waiting.clear();
            export_into(&mut st, staging, dir, &out, false).await?
        }
    };
    for e in std::fs::read_dir(&out)?.flatten() {
        if next.as_ref().is_none_or(|(_, f)| *f != e.path()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let mut sent = Value::Null;
    if let Some((number, f)) = next {
        match server.send(&f).await {
            Ok(_) => {
                st.acknowledged(number);
                st.save(dir)?;
                let _ = std::fs::remove_file(&f);
                sent = json!(number);
            }
            Err(e) => {
                // Refused for what it is: the next round makes another. A broken connection or a
                // busy server keeps the file, and the parts that arrived.
                if refused_with(&e, &[400, 409, 413]) {
                    let _ = std::fs::remove_file(&f);
                    st.waiting.retain(|s| s.number != number);
                    st.save(dir)?;
                }
                return Err(e.context(format!("sending results bundle {number}")));
            }
        }
    }
    Ok(json!({ "work_taken_in": taken_in, "results_sent": sent }))
}
