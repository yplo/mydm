// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pass-through downloads on the device API (PLAN.md, "Pass-through downloads (proxy instead of
//! storing)"): a blob that lives upstream (`content_blobs.location = 'upstream'`) is fetched
//! through staging's fetch endpoint (`MDM_STAGING_FETCH_URL`, key `MDM_STAGING_FETCH_KEY`; only
//! staging reaches the internet) into a bounded cache on disk (`<content dir>/pass-through`,
//! setting `content.pass_through_cache_gb`).
//!
//! The first request starts the download; it and every request for the same hash while it runs
//! read the file as it grows, so a group installing a package at once fetches it from the internet
//! once, and byte ranges are answered from the growing file. An item is kept only when its size
//! and SHA-256 match; devices check the hash themselves anyway.

use http_body_util::BodyExt;
use hyper::body::Bytes;
use sha2::Digest;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;
use uuid::Uuid;

/// How far a download got: bytes written, and its end (`Ok` = complete and checked).
#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub written: u64,
    pub done: Option<Result<(), String>>,
}

pub struct PassThrough {
    staging: SocketAddr,
    key: String,
    dir: PathBuf,
    inflight: Mutex<HashMap<String, watch::Receiver<Progress>>>,
}

/// Where the bytes of a blob come from.
pub enum Source {
    /// Complete on disk (content store or cache).
    File(tokio::fs::File),
    /// Being downloaded: the part file and its progress.
    Growing {
        path: PathBuf,
        size: u64,
        rx: watch::Receiver<Progress>,
    },
}

impl PassThrough {
    /// `url`: `http://127.0.0.1:<port>` (loopback only); `dir`: the cache directory.
    pub fn new(url: &str, key: String, dir: PathBuf) -> anyhow::Result<PassThrough> {
        let addr: SocketAddr = url
            .strip_prefix("http://")
            .unwrap_or(url)
            .trim_end_matches('/')
            .parse()
            .map_err(|_| {
                anyhow::anyhow!("MDM_STAGING_FETCH_URL: http://<loopback address>:<port>")
            })?;
        anyhow::ensure!(
            addr.ip().is_loopback(),
            "MDM_STAGING_FETCH_URL must be a loopback address"
        );
        anyhow::ensure!(
            key.len() >= 32,
            "MDM_STAGING_FETCH_KEY: at least 32 characters"
        );
        std::fs::create_dir_all(&dir)?;
        Ok(PassThrough {
            staging: addr,
            key,
            dir,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    fn done_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(sha256)
    }

    fn part_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.part"))
    }

    /// The blob's bytes: from the cache, from a download already running, or from a new one.
    /// `cache_bytes`: the cache's size limit, applied when a download completes.
    pub async fn open(
        self: &Arc<Self>,
        tenant_id: Uuid,
        sha256: &str,
        size: u64,
        cache_bytes: u64,
    ) -> std::io::Result<Source> {
        let rx = {
            let mut map = self.inflight.lock().expect("pass-through map");
            match map.get(sha256) {
                Some(rx) => Some(rx.clone()),
                None => {
                    if let Ok(f) = std::fs::File::open(self.done_path(sha256)) {
                        // Recently used items stay longest (eviction by modification time).
                        let _ = std::fs::File::options()
                            .write(true)
                            .open(self.done_path(sha256))
                            .and_then(|w| w.set_modified(std::time::SystemTime::now()));
                        return Ok(Source::File(tokio::fs::File::from_std(f)));
                    }
                    let (tx, rx) = watch::channel(Progress::default());
                    // Created before anyone reads it.
                    std::fs::File::create(self.part_path(sha256))?;
                    map.insert(sha256.to_string(), rx.clone());
                    let me = self.clone();
                    let sha = sha256.to_string();
                    tokio::spawn(async move {
                        let r = me.download(tenant_id, &sha, size, &tx).await;
                        match &r {
                            Ok(()) => {
                                let _ =
                                    tokio::fs::rename(me.part_path(&sha), me.done_path(&sha)).await;
                                me.evict(cache_bytes, &sha);
                            }
                            Err(e) => {
                                tracing::warn!(sha256 = %sha, error = %e, "pass-through download failed");
                                let _ = tokio::fs::remove_file(me.part_path(&sha)).await;
                            }
                        }
                        me.inflight.lock().expect("pass-through map").remove(&sha);
                        tx.send_modify(|p| p.done = Some(r));
                    });
                    Some(rx)
                }
            }
        };
        let rx = rx.expect("set above");
        Ok(Source::Growing {
            path: self.part_path(sha256),
            size,
            rx,
        })
    }

    /// Fetch from staging into the part file, publishing progress.
    async fn download(
        &self,
        tenant_id: Uuid,
        sha256: &str,
        size: u64,
        tx: &watch::Sender<Progress>,
    ) -> Result<(), String> {
        let stream = tokio::net::TcpStream::connect(self.staging)
            .await
            .map_err(|x| err("staging", x))?;
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|x| err("staging", x))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = hyper::Request::get(format!("/fetch/v1/{tenant_id}/{sha256}"))
            .header("host", self.staging.to_string())
            .header("mdm-staging-key", &self.key)
            .body(http_body_util::Empty::<Bytes>::new())
            .map_err(|x| err("request", x))?;
        let resp = send
            .send_request(req)
            .await
            .map_err(|x| err("staging", x))?;
        if resp.status() != hyper::StatusCode::OK {
            return Err(format!("staging answered {}", resp.status()));
        }
        let mut body = resp.into_body();
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(self.part_path(sha256))
            .await
            .map_err(|x| err("cache", x))?;
        let mut hash = sha2::Sha256::new();
        let mut written = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|x| err("upstream", x))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            written += data.len() as u64;
            if written > size {
                return Err("larger than the checked file".into());
            }
            hash.update(&data);
            f.write_all(&data).await.map_err(|x| err("cache", x))?;
            f.flush().await.map_err(|x| err("cache", x))?;
            tx.send_modify(|p| p.written = written);
        }
        if written != size || hex::encode(hash.finalize()) != sha256 {
            return Err("the upstream file doesn't match the checked one".into());
        }
        f.sync_all().await.map_err(|x| err("cache", x))?;
        Ok(())
    }

    /// Drop the least recently used complete items until the cache fits `limit` bytes (never
    /// the one just finished while it alone is larger, so the requests reading it complete).
    fn evict(&self, limit: u64, keep: &str) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut items: Vec<(std::time::SystemTime, u64, PathBuf, bool)> = rd
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_name().to_string_lossy().ends_with(".part"))
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                let name = e.file_name().to_string_lossy().to_string();
                Some((m.modified().ok()?, m.len(), e.path(), name == keep))
            })
            .collect();
        let mut total: u64 = items.iter().map(|i| i.1).sum();
        items.sort_by_key(|i| (i.3, i.0));
        for (_, len, path, is_keep) in items {
            if total <= limit {
                break;
            }
            if is_keep && limit > 0 {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total -= len;
            }
        }
    }

    /// The cache directory (tests).
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Read `len` bytes from `start` of a source as a body stream. A growing file is read as it
/// fills; a failed download ends the stream with an error.
pub fn stream(
    source: Source,
    start: u64,
    len: u64,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send {
    struct St {
        file: Option<tokio::fs::File>,
        path: Option<PathBuf>,
        rx: Option<watch::Receiver<Progress>>,
        size: u64,
        seeked: bool,
        pos: u64,
        end: u64,
    }
    let (file, path, rx, size) = match source {
        Source::File(f) => (Some(f), None, None, 0),
        Source::Growing { path, size, rx } => (None, Some(path), Some(rx), size),
    };
    let st = St {
        file,
        path,
        rx,
        size,
        seeked: false,
        pos: start,
        end: start + len,
    };
    let fail = |e: std::io::Error, st: St| Some((Err(e), St { pos: st.end, ..st }));
    futures_util::stream::unfold(st, move |mut st| async move {
        if st.pos >= st.end {
            return None;
        }
        if st.file.is_none() {
            // The part file, or the finished one if it was renamed meanwhile.
            let p = st.path.clone().expect("growing source has a path");
            let f = match tokio::fs::File::open(&p).await {
                Ok(f) => f,
                Err(_) => match tokio::fs::File::open(p.with_extension("")).await {
                    Ok(f) => f,
                    Err(e) => return fail(e, st),
                },
            };
            st.file = Some(f);
        }
        if !st.seeked {
            let pos = st.pos;
            if let Err(e) = st
                .file
                .as_mut()
                .expect("opened")
                .seek(std::io::SeekFrom::Start(pos))
                .await
            {
                return fail(e, st);
            }
            st.seeked = true;
        }
        loop {
            // How much is on disk: all of it, or what the download wrote so far.
            let avail = match &st.rx {
                None => st.end,
                Some(rx) => {
                    let p = rx.borrow().clone();
                    match p.done {
                        Some(Err(e)) => return fail(std::io::Error::other(e), st),
                        Some(Ok(())) => st.end,
                        // The last byte waits until the download is checked, so a file that
                        // doesn't match ends with an error rather than complete.
                        None => p.written.min(st.size.saturating_sub(1)),
                    }
                }
            };
            if avail > st.pos {
                let want = (avail.min(st.end) - st.pos).min(64 * 1024) as usize;
                let mut buf = vec![0u8; want];
                match st.file.as_mut().expect("opened").read(&mut buf).await {
                    Ok(0) => {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        continue;
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        st.pos += n as u64;
                        return Some((Ok(Bytes::from(buf)), st));
                    }
                    Err(e) => return fail(e, st),
                }
            }
            let rx = st.rx.as_mut().expect("only a growing source waits");
            if rx.changed().await.is_err() && rx.borrow().done.is_none() {
                return fail(std::io::Error::other("download stopped"), st);
            }
        }
    })
}

/// An error message naming what failed.
fn err(what: &str, x: impl std::fmt::Display) -> String {
    format!("{what}: {x}")
}
