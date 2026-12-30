// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Containers on a device and whether their image has an update (docs/design/
//! helm-and-container-updates.md, "Finding updates"): each container's image is matched with the
//! tracked images of the same address, and what the device pulled (the registry digests of its
//! image) with what the tracked tag or pattern names now. Nothing changes on devices.
//!
//! - A tracked image that follows one tag (`latest`) is new when the tag names another digest
//!   than the device's; one that follows a pattern (`17.x`) is new when a newer tag of that shape
//!   is listed, or the same tag now names another digest.
//! - A container whose engine sent no registry digest (an older agent, or an image built or
//!   loaded on the device) is `not_reported` where the answer needs it, never "up to date".
//! - Kubernetes pods are left out: their images belong to Helm apps or someone's manifests.
//! - A container MyDM updated runs an image loaded from the content store, which has no registry
//!   digest: it is matched by its image ID, the digest of the image's configuration, which staging
//!   records for every version it downloaded.
//! - **Manage** puts a container into a policy as `linux.container_update@1` ("Containers"), on
//!   no version: publishing it changes nothing until rollouts bring an approved one. It also
//!   asks staging to download the tracked image for the device's processor.

use crate::app_family::{self, WhoseCopy};
use crate::helm_apps::{device, section};
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::container_update::{Update, TYPE_NAME};
use mdm_core::containers::{Container, Image};
use mdm_core::image_ref::{is_digest, ImageRef};
use mdm_core::platform::Platform;
use mdm_core::policy::Setting;
use mdm_db::app_updates;
use mdm_db::audit;
use mdm_feeds::oci::{version_digest, Follow};
use mdm_feeds::{version, FeedKind};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use uuid::Uuid;

/// What is known about a container's image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageStatus {
    /// A tracked image names something newer than the device runs.
    UpdateAvailable,
    UpToDate,
    /// Tracked, but the device sent no registry digest to compare.
    NotReported,
    /// Tracked, but staging hasn't listed a version of it yet.
    Waiting,
    /// Tracked images of this address follow other tags.
    OtherTag,
    /// No tracked image of this address.
    NotTracked,
    /// Built or loaded on the device, or not a registry name: no registry has it.
    Local,
}

/// A tracked image that may be where a container's image comes from.
#[derive(Debug, Serialize)]
pub struct ImageSource {
    pub source_id: Uuid,
    /// The app in the catalog.
    pub app_id: Uuid,
    pub feed_name: String,
    /// The registry and repository in full.
    pub address: Option<String>,
    pub copy: Option<WhoseCopy>,
    /// The tag or pattern it follows (`latest`, `17.x`).
    pub follows: String,
    /// Whether it follows the container's tag: only then it says anything about the container.
    pub applies: bool,
    /// The newest listed version: a tag for a pattern, `<time>+<digest>` for one tag.
    pub newest_version: Option<String>,
    /// What that version's tag names.
    pub newest_digest: Option<String>,
    /// The app's version as the image labels it (`org.opencontainers.image.version`).
    pub newest_label: Option<String>,
    pub approved_version: Option<String>,
    /// `None`: it doesn't apply, or the device's digest isn't reported.
    pub update_available: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DeviceContainerImage {
    pub engine: String,
    pub name: String,
    /// The image as the container names it.
    pub image: Option<String>,
    /// Its registry and repository in full (`docker.io/library/nginx`).
    pub address: Option<String>,
    pub tag: Option<String>,
    /// For **Track**: the registry's host and the repository, and what to follow for this tag
    /// (`Follow::suggest`). Absent for a local image.
    pub track: Option<TrackHint>,
    pub state: Option<String>,
    /// The registry digests the device holds for the image (`sha256:…`).
    pub digests: Vec<String>,
    pub status: ImageStatus,
    /// Tracked images of this address, the publisher's own first.
    pub sources: Vec<ImageSource>,
    /// The Compose project the container belongs to, as the device reports it.
    pub project: Option<String>,
    /// The setting of the device's policies that updates this container.
    pub managed_by: Option<String>,
    /// Whether **Manage** can take it: Docker or rootful Podman, a registry image, no Kubernetes.
    pub manageable: bool,
}

/// How to track a container's image.
#[derive(Debug, Serialize)]
pub struct TrackHint {
    /// `docker.io`, `ghcr.io`.
    pub registry: String,
    /// `library/nginx`.
    pub repository: String,
    /// `latest`, `17.x-alpine`.
    pub follow: String,
}

#[derive(Debug, Serialize)]
pub struct DeviceContainerImages {
    /// Whether the device's agent updates containers (it lists `linux.container_update@1`).
    pub can_manage: bool,
    pub items: Vec<DeviceContainerImage>,
}

/// The digests one version names: its own (one tag) and what staging read (a pattern's tag, the
/// list of platforms and each platform's manifest, since engines keep either).
fn digests_of(version: &str, resolved: Option<&serde_json::Value>) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = version_digest(version).into_iter().collect();
    if let Some(image) = resolved.map(|r| &r["image"]) {
        out.extend(image["digest"].as_str().map(str::to_string));
        // The image's ID once staging downloaded it: what a device that loaded it holds.
        out.extend(image["image_id"].as_str().map(str::to_string));
        // Docker's containerd image store names a loaded image by its manifest.
        out.extend(image["manifest"].as_str().map(str::to_string));
        for p in image["platforms"].as_array().into_iter().flatten() {
            out.extend(p["digest"].as_str().map(str::to_string));
        }
    }
    out.retain(|d| is_digest(d));
    out
}

/// Whether a newer image is out for a container on `tag` holding `have`, from a tracked image that
/// follows `follow` and whose newest listed version is `newest`. `None`: the device's digest
/// would decide it and isn't reported.
fn judge(
    follow: &Follow,
    tag: &str,
    have: &BTreeSet<String>,
    newest: &str,
    newest_digests: &BTreeSet<String>,
) -> Option<bool> {
    let moved = || (!have.is_empty()).then(|| have.is_disjoint(newest_digests));
    match follow {
        Follow::Tag(_) => moved(),
        Follow::Newest(_) => match version::compare(tag, newest) {
            Ordering::Less => Some(true),
            Ordering::Greater => Some(false),
            // The same tag: pushed again only if it names another digest now. Not read yet: as far
            // as anyone knows, the same.
            Ordering::Equal if newest_digests.is_empty() => Some(false),
            Ordering::Equal => moved(),
        },
    }
}

/// Whether `follow` says anything about a container on `tag`.
fn applies(follow: &Follow, tag: &str) -> bool {
    match follow {
        Follow::Tag(t) => t == tag,
        Follow::Newest(p) => p.matches(tag).is_some(),
    }
}

/// The device's digests of an image at `address`: from the names that are that address.
fn held(image: Option<&Image>, address: &str) -> BTreeSet<String> {
    image
        .into_iter()
        .flat_map(|i| &i.digests)
        .filter_map(|d| {
            let (name, digest) = d.split_once('@')?;
            let same = ImageRef::parse(name).is_some_and(|r| r.address() == address);
            (same && is_digest(digest)).then(|| digest.to_string())
        })
        .collect()
}

/// `GET /api/v1/devices/{id}/container-images`: the device's containers outside Kubernetes, with
/// the tracked images they can be updated from.
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceContainerImages>> {
    let d = device(&st, id).await?;
    let settings =
        crate::effective::group_settings(&st, d.device_group_id, Platform::Linux).await?;
    let mut inv = section(&st, id, mdm_core::containers::SECTION)
        .await?
        .unwrap_or_default();
    // Each list on its own: an entry this server can't read must not hide the others.
    let containers: Vec<Container> =
        serde_json::from_value(inv["containers"].take()).unwrap_or_default();
    let images: Vec<Image> = serde_json::from_value(inv["images"].take()).unwrap_or_default();
    let tracked: Vec<app_updates::Source> = app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| FeedKind::parse(&s.feed_kind) == FeedKind::Oci)
        .collect();
    let mut newest_of = std::collections::HashMap::new();
    let mut items = vec![];
    for k in containers.into_iter().filter(|k| k.namespace.is_none()) {
        let name = k.image.as_deref().and_then(ImageRef::parse);
        let address = name.as_ref().map(ImageRef::address);
        let tag = name.as_ref().and_then(|r| r.tag.clone()).or_else(|| {
            name.as_ref()
                .filter(|r| r.digest.is_none())
                .map(|_| "latest".into())
        });
        let image = images
            .iter()
            .find(|i| i.engine == k.engine && Some(&i.id) == k.image_id.as_ref());
        let mut have = address
            .as_deref()
            .map(|a| held(image, a))
            .unwrap_or_default();
        have.extend(k.image_id.clone().filter(|i| is_digest(i)));
        let mut sources = vec![];
        for s in tracked.iter().filter(|s| {
            address.is_some()
                && mdm_feeds::oci::address(&s.feed_url, &s.package_id).as_deref()
                    == address.as_deref()
        }) {
            let Ok(follow) = Follow::of(&s.prefs) else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(e) = newest_of.entry(s.id) {
                let newest = app_updates::upstream_versions(&st.pool, st.tenant_id, s.id)
                    .await?
                    .into_iter()
                    .filter(|v| v.listed && !matches!(v.status.as_str(), "rejected" | "withdrawn"))
                    .max_by(|x, y| version::compare(&x.version, &y.version));
                e.insert(newest);
            }
            let newest = newest_of[&s.id].as_ref();
            let newest_digests = newest
                .map(|n| digests_of(&n.version, n.resolved.as_ref()))
                .unwrap_or_default();
            let on = tag.as_deref().is_some_and(|t| applies(&follow, t));
            let update_available = match (on, newest, tag.as_deref()) {
                (true, Some(n), Some(t)) => judge(&follow, t, &have, &n.version, &newest_digests),
                _ => None,
            };
            let resolved = newest.and_then(|n| n.resolved.as_ref());
            sources.push(ImageSource {
                source_id: s.id,
                app_id: s.app_id,
                feed_name: s.feed_name.clone(),
                copy: address
                    .as_deref()
                    .and_then(|a| app_family::copy_of(FeedKind::Oci, a)),
                address: address.clone(),
                follows: s.prefs["follow"].as_str().unwrap_or("latest").to_string(),
                applies: on,
                newest_digest: resolved
                    .and_then(|r| r["image"]["digest"].as_str().map(str::to_string))
                    .or_else(|| newest.and_then(|n| version_digest(&n.version))),
                newest_label: resolved
                    .and_then(|r| r["image"]["version"].as_str().map(str::to_string)),
                newest_version: newest.map(|n| n.version.clone()),
                approved_version: s.approved_version.clone(),
                update_available,
            });
        }
        sources.sort_by_key(|s| (!s.applies, s.copy != Some(WhoseCopy::Official)));
        let status = match sources.iter().find(|s| s.applies) {
            _ if name.as_ref().is_none_or(ImageRef::is_local) => ImageStatus::Local,
            Some(s) if s.newest_version.is_none() => ImageStatus::Waiting,
            Some(s) => match s.update_available {
                Some(true) => ImageStatus::UpdateAvailable,
                Some(false) => ImageStatus::UpToDate,
                None => ImageStatus::NotReported,
            },
            None if sources.is_empty() => ImageStatus::NotTracked,
            None => ImageStatus::OtherTag,
        };
        let track = name.as_ref().filter(|r| !r.is_local()).map(|r| TrackHint {
            registry: r.registry.clone(),
            repository: r.repository.clone(),
            follow: Follow::suggest(tag.as_deref().unwrap_or("latest")),
        });
        let managed_by = settings
            .iter()
            .filter(|s| s.type_name() == TYPE_NAME)
            .find(|s| {
                Update::of(&s.value)
                    .is_ok_and(|u| u.name == k.name && u.engine.as_str() == k.engine)
            })
            .map(|s| s.id.clone());
        let manageable = matches!(k.engine.as_str(), "docker" | "podman")
            && name
                .as_ref()
                .is_some_and(|r| !r.is_local() && r.digest.is_none());
        items.push(DeviceContainerImage {
            project: k.project.clone(),
            managed_by,
            manageable,
            track,
            engine: k.engine,
            name: k.name,
            image: k.image,
            address,
            tag,
            state: k.state,
            digests: have.into_iter().collect(),
            status,
            sources,
        });
    }
    Ok(Json(DeviceContainerImages {
        can_manage: can_manage(&st, id).await?,
        items,
    }))
}

async fn can_manage(st: &AppState, device: Uuid) -> ApiResult<bool> {
    Ok(section(st, device, "mdm")
        .await?
        .and_then(|v| {
            let types = v["setting_types"].as_array()?;
            Some(types.iter().any(|t| t == SETTING))
        })
        .unwrap_or(false))
}

const SETTING: &str = "linux.container_update@1";

#[derive(Deserialize)]
pub struct Manage {
    /// `docker` or `podman`, as the device's Containers section names the engine.
    engine: String,
    /// The container's name.
    name: String,
    /// The tracked image its updates come from.
    source_id: Uuid,
    policy_id: Uuid,
    #[serde(default)]
    health_seconds: Option<u32>,
    #[serde(default)]
    edit_compose: bool,
    /// Off: the old image goes once the new container proved itself.
    #[serde(default)]
    remove_old_image: bool,
}

/// A container put into a policy, published as `version`.
#[derive(Serialize)]
pub struct Managed {
    pub policy_id: Uuid,
    pub version: i64,
    pub setting_id: String,
    /// The platform staging downloads the tracked image for.
    pub platform: String,
}

/// `POST /api/v1/devices/{id}/container-images/manage`: publish the policy's next version with the
/// container in it, and have staging download the tracked image for the device's processor.
pub async fn manage(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Manage>,
) -> ApiResult<(StatusCode, Json<Managed>)> {
    device(&st, id).await?;
    if !can_manage(&st, id).await? {
        return Err(ApiError::Conflict(
            "this device's agent can't update containers yet: update the agent first".into(),
        ));
    }
    let mut inv = section(&st, id, mdm_core::containers::SECTION)
        .await?
        .unwrap_or_default();
    let containers: Vec<Container> =
        serde_json::from_value(inv["containers"].take()).unwrap_or_default();
    let engines: Vec<mdm_core::containers::Engine> =
        serde_json::from_value(inv["engines"].take()).unwrap_or_default();
    let k = containers
        .into_iter()
        .find(|k| k.engine == b.engine && k.name == b.name && k.namespace.is_none())
        .ok_or(ApiError::NotFound)?;
    if !matches!(k.engine.as_str(), "docker" | "podman") {
        return Err(ApiError::Conflict(
            "MyDM updates containers of the device's own Docker or Podman (as root) only".into(),
        ));
    }
    let image = k.image.clone().unwrap_or_default();
    let name = ImageRef::parse(&image)
        .filter(|r| !r.is_local() && r.digest.is_none())
        .ok_or_else(|| {
            ApiError::Conflict(format!(
                "{image} is no registry image with a tag: MyDM has nothing to update it from"
            ))
        })?;
    let platform = engines
        .iter()
        .find(|e| e.key == k.engine)
        .and_then(|e| e.arch.as_deref())
        .and_then(mdm_feeds::oci_archive::platform_for)
        .ok_or_else(|| {
            ApiError::Conflict("the device doesn't say which processor its engine runs on".into())
        })?;
    let src = app_updates::source(&st.pool, st.tenant_id, b.source_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if FeedKind::parse(&src.feed_kind) != FeedKind::Oci
        || mdm_feeds::oci::address(&src.feed_url, &src.package_id).as_deref()
            != Some(name.address().as_str())
    {
        return Err(ApiError::BadRequest(format!(
            "`source_id` is not a tracked image of {}",
            name.address()
        )));
    }
    let follow = Follow::of(&src.prefs).map_err(ApiError::BadRequest)?;
    let tag = name.tag.clone().unwrap_or_else(|| "latest".into());
    if !applies(&follow, &tag) {
        return Err(ApiError::Conflict(format!(
            "the tracked image follows {}, which says nothing about the tag {tag}",
            src.prefs["follow"].as_str().unwrap_or("latest")
        )));
    }
    match src.prefs["platform"].as_str() {
        Some(p) if p != platform => {
            return Err(ApiError::Conflict(format!(
                "this tracked image is downloaded for {p}: track the image once more for {platform}"
            )))
        }
        _ => {}
    }
    let mut value = json!({"engine": k.engine, "name": k.name, "image": image,
        "mdm": {"app_id": src.app_id}});
    if let Some(h) = b.health_seconds {
        value["health_seconds"] = json!(h);
    }
    if b.edit_compose {
        value["edit_compose"] = json!(true);
    }
    if b.remove_old_image {
        value["keep_old_image"] = json!(false);
    }
    Update::of(&value).map_err(ApiError::BadRequest)?;
    let setting_id = format!("container-{}-{}", k.engine, k.name);

    mdm_db::policies::get(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    let latest = mdm_db::policies::versions(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .into_iter()
        .next();
    let mut settings = match latest {
        Some(v) => crate::app_updates::payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    if settings.iter().any(|s| {
        s.type_name() == TYPE_NAME
            && s.value["name"] == value["name"]
            && s.value["engine"] == value["engine"]
    }) {
        return Err(ApiError::Conflict(
            "this policy already updates this container".into(),
        ));
    }
    settings.push(Setting {
        setting_type: SETTING.into(),
        id: setting_id.clone(),
        platforms: vec![Platform::Linux],
        scope: Default::default(),
        value,
    });
    if src.prefs["platform"].as_str() != Some(platform) {
        let mut prefs = src.prefs.clone();
        if !prefs.is_object() {
            prefs = json!({});
        }
        prefs["platform"] = json!(platform);
        app_updates::platform_changed(&mut tx, st.tenant_id, src.id, Some(platform)).await?;
        app_updates::update_source(
            &mut tx,
            st.tenant_id,
            src.id,
            None,
            None,
            None,
            None,
            Some(&prefs),
            false,
        )
        .await?;
    }
    let actor = crate::rbac::actor();
    let published =
        crate::policy::sign_policy_version(&st, &mut tx, b.policy_id, settings, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "container_update.managed",
        &format!("device:{id}"),
        json!({"policy_id": b.policy_id, "version": published.version, "setting_id": setting_id,
               "app_source": src.id, "image": image, "platform": platform}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(Managed {
            policy_id: b.policy_id,
            version: published.version,
            setting_id,
            platform: platform.into(),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn set(list: &[String]) -> BTreeSet<String> {
        list.iter().cloned().collect()
    }

    #[test]
    fn one_tag_is_new_when_it_names_another_digest() {
        let f = Follow::parse(Some("latest")).unwrap();
        let newest = set(&[d('a'), d('b')]);
        assert_eq!(
            judge(&f, "latest", &set(&[d('b')]), "v", &newest),
            Some(false)
        );
        assert_eq!(
            judge(&f, "latest", &set(&[d('c')]), "v", &newest),
            Some(true)
        );
        // An older agent, or an image built on the device: never "up to date".
        assert_eq!(judge(&f, "latest", &BTreeSet::new(), "v", &newest), None);
    }

    #[test]
    fn a_pattern_compares_tags_and_then_digests() {
        let f = Follow::parse(Some("17.x")).unwrap();
        let none = BTreeSet::new();
        assert_eq!(judge(&f, "17.1", &none, "17.2", &none), Some(true));
        assert_eq!(judge(&f, "17.3", &none, "17.2", &none), Some(false));
        // The same tag pushed again.
        assert_eq!(
            judge(&f, "17.2", &set(&[d('a')]), "17.2", &set(&[d('b')])),
            Some(true)
        );
        assert_eq!(
            judge(&f, "17.2", &set(&[d('b')]), "17.2", &set(&[d('b')])),
            Some(false)
        );
        assert_eq!(judge(&f, "17.2", &none, "17.2", &set(&[d('b')])), None);
        assert_eq!(
            judge(&f, "17.2", &set(&[d('a')]), "17.2", &none),
            Some(false)
        );
    }

    #[test]
    fn a_source_applies_only_to_its_own_tag_or_shape() {
        let latest = Follow::parse(Some("latest")).unwrap();
        assert!(applies(&latest, "latest") && !applies(&latest, "17"));
        let p = Follow::parse(Some("17.x-alpine")).unwrap();
        assert!(applies(&p, "17.4-alpine") && !applies(&p, "17.4") && !applies(&p, "18-alpine"));
    }

    #[test]
    fn only_digests_of_the_same_address_count() {
        let image = Image {
            digests: vec![
                format!("nginx@{}", d('a')),
                format!("docker.io/library/nginx@{}", d('a')),
                format!("mirror.example/nginx@{}", d('b')),
                "nginx@sha256:short".into(),
            ],
            ..Default::default()
        };
        assert_eq!(
            held(Some(&image), "docker.io/library/nginx"),
            set(&[d('a')])
        );
        assert!(held(None, "docker.io/library/nginx").is_empty());
    }

    #[test]
    fn a_versions_digests_come_from_its_name_and_what_staging_read() {
        let version = format!("2026.12.09.080000+{}", "a".repeat(64));
        let resolved = serde_json::json!({"image": {"digest": d('b'), "platforms": [{"platform": "linux/amd64", "digest": d('c')}, {"digest": "bad"}]}});
        assert_eq!(
            digests_of(&version, Some(&resolved)),
            set(&[d('a'), d('b'), d('c')])
        );
        assert!(digests_of("17.2", None).is_empty());
    }
}
