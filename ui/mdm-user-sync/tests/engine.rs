// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Two devices of one person against the in-memory server: create and unlock, a git login and a
//! token reaching the other device, changes on both sides merged, a secret both changed asked
//! about and resolved either way, a delete, a reset, and a first upload larger than the server's
//! batch limit.

use mdm_user_sync::engine::Session;
use mdm_user_sync::providers::{env_tokens, git, Context, Entry, Provider};
use mdm_user_sync::transport::{Memory, MemoryServer, Refused};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const PW: &str = "correct horse battery";

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> Dir {
    let d = std::env::temp_dir().join(format!("mydm-sync-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn ps() -> Vec<Box<dyn Provider>> {
    // Only providers whose data lives in the sync store: nothing of this PC's own is read.
    vec![git::provider(), env_tokens::provider()]
}

struct World {
    server: Arc<Mutex<MemoryServer>>,
    tenant: Uuid,
    user: Uuid,
}

impl World {
    fn new() -> World {
        World {
            server: Arc::default(),
            tenant: Uuid::new_v4(),
            user: Uuid::new_v4(),
        }
    }
    fn device(&self, d: &Dir) -> Session<Memory> {
        Session::open_in(
            Memory::new(self.server.clone(), self.tenant, self.user),
            Some(d.0.clone()),
        )
        .unwrap()
    }
}

fn set(s: &mut Session<Memory>, provider: &str, key: &str, v: Value) {
    let mut m = s.local().unwrap();
    m.entry(provider.into()).or_default().insert(key.into(), v);
    s.set_local(&m).unwrap();
}

fn get(s: &Session<Memory>, provider: &str, key: &str) -> Option<Value> {
    s.local().unwrap().get(provider)?.get(key).cloned()
}

fn login(pw: &str) -> (String, Value) {
    let c = git::Cred::parse(&format!(
        "protocol=https\nhost=gitlab.example\nusername=alice\npassword={pw}\n"
    ));
    (c.key(), c.to_value())
}

#[test]
fn a_login_and_a_token_reach_the_other_device() {
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    assert!(!a.has_vault());
    let code = a.create(PW, true).unwrap();
    assert!(code.is_some());
    let (k, v) = login("s3cret");
    set(&mut a, git::NAME, &k, v.clone());
    set(
        &mut a,
        env_tokens::NAME,
        "GITLAB_TOKEN",
        json!({"value": "glpat-1"}),
    );
    let r = a.sync(&ps()).unwrap();
    assert_eq!(r.uploaded, 2, "{r:?}");

    // Nothing the server holds is readable without the key.
    for (_, sealed, ..) in w.server.lock().unwrap().items.values() {
        assert!(!sealed.contains("s3cret") && !sealed.contains("glpat"));
    }

    let mut b = w.device(&db);
    assert!(b.has_vault());
    assert!(b.unlock("wrong password").is_err());
    b.unlock(PW).unwrap();
    let r = b.sync(&ps()).unwrap();
    assert_eq!(r.downloaded, 2, "{r:?}");
    assert_eq!(get(&b, git::NAME, &k), Some(v));
    assert_eq!(
        get(&b, env_tokens::NAME, "GITLAB_TOKEN"),
        Some(json!({"value": "glpat-1"}))
    );
    // A second round changes nothing.
    let r = b.sync(&ps()).unwrap();
    assert_eq!((r.uploaded, r.downloaded, r.merged), (0, 0, 0), "{r:?}");

    // Different items added on both devices: both end up everywhere.
    set(
        &mut a,
        env_tokens::NAME,
        "GITHUB_TOKEN",
        json!({"value": "ghp-a"}),
    );
    set(
        &mut b,
        env_tokens::NAME,
        "GH_TOKEN",
        json!({"value": "ghp-b"}),
    );
    a.sync(&ps()).unwrap();
    b.sync(&ps()).unwrap();
    a.sync(&ps()).unwrap();
    for s in [&a, &b] {
        assert!(get(s, env_tokens::NAME, "GITHUB_TOKEN").is_some());
        assert!(get(s, env_tokens::NAME, "GH_TOKEN").is_some());
    }

    // A delete reaches the other device.
    let mut m = a.local().unwrap();
    m.get_mut(env_tokens::NAME).unwrap().remove("GITHUB_TOKEN");
    a.set_local(&m).unwrap();
    a.sync(&ps()).unwrap();
    b.sync(&ps()).unwrap();
    assert_eq!(get(&b, env_tokens::NAME, "GITHUB_TOKEN"), None);
}

#[test]
fn a_secret_changed_on_both_devices_is_asked_about() {
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    a.create(PW, false).unwrap();
    let (k, v) = login("one");
    set(&mut a, git::NAME, &k, v);
    a.sync(&ps()).unwrap();
    let mut b = w.device(&db);
    b.unlock(PW).unwrap();
    b.sync(&ps()).unwrap();

    // Both change the password; A is first.
    set(&mut a, git::NAME, &k, login("from-a").1);
    set(&mut b, git::NAME, &k, login("from-b").1);
    a.sync(&ps()).unwrap();
    let r = b.sync(&ps()).unwrap();
    assert_eq!(r.conflicts, 1, "{r:?}");
    // B keeps its own value until the person decides.
    assert_eq!(get(&b, git::NAME, &k).unwrap()["password"], "from-b");
    let c = b.conflicts();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].2.value["password"], "from-a");

    // Keep mine: B's value goes to the server and on to A.
    let id = c[0].0.clone();
    b.resolve(&ps(), &id, true).unwrap();
    let r = b.sync(&ps()).unwrap();
    assert_eq!(r.uploaded, 1, "{r:?}");
    a.sync(&ps()).unwrap();
    assert_eq!(get(&a, git::NAME, &k).unwrap()["password"], "from-b");

    // Again, now taking the other device's value.
    set(&mut a, git::NAME, &k, login("a2").1);
    set(&mut b, git::NAME, &k, login("b2").1);
    a.sync(&ps()).unwrap();
    assert_eq!(b.sync(&ps()).unwrap().conflicts, 1);
    let id = b.conflicts()[0].0.clone();
    b.resolve(&ps(), &id, false).unwrap();
    assert_eq!(get(&b, git::NAME, &k).unwrap()["password"], "a2");
    let r = b.sync(&ps()).unwrap();
    assert_eq!((r.uploaded, r.conflicts), (0, 0), "{r:?}");
}

#[test]
fn password_change_and_recovery_keep_the_data() {
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    let code = a.create(PW, true).unwrap().unwrap();
    set(
        &mut a,
        env_tokens::NAME,
        "GITLAB_TOKEN",
        json!({"value": "x"}),
    );
    a.sync(&ps()).unwrap();
    a.change_password("another long password").unwrap();

    let mut b = w.device(&db);
    assert!(b.unlock(PW).is_err());
    b.unlock_recovery(&code).unwrap();
    b.sync(&ps()).unwrap();
    assert!(get(&b, env_tokens::NAME, "GITLAB_TOKEN").is_some());
    let mut b2 = w.device(&db);
    b2.unlock("another long password").unwrap();
}

#[test]
fn a_reset_starts_every_device_over() {
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    a.create(PW, false).unwrap();
    set(
        &mut a,
        env_tokens::NAME,
        "GITLAB_TOKEN",
        json!({"value": "x"}),
    );
    a.sync(&ps()).unwrap();
    let mut b = w.device(&db);
    b.unlock(PW).unwrap();
    b.sync(&ps()).unwrap();

    a.reset().unwrap();
    assert!(!a.has_vault());
    assert!(w.server.lock().unwrap().items.is_empty());
    // B still holds the old key: the server refuses its uploads.
    set(&mut b, env_tokens::NAME, "GH_TOKEN", json!({"value": "y"}));
    let e = b.sync(&ps()).unwrap_err();
    assert_eq!(e.downcast_ref::<Refused>(), Some(&Refused::StaleVault));
    // Reopened, B sees there is no vault any more.
    assert!(!w.device(&db).has_vault());
}

#[test]
fn the_summary_shows_names_and_counts() {
    use mdm_ui_core::info::SyncState;
    use mdm_user_sync::summary::from_session;
    let w = World::new();
    let d = tmp();
    let mut a = w.device(&d);
    assert_eq!(from_session(&a).state, SyncState::NotSetUp);
    a.create(PW, false).unwrap();
    let (k, v) = login("s3cret");
    set(&mut a, git::NAME, &k, v);
    set(
        &mut a,
        env_tokens::NAME,
        "GITLAB_TOKEN",
        json!({"value": "x"}),
    );
    a.sync(&ps()).unwrap();
    let s = from_session(&a);
    assert_eq!(s.state, SyncState::On);
    assert!(s.last_sync.is_some() && s.used > 0);
    assert_eq!(
        s.kinds,
        vec![
            (env_tokens::NAME.to_string(), 1),
            (git::NAME.to_string(), 1)
        ]
    );
    let b = w.device(&tmp());
    assert_eq!(from_session(&b).state, SyncState::Locked);
}

/// A provider whose data can't be read this round.
struct Broken;
impl Provider for Broken {
    fn name(&self) -> &'static str {
        env_tokens::NAME
    }
    fn read(&self, _cx: &mut Context) -> anyhow::Result<Vec<Entry>> {
        anyhow::bail!("locked")
    }
    fn write(
        &self,
        _cx: &mut Context,
        _item: &mdm_core::user_sync::ItemPlain,
    ) -> anyhow::Result<()> {
        anyhow::bail!("locked")
    }
    fn delete(&self, _cx: &mut Context, _key: &str) -> anyhow::Result<()> {
        anyhow::bail!("locked")
    }
}

#[test]
fn a_provider_that_cant_read_deletes_nothing() {
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    a.create(PW, false).unwrap();
    set(
        &mut a,
        env_tokens::NAME,
        "GITLAB_TOKEN",
        json!({"value": "glpat-1"}),
    );
    a.sync(&ps()).unwrap();
    let broken: Vec<Box<dyn Provider>> = vec![git::provider(), Box::new(Broken)];
    let r = a.sync(&broken).unwrap();
    assert_eq!(r.uploaded, 0, "{r:?}");
    assert_eq!(r.errors.len(), 1, "{r:?}");
    let mut b = w.device(&db);
    b.unlock(PW).unwrap();
    b.sync(&ps()).unwrap();
    assert!(get(&b, env_tokens::NAME, "GITLAB_TOKEN").is_some());
}

/// A provider whose items have a place on this device only while `here` is true (a browser that
/// isn't installed yet).
struct Elsewhere(Arc<std::sync::atomic::AtomicBool>);
impl Provider for Elsewhere {
    fn name(&self) -> &'static str {
        env_tokens::NAME
    }
    fn read(&self, cx: &mut Context) -> anyhow::Result<Vec<Entry>> {
        Ok(cx
            .local
            .get(env_tokens::NAME)
            .map(|m| m.iter().map(|(k, v)| Entry::new(k, v.clone())).collect())
            .unwrap_or_default())
    }
    fn write(&self, cx: &mut Context, item: &mdm_core::user_sync::ItemPlain) -> anyhow::Result<()> {
        assert!(self.holds(cx, &item.key), "written with no place for it");
        cx.local
            .entry(env_tokens::NAME.into())
            .or_default()
            .insert(item.key.clone(), item.value.clone());
        Ok(())
    }
    fn delete(&self, cx: &mut Context, key: &str) -> anyhow::Result<()> {
        if let Some(m) = cx.local.get_mut(env_tokens::NAME) {
            m.remove(key);
        }
        Ok(())
    }
    fn holds(&self, _cx: &Context, _key: &str) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[test]
fn items_with_no_place_here_wait_and_are_never_deleted() {
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    a.create(PW, false).unwrap();
    set(
        &mut a,
        env_tokens::NAME,
        "GITLAB_TOKEN",
        json!({"value": "glpat-1"}),
    );
    a.sync(&ps()).unwrap();
    let here = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let elsewhere: Vec<Box<dyn Provider>> = vec![Box::new(Elsewhere(here.clone()))];
    let mut b = w.device(&db);
    b.unlock(PW).unwrap();
    for _ in 0..2 {
        let r = b.sync(&elsewhere).unwrap();
        assert_eq!((r.uploaded, r.downloaded, r.elsewhere), (0, 0, 1), "{r:?}");
    }
    assert!(get(&b, env_tokens::NAME, "GITLAB_TOKEN").is_none());
    // Still there for device A.
    a.sync(&ps()).unwrap();
    assert!(get(&a, env_tokens::NAME, "GITLAB_TOKEN").is_some());
    // Installed: written as new.
    here.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = b.sync(&elsewhere).unwrap();
    assert_eq!(r.downloaded, 1, "{r:?}");
    assert_eq!(
        get(&b, env_tokens::NAME, "GITLAB_TOKEN"),
        Some(json!({"value": "glpat-1"}))
    );
    // Gone again (uninstalled): still not a delete.
    here.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut m = b.local().unwrap();
    m.remove(env_tokens::NAME);
    b.set_local(&m).unwrap();
    let r = b.sync(&elsewhere).unwrap();
    assert_eq!(r.uploaded, 0, "{r:?}");
    a.sync(&ps()).unwrap();
    assert!(get(&a, env_tokens::NAME, "GITLAB_TOKEN").is_some());
}

/// A first round with more than one upload's worth (a new PC with pictures and settings files):
/// split into uploads the server takes, and every item arrives.
#[test]
fn a_first_round_larger_than_one_upload_is_split() {
    let w = World::new();
    w.server.lock().unwrap().batch_limit = 64 * 1024;
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    a.create(PW, false).unwrap();
    let big = "x".repeat(6000);
    for i in 0..40 {
        set(
            &mut a,
            env_tokens::NAME,
            &format!("TOKEN_{i}"),
            json!({"value": format!("{big}{i}")}),
        );
    }
    let r = a.sync(&ps()).unwrap();
    assert_eq!(r.uploaded, 40, "{r:?}");
    assert!(r.errors.is_empty(), "{r:?}");
    let mut b = w.device(&db);
    b.unlock(PW).unwrap();
    b.sync(&ps()).unwrap();
    assert_eq!(
        get(&b, env_tokens::NAME, "TOKEN_39").unwrap()["value"],
        format!("{big}39")
    );
    // The estimate keeps uploads under the default size; a lower limit costs a refusal or two.
    assert!(w.server.lock().unwrap().refused_batches <= 3);
}

#[test]
fn changes_made_while_a_provider_is_off_arrive_when_it_is_on_again() {
    // Found in the GNOME lab run: the cursor moved past items of a provider the device didn't
    // run (switched off by the person), so they never arrived once it was switched on again.
    let w = World::new();
    let (da, db) = (tmp(), tmp());
    let mut a = w.device(&da);
    a.create(PW, false).unwrap();
    set(&mut a, env_tokens::NAME, "ONE", json!({"value": "1"}));
    a.sync(&ps()).unwrap();
    let mut b = w.device(&db);
    b.unlock(PW).unwrap();
    b.sync(&ps()).unwrap();
    assert!(get(&b, env_tokens::NAME, "ONE").is_some());

    // B runs without tokens; A adds and changes some meanwhile.
    let only_git = || -> Vec<Box<dyn Provider>> { vec![git::provider()] };
    set(&mut a, env_tokens::NAME, "TWO", json!({"value": "2"}));
    set(&mut a, env_tokens::NAME, "ONE", json!({"value": "1b"}));
    a.sync(&ps()).unwrap();
    b.sync(&only_git()).unwrap();
    b.sync(&only_git()).unwrap();
    assert_eq!(get(&b, env_tokens::NAME, "TWO"), None);

    // On again: both changes arrive.
    b.sync(&ps()).unwrap();
    assert_eq!(
        get(&b, env_tokens::NAME, "TWO"),
        Some(json!({"value": "2"}))
    );
    assert_eq!(
        get(&b, env_tokens::NAME, "ONE"),
        Some(json!({"value": "1b"}))
    );
}
