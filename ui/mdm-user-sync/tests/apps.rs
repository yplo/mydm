// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App settings from definitions between two devices: allowed JSON keys, INI entries and folder
//! files reach the other device, denied keys and other files stay, paths follow the home folder,
//! and an item can't write where its definition doesn't allow.

use mdm_core::user_sync::app_def::{self, AppDef};
use mdm_user_sync::engine::Session;
use mdm_user_sync::providers::apps::{Apps, Env};
use mdm_user_sync::providers::{Context, Provider};
use mdm_user_sync::transport::{Memory, MemoryServer};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp() -> Dir {
    let d = std::env::temp_dir().join(format!("mydm-sync-apps-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn def() -> AppDef {
    let p = mdm_user_sync::platform();
    let root = if p == "windows" {
        "${APPDATA}"
    } else {
        "${CONFIG}"
    };
    let d: AppDef = serde_json::from_value(json!({
        "format": "user_sync_app@1",
        "id": "demo",
        "name": "Demo editor",
        "version": 1,
        "platforms": [p],
        "stores": [
            {"kind": "jsonc", "platform": p, "location": format!("{root}/Demo/settings.json"),
             "allow": ["/"], "deny": ["/*.path"], "paths": ["/workspace"], "merge": "json_merge"},
            {"kind": "ini", "platform": p, "location": format!("{root}/Demo/demo.ini"),
             "allow": ["View/*"], "merge": "per_key"},
            {"kind": "folder", "platform": p, "location": format!("{root}/Demo/filters"),
             "pattern": "*.flt", "allow": ["*.flt"], "merge": "text_lines"}
        ]
    }))
    .unwrap();
    app_def::check(&d).unwrap();
    d
}

fn write(p: &Path, t: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, t).unwrap();
}

fn demo(root: &Path) -> PathBuf {
    let env = Env::under(root);
    if mdm_user_sync::platform() == "windows" {
        env.roots["APPDATA"].join("Demo")
    } else {
        env.roots["CONFIG"].join("Demo")
    }
}

#[test]
fn app_settings_reach_the_other_device() {
    let server: Arc<Mutex<MemoryServer>> = Arc::default();
    let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
    let (ra, rb, sa, sb) = (tmp(), tmp(), tmp(), tmp());
    let pa: Vec<Box<dyn Provider>> = vec![Box::new(Apps::new(vec![def()], Env::under(&ra.0)))];
    let pb: Vec<Box<dyn Provider>> = vec![Box::new(Apps::new(vec![def()], Env::under(&rb.0)))];

    let home_a = Env::under(&ra.0).home.to_string_lossy().to_string();
    write(
        &demo(&ra.0).join("settings.json"),
        &format!(
            "// mine\n{{\n  \"editor.fontSize\": 14,\n  \"git.path\": \"C:/x/git.exe\",\n  \"workspace\": {},\n}}\n",
            serde_json::to_string(&format!("{home_a}/src")).unwrap()
        ),
    );
    write(
        &demo(&ra.0).join("demo.ini"),
        "[View]\nZoom=2\n[Window]\nX=10\n",
    );
    write(
        &demo(&ra.0).join("filters/mine.flt"),
        "## filter\nf: \\.obj$\n",
    );
    write(&demo(&ra.0).join("filters/notes.txt"), "not synced");
    // B already has its own machine-specific value, which must stay.
    write(
        &demo(&rb.0).join("settings.json"),
        "{\"git.path\": \"/usr/bin/git\", \"editor.fontSize\": 12}",
    );

    let mut a = Session::open_in(
        Memory::new(server.clone(), tenant, user),
        Some(sa.0.clone()),
    )
    .unwrap();
    a.create("a long sync password", false).unwrap();
    let r = a.sync(&pa).unwrap();
    assert!(r.errors.is_empty(), "{r:?}");

    let mut b = Session::open_in(
        Memory::new(server.clone(), tenant, user),
        Some(sb.0.clone()),
    )
    .unwrap();
    b.unlock("a long sync password").unwrap();
    let r = b.sync(&pb).unwrap();
    assert!(r.errors.is_empty(), "{r:?}");

    let s: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(demo(&rb.0).join("settings.json")).unwrap())
            .unwrap();
    // Both devices had a font size and no common base: the newer change wins either way.
    assert!(s["editor.fontSize"].is_number());
    assert_eq!(s["git.path"], "/usr/bin/git", "a denied key stays as it is");
    let home_b = Env::under(&rb.0).home.to_string_lossy().to_string();
    let ws = s["workspace"].as_str().unwrap().replace('\\', "/");
    assert_eq!(ws, format!("{}/src", home_b.replace('\\', "/")));
    let ini = std::fs::read_to_string(demo(&rb.0).join("demo.ini")).unwrap();
    assert!(ini.contains("Zoom=2") && !ini.contains("X=10"), "{ini}");
    assert_eq!(
        std::fs::read_to_string(demo(&rb.0).join("filters/mine.flt")).unwrap(),
        "## filter\nf: \\.obj$\n"
    );
    assert!(!demo(&rb.0).join("filters/notes.txt").exists());

    // A change on B comes back to A; the comment-free rewrite keeps A's other keys.
    let mut ini_b = ini.replace("Zoom=2", "Zoom=3");
    ini_b.push_str("[View]\nTheme=dark\n");
    std::fs::write(demo(&rb.0).join("demo.ini"), ini_b).unwrap();
    b.sync(&pb).unwrap();
    a.sync(&pa).unwrap();
    let ini_a = std::fs::read_to_string(demo(&ra.0).join("demo.ini")).unwrap();
    assert!(
        ini_a.contains("Zoom=3") && ini_a.contains("X=10"),
        "{ini_a}"
    );
}

#[test]
fn an_item_cant_write_outside_its_definition() {
    let r = tmp();
    let apps = Apps::new(vec![def()], Env::under(&r.0));
    let mut local = BTreeMap::new();
    let mut cx = Context {
        platform: mdm_user_sync::platform(),
        setting: &json!({}),
        local: &mut local,
    };
    let root = "Demo";
    for key in [
        format!("demo|{root}/filters#..\\evil.flt"),
        format!("demo|{root}/filters#run.exe"),
        format!("demo|{root}/demo.ini#Window/X"),
        format!("demo|{root}/settings.json#/git.path"),
    ] {
        let item = mdm_core::user_sync::ItemPlain {
            provider: "app.settings@1".into(),
            key: key.clone(),
            value: json!({"v": "x"}),
            value_by_platform: Default::default(),
            platforms: vec![],
            modified_at: chrono::Utc::now().to_rfc3339(),
            device: String::new(),
            deleted: false,
            history: vec![],
        };
        assert!(apps.write(&mut cx, &item).is_err(), "{key}");
    }
    assert!(!demo(&r.0).join("demo.ini").exists());
    assert!(!demo(&r.0).join("settings.json").exists());
}

#[test]
fn every_built_in_definition_reads_an_empty_profile() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/user-sync/apps");
    let mut defs = vec![];
    for e in std::fs::read_dir(dir).unwrap() {
        let d: AppDef = serde_json::from_slice(&std::fs::read(e.unwrap().path()).unwrap()).unwrap();
        app_def::check(&d).unwrap();
        defs.push(d);
    }
    assert!(defs.len() >= 14);
    let r = tmp();
    let apps = Apps::new(defs, Env::under(&r.0));
    let mut local = BTreeMap::new();
    let mut cx = Context {
        platform: mdm_user_sync::platform(),
        setting: &json!({}),
        local: &mut local,
    };
    // Registry stores read the real HKCU here: only check nothing fails.
    apps.read(&mut cx).unwrap();
}
