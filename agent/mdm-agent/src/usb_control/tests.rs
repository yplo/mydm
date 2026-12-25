// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! USB control end to end on a fake sysfs (Linux) and a fake device list and registry (Windows).

use super::sysfs::{parse_interfaces, udev_rule, FakeFs, LinuxBus};
use super::winbus::{FakeEnumerator, WinDevice, WindowsBus, POLICY};
use super::*;
use crate::sys::{FakeSys, RegValue};
use mdm_core::usb_control::Interface;
use std::sync::Arc;

const ROOT: &str = "/sys/bus/usb/devices";

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("mydm-usb-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Raw descriptors: device descriptor, a configuration, then one interface per class.
fn descriptors(classes: &[u8]) -> Vec<u8> {
    let mut v = vec![18, 1];
    v.extend([0u8; 16]);
    v.extend([9, 2, 0, 0, classes.len() as u8, 1, 0, 0x80, 50]);
    for (n, c) in classes.iter().enumerate() {
        v.extend([9, 4, n as u8, 0, 1, *c, 0, 0, 0]);
        v.extend([7, 5, 0x81, 2, 0, 2, 0]);
    }
    v
}

fn hub(fs: &FakeFs) {
    fs.set(&format!("{ROOT}/usb1/authorized_default"), "1");
    fs.set(&format!("{ROOT}/usb1/interface_authorized_default"), "1");
    fs.set(&format!("{ROOT}/usb1/idVendor"), "1d6b");
    fs.set("/sys/bus/usb/drivers_probe", "");
}

/// A device plugged in while new devices wait (unauthorized); its interfaces appear when it is
/// authorized.
fn plug(
    fs: &FakeFs,
    key: &str,
    vid: &str,
    pid: &str,
    serial: Option<&str>,
    classes: &[u8],
    authorized: &str,
) {
    let p = format!("{ROOT}/{key}");
    fs.set(&format!("{p}/idVendor"), vid);
    fs.set(&format!("{p}/idProduct"), pid);
    fs.set(&format!("{p}/bDeviceClass"), "00");
    fs.set(&format!("{p}/product"), "Test device");
    if let Some(s) = serial {
        fs.set(&format!("{p}/serial"), s);
    }
    fs.set(&format!("{p}/descriptors"), descriptors(classes));
    fs.set(&format!("{p}/authorized"), authorized);
    let intfs: Vec<(String, Vec<u8>)> = classes
        .iter()
        .enumerate()
        .flat_map(|(n, _)| {
            let ip = format!("{ROOT}/{key}:1.{n}");
            vec![
                (
                    format!("{ip}/bInterfaceNumber"),
                    format!("{n:02x}").into_bytes(),
                ),
                (format!("{ip}/authorized"), b"0".to_vec()),
            ]
        })
        .collect();
    if authorized == "1" {
        for (k, v) in intfs {
            fs.set(&k, v);
        }
    } else {
        fs.on_authorize.lock().unwrap().insert(p, intfs);
    }
}

fn unplug(fs: &FakeFs, key: &str) {
    fs.files.lock().unwrap().retain(|k, _| {
        !k.starts_with(&format!("{ROOT}/{key}/")) && !k.starts_with(&format!("{ROOT}/{key}:"))
    });
}

fn linux(d: &Path) -> (Arc<FakeFs>, Arc<Runtime>) {
    let fs = Arc::new(FakeFs::default());
    hub(&fs);
    let bus = LinuxBus {
        fs: fs.clone(),
        root: ROOT.into(),
        interface_wait_ms: 0,
    };
    let rt = runtime_with(d, move || Box::new(bus));
    (fs, rt)
}

fn setting(v: Value) -> Option<Setting> {
    Some(serde_json::from_value(v).unwrap())
}

fn kinds(rt: &Runtime) -> Vec<&'static str> {
    rt.lock()
        .book
        .events
        .iter()
        .map(|e| e.kind.as_str())
        .collect()
}

#[test]
fn descriptors_give_the_interfaces_of_the_first_configuration() {
    let i = parse_interfaces(&descriptors(&[8, 3]));
    assert_eq!(
        i.iter().map(|i| (i.number, i.class)).collect::<Vec<_>>(),
        vec![(0, 8), (1, 3)]
    );
    assert!(parse_interfaces(&[1, 2, 3]).is_empty());
}

#[test]
fn linux_blocks_storage_and_keeps_keyboards() {
    let d = dir();
    let (fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    plug(&fs, "1-1", "046d", "c52b", None, &[3], "1");
    let now = Utc::now();
    let problems = rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        now,
    );
    assert!(problems.is_empty(), "{problems:?}");
    // New devices now wait for the agent.
    assert_eq!(
        fs.get(&format!("{ROOT}/usb1/authorized_default"))
            .as_deref(),
        Some("0")
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/usb1/interface_authorized_default"))
            .as_deref(),
        Some("0")
    );
    // A stick arrives, kept out by the kernel until decided: it stays out.
    plug(&fs, "1-2", "0781", "5583", Some("A1"), &[8], "0");
    rt.rescan(&sys, now);
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("0")
    );
    // A keyboard arrives: authorized with its interface.
    plug(&fs, "1-3", "045e", "0750", None, &[3], "0");
    rt.rescan(&sys, now);
    assert_eq!(
        fs.get(&format!("{ROOT}/1-3/authorized")).as_deref(),
        Some("1")
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/1-3:1.0/authorized")).as_deref(),
        Some("1")
    );
    assert!(kinds(&rt).contains(&"blocked"));
    let (items, _) = blocked_items(&d, Some("uid:1000"), false);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].kind.as_deref(), Some("usb"));
    // The inventory section names it blocked.
    let inv = rt.inventory().unwrap();
    let states: Vec<&str> = inv["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["state"].as_str().unwrap())
        .collect();
    assert!(states.contains(&"blocked") && states.contains(&"allowed"));
    // Dropping the setting puts everything back.
    rt.configure(&sys, None, now);
    assert_eq!(
        fs.get(&format!("{ROOT}/usb1/authorized_default"))
            .as_deref(),
        Some("1")
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("1")
    );
}

#[test]
fn linux_a_stick_that_is_also_a_keyboard_keeps_only_the_keyboard() {
    let d = dir();
    let (fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    let now = Utc::now();
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        now,
    );
    plug(&fs, "1-4", "1234", "5678", None, &[8, 3], "0");
    rt.rescan(&sys, now);
    assert_eq!(
        fs.get(&format!("{ROOT}/1-4/authorized")).as_deref(),
        Some("1")
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/1-4:1.0/authorized")).as_deref(),
        Some("0")
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/1-4:1.1/authorized")).as_deref(),
        Some("1")
    );
}

#[test]
fn audit_and_monitor_change_nothing() {
    let d = dir();
    let (fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    let now = Utc::now();
    plug(&fs, "1-2", "0781", "5583", None, &[8], "1");
    rt.configure(
        &sys,
        setting(json!({"mode": "audit", "storage": "block"})),
        now,
    );
    assert!(fs.writes.lock().unwrap().is_empty());
    assert_eq!(kinds(&rt), vec!["connected", "would_block"]);
    // Monitor: plugged in and out only.
    rt.configure(
        &sys,
        setting(json!({"mode": "monitor", "storage": "block"})),
        now,
    );
    unplug(&fs, "1-2");
    rt.rescan(&sys, now);
    assert!(fs.writes.lock().unwrap().is_empty());
    assert_eq!(kinds(&rt).last(), Some(&"disconnected"));
}

#[test]
fn an_approved_request_lets_the_device_in() {
    let d = dir();
    let (fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    sys.answer("loginctl show-seat", 0, "3\n");
    sys.answer("loginctl show-session", 0, "1000\nana\n");
    let now = Utc::now();
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        now,
    );
    plug(&fs, "1-2", "0781", "5583", Some("A1"), &[8], "0");
    rt.rescan(&sys, now);
    let (items, _) = blocked_items(&d, Some("uid:1000"), false);
    assert_eq!(items.len(), 1, "the person at the seat sees the block");
    assert!(blocked_items(&d, Some("uid:1001"), false).0.is_empty());
    let st = request_approval(
        &d,
        &items[0].id,
        Some("uid:1000"),
        Some("ana"),
        false,
        Some("presentation"),
        Some(60),
        now,
    )
    .unwrap();
    assert_eq!(st.state, RequestState::Pending);
    assert_eq!(rt.lock().book.requests.len(), 1);
    // A duration the policy doesn't offer is refused.
    assert!(request_approval(
        &d,
        &items[0].id,
        Some("uid:1000"),
        None,
        false,
        None,
        Some(7),
        now
    )
    .is_err());
    let rid = rt.lock().book.requests[0].id;
    let (status, msg) = allow_command(
        &d,
        &sys,
        &json!({"match": {"vendor_id": "0781", "product_id": "5583", "serial": "A1"},
                "until": (now + Duration::hours(1)).to_rfc3339(), "request_id": rid}),
        now,
    );
    assert_eq!(status, CommandStatus::Done, "{msg}");
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("1")
    );
    assert_eq!(
        rt.lock().book.request_states[&rid].state,
        RequestState::Approved
    );
    // Authorizing an interface doesn't bind its driver: the kernel is asked to.
    assert!(fs
        .writes
        .lock()
        .unwrap()
        .contains(&("/sys/bus/usb/drivers_probe".into(), "1-2:1.0".into())));
    // When it ends, the device is kept out again at the next look.
    rt.bump(&sys, now + Duration::hours(2));
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("0")
    );
}

#[test]
fn suspend_turns_enforcement_into_audit() {
    let d = dir();
    let (fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    let now = Utc::now();
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        now,
    );
    let (s, _) = suspend_command(&d, &sys, &json!({"minutes": 30}), now);
    assert_eq!(s, CommandStatus::Done);
    assert_eq!(
        fs.get(&format!("{ROOT}/usb1/authorized_default"))
            .as_deref(),
        Some("1")
    );
    plug(&fs, "1-2", "0781", "5583", None, &[8], "1");
    rt.rescan(&sys, now);
    assert_eq!(kinds(&rt).last(), Some(&"would_block"));
    let (s, _) = suspend_command(&d, &sys, &json!({"minutes": 0}), now);
    assert_eq!(s, CommandStatus::Done);
    assert_eq!(
        fs.get(&format!("{ROOT}/usb1/authorized_default"))
            .as_deref(),
        Some("0")
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("0")
    );
}

#[test]
fn devices_already_plugged_in_are_left_alone_without_apply_to_connected() {
    let d = dir();
    let (fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    let now = Utc::now();
    plug(&fs, "1-2", "0781", "5583", None, &[8], "1");
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block", "apply_to_connected": false})),
        now,
    );
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("1")
    );
    // Plugged in again: blocked.
    unplug(&fs, "1-2");
    rt.rescan(&sys, now);
    plug(&fs, "1-2", "0781", "5583", None, &[8], "0");
    rt.rescan(&sys, now);
    assert_eq!(
        fs.get(&format!("{ROOT}/1-2/authorized")).as_deref(),
        Some("0")
    );
}

#[test]
fn stopping_the_agent_lets_new_devices_in_unless_fail_closed() {
    let fs = FakeFs::default();
    hub(&fs);
    fs.set(&format!("{ROOT}/usb1/authorized_default"), "0");
    super::sysfs::open_defaults(&fs, ROOT);
    assert_eq!(
        fs.get(&format!("{ROOT}/usb1/authorized_default"))
            .as_deref(),
        Some("1")
    );
}

#[test]
fn read_only_storage_writes_a_udev_rule_and_takes_it_away() {
    let d = dir();
    let (_fs, rt) = linux(&d);
    let sys = FakeSys::new(Platform::Linux);
    let now = Utc::now();
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "read_only", "rules": [
            {"id": "own", "action": "allow", "match": {"vendor_id": "0781", "product_id": "5583", "serial": "A1"}}]})),
        now,
    );
    let rule = sys
        .read_string(Path::new(super::sysfs::UDEV_RULE))
        .unwrap()
        .unwrap();
    let allow = rule.find("ATTRS{serial}==\"A1\", GOTO").unwrap();
    let ro = rule.find("--setro $devnode\"\nLABEL").unwrap();
    assert!(allow < ro, "{rule}");
    assert!(sys
        .ran()
        .iter()
        .any(|c| c.starts_with("udevadm control --reload")));
    rt.configure(&sys, None, now);
    assert!(sys
        .read_string(Path::new(super::sysfs::UDEV_RULE))
        .unwrap()
        .is_none());
}

#[test]
fn udev_rule_quotes_serials_and_leaves_out_what_needs_none() {
    let s: Setting = serde_json::from_value(json!({"mode": "enforce"})).unwrap();
    assert!(udev_rule(&s, &[], "/usr/sbin/blockdev").is_none());
    let s: Setting = serde_json::from_value(json!({"mode": "enforce", "rules": [
        {"id": "r", "action": "read_only", "match": {"vendor_id": "0781", "product_id": "5583", "serial": "x\"y"}}]}))
    .unwrap();
    let r = udev_rule(&s, &[], "/usr/sbin/blockdev").unwrap();
    assert!(r.contains("ATTRS{serial}==\"xy\""), "{r}");
}

// ---------------------------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------------------------

fn win_dev(key: &str, vid: &str, pid: &str, classes: &[u8], disk: Option<&str>) -> WinDevice {
    WinDevice {
        key: key.into(),
        device: UsbDevice {
            vendor_id: vid.into(),
            product_id: pid.into(),
            interfaces: classes
                .iter()
                .enumerate()
                .map(|(n, c)| Interface {
                    number: n as u8,
                    class: *c,
                    subclass: 0,
                    protocol: 0,
                    authorized: None,
                })
                .collect(),
            ..Default::default()
        },
        children: vec![],
        disk: disk.map(String::from),
        refused: vec![],
    }
}

fn windows(d: &Path, devices: Vec<WinDevice>) -> (Arc<FakeEnumerator>, Arc<Runtime>) {
    let e = Arc::new(FakeEnumerator(Mutex::new(devices)));
    let bus = WindowsBus::with(e.clone());
    let rt = runtime_with(d, move || Box::new(bus));
    (e, rt)
}

fn reg_list(sys: &FakeSys, name: &str) -> Vec<String> {
    let mut out = vec![];
    for i in 1.. {
        match sys.reg_get(&format!(r"{POLICY}\{name}"), &i.to_string()) {
            Ok(Some(RegValue::String(s))) => out.push(s),
            _ => break,
        }
    }
    out
}

#[test]
fn windows_writes_the_standing_policy_and_instance_ids() {
    let d = dir();
    let sys = FakeSys::new(Platform::Windows);
    crate::winver::fake_build(&sys, 26100);
    let stick = r"USB\VID_0781&PID_5583\4C530001";
    let (e, rt) = windows(
        &d,
        vec![win_dev(
            stick,
            "0781",
            "5583",
            &[8],
            Some(r"USBSTOR\DISK&VEN_SANDISK\4C530001&0"),
        )],
    );
    let now = Utc::now();
    let problems = rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "logi", "action": "block", "match": {"vendor_id": "046d"}}]})),
        now,
    );
    assert!(problems.is_empty(), "{problems:?}");
    assert!(reg_list(&sys, "DenyDeviceIDs").contains(&r"USB\Class_08".to_string()));
    assert_eq!(
        sys.reg_get(POLICY, "DenyDeviceIDsRetroactive").unwrap(),
        Some(RegValue::Dword(1))
    );
    assert_eq!(
        sys.reg_get(POLICY, "AllowDenyLayered").unwrap(),
        Some(RegValue::Dword(1))
    );
    // The stick already installed is taken off.
    assert!(sys
        .ran()
        .iter()
        .any(|c| c.contains("/remove-device") && c.contains("4C530001")));
    // A Logitech device is blocked by its instance ID (a vendor rule has no device ID).
    let mouse = r"USB\VID_046D&PID_C077\5&1a2b&0&3";
    e.0.lock()
        .unwrap()
        .push(win_dev(mouse, "046d", "c077", &[3], None));
    rt.rescan(&sys, now);
    assert_eq!(reg_list(&sys, "DenyInstanceIDs"), vec![mouse.to_string()]);
    // Dropping the setting removes every value.
    rt.configure(&sys, None, now);
    assert_eq!(sys.reg_get(POLICY, "DenyDeviceIDs").unwrap(), None);
    assert!(reg_list(&sys, "DenyInstanceIDs").is_empty());
    assert!(sys.ran().iter().any(|c| c.contains("/scan-devices")));
}

#[test]
fn windows_allows_one_stick_of_a_blocked_type_by_instance_id() {
    let d = dir();
    let sys = FakeSys::new(Platform::Windows);
    crate::winver::fake_build(&sys, 26100);
    let stick = r"USB\VID_0781&PID_5583\4C530001";
    let (_e, rt) = windows(&d, vec![win_dev(stick, "0781", "5583", &[8], None)]);
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "own", "action": "allow", "match": {"vendor_id": "0781", "product_id": "5583"}}]})),
        Utc::now(),
    );
    assert_eq!(reg_list(&sys, "AllowInstanceIDs"), vec![stick.to_string()]);
}

#[test]
fn windows_finds_a_refused_stick_again_once_it_is_let_in() {
    let d = dir();
    let sys = FakeSys::new(Platform::Windows);
    crate::winver::fake_build(&sys, 26100);
    let stick = r"USB\VID_0781&PID_5583\4C530001";
    let mut refused = win_dev(stick, "0781", "5583", &[8], None);
    refused.refused = vec![stick.to_string()];
    let (_e, rt) = windows(&d, vec![refused]);
    let removed_then_scanned = |sys: &FakeSys| {
        let ran = sys.ran();
        let rm = ran
            .iter()
            .rposition(|c| c.contains("/remove-device") && c.contains("4C530001"));
        let scan = ran.iter().rposition(|c| c.contains("/scan-devices"));
        matches!((rm, scan), (Some(r), Some(s)) if r < s)
    };
    // Let in by a rule: removed, then found again by the rescan.
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "own", "action": "allow", "match": {"vendor_id": "0781", "product_id": "5583"}}]})),
        Utc::now(),
    );
    assert!(removed_then_scanned(&sys), "{:?}", sys.ran());
    // The setting dropped: the same.
    let before = sys.ran().len();
    rt.configure(&sys, None, Utc::now());
    assert!(sys.ran()[before..]
        .iter()
        .any(|c| c.contains("/remove-device")));
    assert!(removed_then_scanned(&sys), "{:?}", sys.ran());
}

#[test]
fn windows_removes_what_it_kept_out_when_windows_shows_no_refusal() {
    // Lab, 23 Dec 2026: at the approval and after the drop Windows didn't show the stick as
    // refused (unplugged, or not marked yet), yet kept the failed install for its instance ID.
    let d = dir();
    let sys = FakeSys::new(Platform::Windows);
    crate::winver::fake_build(&sys, 26100);
    let stick = r"USB\VID_0781&PID_5583\4C530002";
    let (_e, rt) = windows(&d, vec![win_dev(stick, "0781", "5583", &[8], None)]);
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        Utc::now(),
    );
    let removals = |sys: &FakeSys, from: usize| {
        sys.ran()[from..]
            .iter()
            .filter(|c| c.contains("/remove-device") && c.contains("4C530002"))
            .count()
    };
    assert_eq!(removals(&sys, 0), 1, "{:?}", sys.ran());
    // Let in by a rule: removed again before the rescan, although `refused` is empty.
    let before = sys.ran().len();
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block", "rules": [
            {"id": "own", "action": "allow", "match": {"vendor_id": "0781", "product_id": "5583"}}]})),
        Utc::now(),
    );
    assert_eq!(removals(&sys, before), 1, "{:?}", sys.ran());
    // Blocked again, then the setting dropped: removed before the last rescan.
    rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        Utc::now(),
    );
    let before = sys.ran().len();
    rt.configure(&sys, None, Utc::now());
    let ran = sys.ran();
    let rm = ran
        .iter()
        .rposition(|c| c.contains("/remove-device") && c.contains("4C530002"));
    let scan = ran.iter().rposition(|c| c.contains("/scan-devices"));
    assert!(rm.is_some_and(|r| r >= before), "{ran:?}");
    assert!(matches!((rm, scan), (Some(r), Some(s)) if r < s), "{ran:?}");
}

#[test]
fn windows_refuses_to_fight_another_policy_and_older_windows_says_why() {
    let d = dir();
    let sys = FakeSys::new(Platform::Windows);
    crate::winver::fake_build(&sys, 26100);
    sys.reg_set(POLICY, "DenyDeviceIDs", &RegValue::Dword(1))
        .unwrap();
    let (_e, rt) = windows(&d, vec![]);
    let p = rt.configure(
        &sys,
        setting(json!({"mode": "enforce", "storage": "block"})),
        Utc::now(),
    );
    assert!(
        p.iter()
            .any(|p| p.contains("already set by another policy")),
        "{p:?}"
    );
    // Windows 8.1 can't let one stick of a blocked type through.
    let d = dir();
    let sys = FakeSys::new(Platform::Windows);
    crate::winver::fake_build(&sys, 9600);
    let s: Setting =
        serde_json::from_value(json!({"mode": "enforce", "storage": "block"})).unwrap();
    assert!(support(&sys, &s).unwrap_err().contains("2004"));
    let _ = d;
}
