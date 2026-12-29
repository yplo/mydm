// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use super::*;
use crate::sys::FakeSys;
use mdm_core::Platform;
use serde_json::json;

const MAC1: [u8; 6] = [0x00, 0x0c, 0x29, 0xaa, 0xbb, 0x01];
const MAC2: [u8; 6] = [0x00, 0x0c, 0x29, 0xaa, 0xbb, 0x02];

fn node(kind: u8, sub: u8, data: &[u8]) -> Vec<u8> {
    let mut n = vec![kind, sub];
    n.extend((data.len() as u16 + 4).to_le_bytes());
    n.extend(data);
    n
}

fn mac_node(m: [u8; 6]) -> Vec<u8> {
    let mut d = m.to_vec();
    d.resize(33, 0);
    node(3, 11, &d)
}

/// A load option as firmware stores it.
fn option(active: bool, name: &str, nodes: &[Vec<u8>]) -> Vec<u8> {
    let mut path = node(2, 1, &[0; 8]);
    path.extend(node(1, 1, &[0, 0x19]));
    path.extend(nodes.concat());
    path.extend(node(0x7f, 0xff, &[]));
    let mut o = u32::from(active).to_le_bytes().to_vec();
    o.extend((path.len() as u16).to_le_bytes());
    o.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    o.extend(path);
    // Optional data after the path.
    o.extend(b"rest");
    o
}

fn disk() -> Vec<u8> {
    option(
        true,
        "Windows Boot Manager",
        &[node(4, 1, &[0; 38]), node(4, 4, b"\\\0E\0F\0I\0\0\0")],
    )
}

fn pxe(name: &str, mac: [u8; 6], ip: u8) -> Vec<u8> {
    let ip = if ip == 4 {
        node(3, 12, &[0; 23])
    } else {
        node(3, 13, &[0; 56])
    };
    option(true, name, &[mac_node(mac), ip])
}

/// A UEFI computer that starts its disk, with network entries after it.
fn uefi(platform: Platform) -> FakeSys {
    let sys = FakeSys::new(platform);
    *sys.efi.lock().unwrap() = Some(
        [
            ("BootOrder", vec![1, 0, 4, 0, 3, 0]),
            ("SecureBoot", vec![0]),
            ("Boot0001", disk()),
            ("Boot0003", pxe("UEFI PXEv4", MAC1, 4)),
            ("Boot0004", pxe("UEFI PXEv6", MAC1, 6)),
        ]
        .map(|(n, v)| (n.to_string(), v))
        .into(),
    );
    sys
}

fn put(sys: &FakeSys, name: &str, value: Vec<u8>) {
    let mut e = sys.efi.lock().unwrap();
    e.as_mut().unwrap().insert(name.into(), value);
}

fn boot_next(sys: &FakeSys) -> Option<Vec<u8>> {
    sys.efi_var(BOOT_NEXT).unwrap()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mdm-netboot-once-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

fn set_params(restart: &str) -> serde_json::Value {
    json!({"action": "set", "until": "2026-12-28T00:00:00Z", "restart": restart})
}

const NOW: &str = "2026-12-27T00:00:00Z";

#[test]
fn network_entries_are_told_from_the_others() {
    let net = |o: Vec<u8>| network_entry(3, &o).map(|e| (e.ip, e.mac, e.active));
    assert_eq!(net(disk()), None);
    assert_eq!(net(pxe("x", MAC1, 4)), Some((Some(4), Some(MAC1), true)));
    assert_eq!(net(pxe("x", MAC1, 6)), Some((Some(6), Some(MAC1), true)));
    // VMware: an adapter without an address family.
    assert_eq!(
        net(option(false, "EFI Network", &[mac_node(MAC1)])),
        Some((None, Some(MAC1), false))
    );
    // HTTP boot, iSCSI and Wi-Fi have an adapter too, but MyDM's loader isn't there.
    for n in [
        node(3, 24, b"http://x/"),
        node(3, 19, &[0; 16]),
        node(3, 28, &[0; 32]),
    ] {
        assert_eq!(net(option(true, "PXE", &[mac_node(MAC1), n])), None);
    }
    // A maker's own path: only the name says what it is.
    let vendor = node(3, 10, &[7; 32]);
    let named = |n: &str| net(option(true, n, std::slice::from_ref(&vendor))).is_some();
    assert!(named("PCI LAN") && named("PXE BOOT") && named("Network Boot: IPv4"));
    assert!(!named("USB HDD") && !named("UEFI HTTPv4 Network") && !named("Planet"));
    // A loader on the disk that calls itself network.
    assert_eq!(
        net(option(true, "Network rescue", &[node(4, 4, b"x\0\0\0")])),
        None
    );
}

#[test]
fn damaged_entries_are_skipped() {
    let good = pxe("UEFI PXEv4", MAC1, 4);
    for n in 0..good.len() {
        // Cut anywhere: never a panic.
        let _ = network_entry(1, &good[..n]);
    }
    // A node that claims to be shorter than its own header.
    let bad = option(true, "PXE", &[vec![3, 11, 0, 0]]);
    assert_eq!(network_entry(1, &bad), None);
    let odd = option(true, "PXE\u{1b}[2J\n", &[mac_node(MAC1)]);
    assert_eq!(network_entry(1, &odd).unwrap().name, "PXE[2J");
}

#[test]
fn the_connected_adapter_and_ipv4_come_first() {
    let e = |n, mac, ip| network_entry(n, &pxe("x", mac, ip)).unwrap();
    let list = [e(1, MAC1, 6), e(2, MAC1, 4), e(3, MAC2, 6), e(4, MAC2, 4)];
    let order = [1, 2, 3, 4];
    let pick = |c: &[[u8; 6]]| {
        best(&list, &order, &c.iter().map(|m| mac_text(*m)).collect())
            .unwrap()
            .number
    };
    assert_eq!(pick(&[]), 2);
    assert_eq!(pick(&[MAC2]), 4);
    // Otherwise the firmware's order, then entries outside it.
    let two = [e(7, MAC1, 4), e(9, MAC2, 4)];
    assert_eq!(best(&two, &[9], &BTreeSet::new()).unwrap().number, 9);
    assert_eq!(best(&[], &[], &BTreeSet::new()), None);
}

#[test]
fn set_then_used_by_the_firmware() {
    for platform in [Platform::Windows, Platform::Linux] {
        let (sys, d) = (uefi(platform), dir(&format!("used-{}", platform.as_str())));
        let (s, detail, restart) = command(&sys, &d, &set_params("now"), at(NOW));
        assert_eq!((s, restart), (CommandStatus::Done, true), "{detail}");
        assert!(detail.contains("UEFI PXEv4 (Boot0003)"), "{detail}");
        assert_eq!(boot_next(&sys), Some(vec![3, 0]));
        // The boot order is nobody's business here.
        assert_eq!(
            sys.efi_var("BootOrder").unwrap(),
            Some(vec![1, 0, 4, 0, 3, 0])
        );
        let r = report(&sys, &d).unwrap();
        assert_eq!(r.set_until, Some(at("2026-12-28T00:00:00Z")));
        assert!(!tick(&sys, &d, at(NOW)));
        // The firmware takes it out as it starts.
        sys.set_efi_var(BOOT_NEXT, None).unwrap();
        assert!(tick(&sys, &d, at(NOW)));
        assert_eq!(report(&sys, &d).unwrap().set_until, None);
        // The next round tells the server, once.
        assert!(!tick(&sys, &d, at(NOW)));
        assert!(ended(&d) && !ended(&d));
    }
}

#[test]
fn cancelled_and_expired_entries_are_taken_out() {
    let (sys, d) = (uefi(Platform::Linux), dir("cancel"));
    let set = || command(&sys, &d, &set_params("never"), at(NOW));
    assert!(!set().2);
    let clear_cmd = json!({"action": "clear"});
    let (s, detail, _) = command(&sys, &d, &clear_cmd, at(NOW));
    assert_eq!(s, CommandStatus::Done);
    assert!(detail.contains("own disk"), "{detail}");
    assert_eq!(boot_next(&sys), None);
    // Nothing set: still done.
    assert_eq!(
        command(&sys, &d, &clear_cmd, at(NOW)).0,
        CommandStatus::Done
    );

    set();
    assert!(!tick(&sys, &d, at("2026-12-27T23:59:00Z")));
    // The firmware refuses at first: tried again a minute later.
    *sys.efi_locked.lock().unwrap() = true;
    assert!(!tick(&sys, &d, at("2026-12-28T00:00:00Z")));
    *sys.efi_locked.lock().unwrap() = false;
    assert!(tick(&sys, &d, at("2026-12-28T00:01:00Z")));
    assert_eq!((boot_next(&sys), held(&d)), (None, None));

    // Somebody else chose the next start meanwhile (a firmware update): theirs stays.
    set();
    put(&sys, BOOT_NEXT, vec![9, 0]);
    assert_eq!(clear(&sys, &d), Ok(false));
    assert_eq!(boot_next(&sys), Some(vec![9, 0]));
}

#[test]
fn refused_with_the_reason_and_without_a_restart() {
    let d = dir("refused");
    let refused = |sys: &FakeSys, why: &str| {
        let (s, detail, restart) = command(sys, &d, &set_params("now"), at(NOW));
        assert_eq!((s, restart), (CommandStatus::Failed, false));
        assert!(detail.contains(why), "{detail}");
        assert_eq!(held(&d), None);
    };
    refused(&FakeSys::new(Platform::Windows), "legacy BIOS");
    let sys = uefi(Platform::Windows);
    put(&sys, "SecureBoot", vec![1]);
    refused(&sys, "Secure Boot is on");
    let sys = uefi(Platform::Linux);
    for n in ["Boot0003", "Boot0004"] {
        sys.set_efi_var(n, None).unwrap();
    }
    refused(&sys, "no network boot entry");
    let sys = uefi(Platform::Linux);
    *sys.efi_locked.lock().unwrap() = true;
    refused(&sys, "refused the one-time start");
    let sys = uefi(Platform::Linux);
    for p in [json!({"action": "set"}), json!({"action": "x"}), json!({})] {
        assert_eq!(command(&sys, &d, &p, at(NOW)).0, CommandStatus::Failed);
    }
    let late = command(&sys, &d, &set_params("now"), at("2026-12-28T00:00:00Z"));
    assert_eq!((late.0, late.2), (CommandStatus::Failed, false));
    assert_eq!(boot_next(&sys), None);
}

#[test]
fn a_change_in_the_firmwares_setup_is_told_once() {
    let (sys, d) = (uefi(Platform::Windows), dir("changed"));
    let hidden = ["Boot0003", "Boot0004"].map(|n| (n, sys.efi_var(n).unwrap().unwrap()));
    for (n, _) in &hidden {
        sys.set_efi_var(n, None).unwrap();
    }
    assert!(changed(&sys, &d) && !changed(&sys, &d));
    for (n, v) in hidden {
        put(&sys, n, v);
    }
    assert!(changed(&sys, &d) && !changed(&sys, &d));
    // Setting the next start isn't such a change.
    command(&sys, &d, &set_params("never"), at(NOW));
    assert!(!changed(&sys, &d));
}

/// The files as efivarfs shows them.
#[cfg(target_os = "linux")]
#[test]
fn linux_variables_carry_their_attributes() {
    let d = dir("efivars");
    assert_eq!(os::firmware(&d.join("none")), Firmware::Bios);
    std::fs::create_dir_all(d.join("efivars")).unwrap();
    // Not mounted: an empty folder.
    assert!(os::get(&d, "BootOrder").is_err());
    std::fs::write(
        d.join("efivars").join(format!("BootOrder-{GLOBAL}")),
        [7, 0, 0, 0, 1, 0],
    )
    .unwrap();
    assert_eq!(os::firmware(&d), Firmware::Uefi);
    assert_eq!(os::get(&d, "BootOrder").unwrap(), Some(vec![1, 0]));
    assert_eq!(os::get(&d, BOOT_NEXT).unwrap(), None);
    os::set(&d, BOOT_NEXT, Some(&[3, 0])).unwrap();
    let f = d.join("efivars").join(format!("{BOOT_NEXT}-{GLOBAL}"));
    assert_eq!(std::fs::read(&f).unwrap(), [7, 0, 0, 0, 3, 0]);
    os::set(&d, BOOT_NEXT, None).unwrap();
    os::set(&d, BOOT_NEXT, None).unwrap();
    assert!(!f.exists());
}
