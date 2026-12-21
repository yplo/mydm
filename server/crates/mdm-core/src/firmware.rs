// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a PC's firmware (SMBIOS) says about the machine: which texts are placeholders its maker
//! left in, which serial number identifies it, and the name people know it by. One set of rules
//! for agent and server (docs/design/device-inventory-and-change-history.md, "Serial numbers and
//! hardware names").

/// Where a device's serial number comes from when it isn't the system serial number.
pub const BASEBOARD: &str = "baseboard";
/// The SMBIOS system UUID stands in for a serial number.
pub const SYSTEM_UUID: &str = "system_uuid";

/// Texts makers leave in firmware fields they never filled in, in lower case.
const PLACEHOLDERS: &[&str] = &[
    "$(default_string)",
    "all series",
    "asset tag",
    "asset-1234567890",
    "base board serial number",
    "board serial number",
    "bsn12345678901234567",
    "bss-0123456789",
    "chassis asset tag",
    "chassis serial number",
    "default",
    "default string",
    "empty",
    "invalid",
    "mb-1234567890",
    "n/a",
    "no asset information",
    "no asset tag",
    "none",
    "not applicable",
    "not available",
    "not specified",
    "null",
    "o.e.m.",
    "oem",
    "serial",
    "serial number",
    "system manufacturer",
    "system product name",
    "system serial number",
    "system version",
    "tbd by oem",
    "to be filled by o.e.m",
    "to be filled by o.e.m.",
    "undefined",
    "unknown",
];

/// Whether a firmware text says nothing: empty, a maker's placeholder, or one character repeated
/// (`0000`, `FFFF`, `....`).
pub fn is_placeholder(s: &str) -> bool {
    let l = s.trim().to_ascii_lowercase();
    if PLACEHOLDERS.contains(&l.as_str()) {
        return true;
    }
    let mut rest = l.chars().filter(|c| !c.is_whitespace());
    match rest.next() {
        None => true,
        Some(first) => rest.all(|c| c == first),
    }
}

/// Whether a serial number is a placeholder: as [`is_placeholder`], or digits counted up
/// (`0123456789`, `12345678`).
pub fn is_placeholder_serial(s: &str) -> bool {
    let t = s.trim();
    is_placeholder(t)
        || (t.len() >= 8
            && t.starts_with(['0', '1'])
            && "012345678901234567890123456789".contains(t))
}

/// Whether an SMBIOS UUID names one machine. Some makers ship every board with the same one.
pub fn meaningful_uuid(s: &str) -> bool {
    const SHARED: &[&str] = &[
        // AMI's sample value, as printed by the OS and byte-swapped.
        "03000200-0400-0500-0006-000700080009",
        "00020003-0004-0005-0006-000700080009",
        "12345678-1234-5678-90ab-cddeefaabbcc",
    ];
    let l = s.trim().to_ascii_lowercase();
    l.len() == 36
        && l.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
        && !SHARED.contains(&l.as_str())
        && !is_placeholder(&l.replace('-', ""))
}

/// The number that identifies a machine and where it comes from: the system serial number (`None`),
/// else the mainboard's ([`BASEBOARD`]), else the system UUID ([`SYSTEM_UUID`]).
pub fn device_serial(
    system: Option<&str>,
    baseboard: Option<&str>,
    uuid: Option<&str>,
) -> Option<(String, Option<&'static str>)> {
    let usable = |s: &&str| s.trim().len() >= 4 && !is_placeholder_serial(s);
    if let Some(s) = system.filter(usable) {
        return Some((s.trim().to_string(), None));
    }
    if let Some(s) = baseboard.filter(usable) {
        return Some((s.trim().to_string(), Some(BASEBOARD)));
    }
    uuid.filter(|u| meaningful_uuid(u))
        .map(|u| (u.trim().to_ascii_lowercase(), Some(SYSTEM_UUID)))
}

/// How good a serial number's source is; lower is better. A source a newer agent sends and this
/// build doesn't know comes last.
pub fn source_rank(source: Option<&str>) -> u8 {
    match source {
        None => 0,
        Some(BASEBOARD) => 1,
        Some(SYSTEM_UUID) => 2,
        Some(_) => 3,
    }
}

/// The firmware's texts about a machine, as read.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub family: Option<String>,
    pub board_vendor: Option<String>,
    pub board_product: Option<String>,
}

/// A firmware text worth showing.
pub fn real(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !is_placeholder(s))
}

impl Names {
    /// Who made the machine, or its mainboard when the firmware doesn't say.
    pub fn maker(&self) -> Option<&str> {
        real(&self.vendor).or_else(|| real(&self.board_vendor))
    }

    /// The name people know the machine by (`Venus series`, `ThinkPad X1 Carbon Gen 9`). Lenovo
    /// puts a machine type (`20XWCTO1WW`) in the product name and the name in the version. A PC
    /// built from parts often names only its mainboard.
    pub fn name(&self) -> Option<&str> {
        let lenovo = self
            .maker()
            .is_some_and(|v| v.to_ascii_lowercase().contains("lenovo"));
        // Other Lenovo machines have a revision there (`07`, `1.0`) or only the maker's name.
        let worded = |s: &&str| {
            let l = s.to_ascii_lowercase();
            s.chars().filter(char::is_ascii_alphabetic).count() >= 3
                && l != "lenovo"
                && l != "lenovo product"
        };
        lenovo
            .then(|| {
                real(&self.version)
                    .filter(worded)
                    .or_else(|| real(&self.family).filter(worded))
            })
            .flatten()
            .or_else(|| real(&self.product))
            .or_else(|| real(&self.family))
            .or_else(|| real(&self.board_product))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn placeholders() {
        for s in [
            "",
            "  ",
            "Default string",
            "To Be Filled By O.E.M.",
            "To be filled by O.E.M",
            "System Serial Number",
            "None",
            "0000000000",
            "0000 0000",
            "FFFFFFFF",
            "..........",
            "0123456789",
            "123456789",
            "1234567890",
            "N/A",
        ] {
            assert!(is_placeholder_serial(s), "{s:?}");
        }
        for s in [
            "K7BSC784042A1040988",
            "PF3ABC12",
            "VMware-56 4d 9a 1f",
            "12345",
            "5CD1234567",
        ] {
            assert!(!is_placeholder_serial(s), "{s:?}");
        }
    }

    #[test]
    fn uuids() {
        assert!(meaningful_uuid("B7686C80-7088-11EE-8CDC-9A61A00C4700"));
        for u in [
            "00000000-0000-0000-0000-000000000000",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "03000200-0400-0500-0006-000700080009",
            "not a uuid",
            "",
        ] {
            assert!(!meaningful_uuid(u), "{u:?}");
        }
    }

    #[test]
    fn serial_falls_back_and_says_so() {
        let (board, uuid) = (
            Some("K7BSC784042A1040988"),
            Some("B7686C80-7088-11EE-8CDC-9A61A00C4700"),
        );
        assert_eq!(
            device_serial(Some(" PF3ABC12 "), board, uuid),
            Some(("PF3ABC12".into(), None))
        );
        assert_eq!(
            device_serial(Some("Default string"), board, uuid),
            Some(("K7BSC784042A1040988".into(), Some(BASEBOARD)))
        );
        assert_eq!(
            device_serial(Some("Default string"), Some("Default string"), uuid),
            Some((
                "b7686c80-7088-11ee-8cdc-9a61a00c4700".into(),
                Some(SYSTEM_UUID)
            ))
        );
        assert_eq!(device_serial(None, None, None), None);
        assert!(source_rank(None) < source_rank(Some(BASEBOARD)));
        assert!(source_rank(Some(BASEBOARD)) < source_rank(Some(SYSTEM_UUID)));
        assert!(source_rank(Some(SYSTEM_UUID)) < source_rank(Some("something_newer")));
    }

    #[test]
    fn names_people_know() {
        let minisforum = Names {
            vendor: some("Micro Computer (HK) Tech Limited"),
            product: some("Venus series"),
            version: some("Default string"),
            family: some("Default string"),
            board_vendor: some("Shenzhen Meigao Electronic Equipment Co.,Ltd"),
            board_product: some("F7BSC"),
        };
        assert_eq!(minisforum.name(), Some("Venus series"));
        assert_eq!(minisforum.maker(), Some("Micro Computer (HK) Tech Limited"));
        let thinkpad = Names {
            vendor: some("LENOVO"),
            product: some("20XWCTO1WW"),
            version: some("ThinkPad X1 Carbon Gen 9"),
            family: some("ThinkPad X1 Carbon Gen 9"),
            ..Default::default()
        };
        assert_eq!(thinkpad.name(), Some("ThinkPad X1 Carbon Gen 9"));
        let server = Names {
            vendor: some("Lenovo"),
            product: some("ThinkSystem SR650 -[7X06CTO1WW]-"),
            version: some("07"),
            ..Default::default()
        };
        assert_eq!(server.name(), Some("ThinkSystem SR650 -[7X06CTO1WW]-"));
        let hp = Names {
            vendor: some("HP"),
            product: some("HP EliteBook 840 G8 Notebook PC"),
            version: some("Type1ProductConfigId"),
            family: some("103C_5336AN HP EliteBook"),
            ..Default::default()
        };
        assert_eq!(hp.name(), Some("HP EliteBook 840 G8 Notebook PC"));
        let self_built = Names {
            vendor: some("System manufacturer"),
            product: some("System Product Name"),
            version: some("System Version"),
            family: some("To be filled by O.E.M."),
            board_vendor: some("ASUSTeK COMPUTER INC."),
            board_product: some("ROG STRIX B550-F GAMING"),
        };
        assert_eq!(self_built.maker(), Some("ASUSTeK COMPUTER INC."));
        assert_eq!(self_built.name(), Some("ROG STRIX B550-F GAMING"));
        assert_eq!(Names::default().name(), None);
    }
}
