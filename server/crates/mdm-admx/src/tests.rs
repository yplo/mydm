// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
use super::*;
use serde_json::json;

/// A small template written for these tests (not a Microsoft file).
const ADMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitions revision="1.2" schemaVersion="1.0"
    xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <policyNamespaces>
    <target prefix="lab" namespace="MyDM.Lab" />
    <using prefix="windows" namespace="Microsoft.Policies.Windows" />
  </policyNamespaces>
  <resources minRequiredRevision="1.0" />
  <supportedOn><definitions>
    <definition name="SUPPORTED_Lab" displayName="$(string.SUPPORTED_Lab)" />
  </definitions></supportedOn>
  <categories>
    <category name="Lab" displayName="$(string.Lab)"><parentCategory ref="windows:WindowsComponents" /></category>
    <category name="Sub" displayName="$(string.Sub)"><parentCategory ref="Lab" /></category>
  </categories>
  <policies>
    <policy name="Camera" class="Machine" displayName="$(string.Camera)" explainText="$(string.Camera_Help)"
        key="Software\Policies\Lab" valueName="NoCamera">
      <parentCategory ref="Sub" /><supportedOn ref="SUPPORTED_Lab" />
    </policy>
    <policy name="Mode" class="Both" displayName="$(string.Mode)" presentation="$(presentation.Mode)"
        key="Software\Policies\Lab\Mode">
      <parentCategory ref="Lab" />
      <enabledList><item valueName="On"><value><decimal value="1" /></value></item></enabledList>
      <disabledList><item valueName="On"><value><decimal value="0" /></value></item></disabledList>
      <elements>
        <boolean id="Strict" valueName="Strict"><trueValue><string>yes</string></trueValue><falseValue><string>no</string></falseValue></boolean>
        <decimal id="Minutes" valueName="Minutes" minValue="1" maxValue="60" required="true" />
        <text id="Banner" valueName="Banner" maxLength="10" expandable="true" />
        <enum id="Level" valueName="Level">
          <item displayName="$(string.Low)"><value><decimal value="1" /></value></item>
          <item displayName="$(string.High)"><value><string>high</string></value>
            <valueList><item key="Software\Policies\Lab\Extra" valueName="Audit"><value><decimal value="1" /></value></item></valueList></item>
        </enum>
        <list id="Sites" key="Software\Policies\Lab\Sites" valuePrefix="" />
        <list id="Pairs" key="Software\Policies\Lab\Pairs" explicitValue="true" additive="true" />
        <multiText id="Lines" valueName="Lines" maxStrings="2" />
      </elements>
    </policy>
    <policy name="Switch" class="User" displayName="$(string.Switch)" key="Software\Policies\Lab" valueName="Switch">
      <enabledValue><decimal value="4294967295" /></enabledValue>
      <disabledValue><string>off</string></disabledValue>
    </policy>
  </policies>
</policyDefinitions>"#;

const ADML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitionResources revision="1.2" schemaVersion="1.0"
    xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">
  <displayName>Lab</displayName><description>Lab</description>
  <resources>
    <stringTable>
      <string id="Lab">Lab components</string>
      <string id="Sub">Cameras</string>
      <string id="SUPPORTED_Lab">At least Windows 10</string>
      <string id="Camera">Turn off the camera</string>
      <string id="Camera_Help">Stops apps using the webcam.</string>
      <string id="Mode">Lab mode</string>
      <string id="Switch">Switch</string>
      <string id="Low">Low</string>
      <string id="High">High</string>
    </stringTable>
    <presentationTable>
      <presentation id="Mode">
        <text>Pick a mode.</text>
        <checkBox refId="Strict" defaultChecked="true">Strict mode</checkBox>
        <decimalTextBox refId="Minutes" defaultValue="15">Minutes</decimalTextBox>
        <textBox refId="Banner"><label>Banner</label><defaultValue>Hi</defaultValue></textBox>
        <dropdownList refId="Level" defaultItem="0">Level</dropdownList>
        <listBox refId="Sites">Sites</listBox>
        <listBox refId="Pairs">Pairs</listBox>
        <multiTextBox refId="Lines">Lines</multiTextBox>
      </presentation>
    </presentationTable>
  </resources>
</policyDefinitionResources>"#;

fn catalog() -> Catalog {
    let adml = BTreeMap::from([("en-US".to_string(), ADML.to_string())]);
    Catalog::new(vec![Template::parse("lab.admx", ADMX, &adml).unwrap()])
}

const MODE: &str = "MyDM.Lab:Mode";

#[test]
fn parses_and_searches() {
    let c = catalog();
    assert_eq!(c.len(), 3);
    let (n, hits) = c.search("webcam", None, None, "en-US", 0, 10);
    assert_eq!(n, 1);
    assert_eq!(hits[0].id, "MyDM.Lab:Camera");
    assert_eq!(hits[0].title, "Turn off the camera");
    // windows:WindowsComponents is not imported: the path stops at what is known.
    assert_eq!(hits[0].category, vec!["Lab components", "Cameras"]);
    assert_eq!(hits[0].supported_on.as_deref(), Some("At least Windows 10"));
    let (n, _) = c.search("", Some(Class::User), None, "en-US", 0, 10);
    assert_eq!(n, 2, "Mode (Both) and Switch (User)");
    let (n, _) = c.search("", None, Some("mydm.lab:lab"), "en-US", 0, 10);
    assert_eq!(n, 2, "Camera through Sub, and Mode");
    let (n, hits) = c.search_in("", None, Some("mydm.lab:lab"), true, "en-US", 0, 10);
    assert_eq!(n, 1, "direct: Mode only, Camera is in Sub");
    assert_eq!(hits[0].id, MODE);
    let (n, _) = c.search_in(
        "",
        Some(Class::User),
        Some("MyDM.Lab:Sub"),
        true,
        "en-US",
        0,
        10,
    );
    assert_eq!(n, 0, "Sub holds only the computer policy Camera");
    let cats = c.categories("en-US");
    let lab = cats.iter().find(|c| c.id == "MyDM.Lab:Lab").unwrap();
    assert_eq!((lab.machine, lab.user), (1, 1), "Mode counts for both");
    let sub = cats.iter().find(|c| c.id == "MyDM.Lab:Sub").unwrap();
    assert_eq!(
        (sub.machine, sub.user, sub.parent.as_deref()),
        (1, 0, Some("MyDM.Lab:Lab"))
    );
    let d = c.detail(MODE, "de-DE").unwrap();
    assert_eq!(d["elements"][0]["label"], "Strict mode");
    assert_eq!(d["elements"][1]["default"], 15);
    assert_eq!(
        d["elements"][3]["items"][1],
        json!({"id": "High", "title": "High"})
    );
}

#[test]
fn simple_policy_enabled_and_disabled() {
    let c = catalog();
    let (title, v) = c
        .resolve(
            "mydm.lab:camera",
            Class::Machine,
            State::Enabled,
            &Map::new(),
        )
        .unwrap();
    assert_eq!(title, "Turn off the camera");
    assert_eq!(
        v,
        vec![
            json!({"key": r"Software\Policies\Lab", "name": "NoCamera", "type": "dword", "data": 1})
        ]
    );
    let (_, v) = c
        .resolve(
            "MyDM.Lab:Camera",
            Class::Machine,
            State::Disabled,
            &Map::new(),
        )
        .unwrap();
    assert_eq!(
        v,
        vec![json!({"key": r"Software\Policies\Lab", "name": "NoCamera", "type": "delete"})]
    );
    assert!(c
        .resolve("MyDM.Lab:Camera", Class::User, State::Enabled, &Map::new())
        .is_err());
    let (_, v) = c
        .resolve("MyDM.Lab:Switch", Class::User, State::Enabled, &Map::new())
        .unwrap();
    assert_eq!(v[0]["data"], 4294967295u32);
    let (_, v) = c
        .resolve("MyDM.Lab:Switch", Class::User, State::Disabled, &Map::new())
        .unwrap();
    assert_eq!(v[0]["data"], "off");
}

#[test]
fn elements_enabled() {
    let c = catalog();
    let el = json!({"Strict": false, "Minutes": 30, "Banner": "%USER%", "Level": "High",
        "Sites": ["a.example", "b.example"], "Pairs": [{"name": "x", "value": "1"}], "Lines": ["one", "two"]});
    let (_, v) = c
        .resolve(MODE, Class::User, State::Enabled, el.as_object().unwrap())
        .unwrap();
    let k = r"Software\Policies\Lab\Mode";
    assert_eq!(
        v,
        vec![
            json!({"key": k, "name": "On", "type": "dword", "data": 1}),
            json!({"key": k, "name": "Strict", "type": "string", "data": "no"}),
            json!({"key": k, "name": "Minutes", "type": "dword", "data": 30}),
            json!({"key": k, "name": "Banner", "type": "expand_string", "data": "%USER%"}),
            json!({"key": k, "name": "Level", "type": "string", "data": "high"}),
            json!({"key": r"Software\Policies\Lab\Extra", "name": "Audit", "type": "dword", "data": 1}),
            json!({"key": r"Software\Policies\Lab\Sites", "name": "", "type": "delete_all"}),
            json!({"key": r"Software\Policies\Lab\Sites", "name": "1", "type": "string", "data": "a.example"}),
            json!({"key": r"Software\Policies\Lab\Sites", "name": "2", "type": "string", "data": "b.example"}),
            json!({"key": r"Software\Policies\Lab\Pairs", "name": "x", "type": "string", "data": "1"}),
            json!({"key": k, "name": "Lines", "type": "multi_string", "data": ["one", "two"]}),
        ]
    );
}

#[test]
fn defaults_and_limits() {
    let c = catalog();
    // Left out: presentation defaults (Strict checked, 15 minutes, "Hi", first level).
    let (_, v) = c
        .resolve(MODE, Class::Machine, State::Enabled, &Map::new())
        .unwrap();
    assert!(v.contains(&json!({"key": r"Software\Policies\Lab\Mode", "name": "Strict", "type": "string", "data": "yes"})));
    assert!(v.contains(&json!({"key": r"Software\Policies\Lab\Mode", "name": "Minutes", "type": "dword", "data": 15})));
    assert!(v.contains(
        &json!({"key": r"Software\Policies\Lab\Mode", "name": "Level", "type": "dword", "data": 1})
    ));
    for bad in [
        json!({"Minutes": 61}),
        json!({"Banner": "much too long"}),
        json!({"Level": "Medium"}),
        json!({"Lines": ["1", "2", "3"]}),
        json!({"Nope": 1}),
        json!({"Strict": "yes"}),
    ] {
        assert!(
            c.resolve(
                MODE,
                Class::Machine,
                State::Enabled,
                bad.as_object().unwrap()
            )
            .is_err(),
            "{bad}"
        );
    }
}

#[test]
fn elements_disabled() {
    let c = catalog();
    let (_, v) = c
        .resolve(MODE, Class::Machine, State::Disabled, &Map::new())
        .unwrap();
    let k = r"Software\Policies\Lab\Mode";
    assert_eq!(
        v,
        vec![
            json!({"key": k, "name": "On", "type": "dword", "data": 0}),
            json!({"key": k, "name": "Strict", "type": "string", "data": "no"}),
            json!({"key": k, "name": "Minutes", "type": "delete"}),
            json!({"key": k, "name": "Banner", "type": "delete"}),
            json!({"key": k, "name": "Level", "type": "delete"}),
            json!({"key": r"Software\Policies\Lab\Sites", "name": "", "type": "delete_all"}),
            json!({"key": r"Software\Policies\Lab\Pairs", "name": "", "type": "delete_all"}),
            json!({"key": k, "name": "Lines", "type": "delete"}),
        ]
    );
}

/// Every template on this PC (C:\Windows\PolicyDefinitions) parses, and every policy resolves
/// both ways unless it has a required element. Skipped where the folder doesn't exist (CI).
#[test]
fn windows_policy_definitions() {
    let dir = std::path::Path::new(r"C:\Windows\PolicyDefinitions");
    let Ok(rd) = std::fs::read_dir(dir) else {
        eprintln!("no PolicyDefinitions here; skipped");
        return;
    };
    let mut templates = vec![];
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("admx") {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let admx = decode_text(&std::fs::read(&p).unwrap()).unwrap();
        let mut adml = BTreeMap::new();
        if let Ok(s) = std::fs::read(dir.join("en-US").join(name.replace(".admx", ".adml"))) {
            adml.insert("en-US".to_string(), decode_text(&s).unwrap());
        }
        templates.push(Template::parse(&name, &admx, &adml).unwrap());
    }
    let c = Catalog::new(templates);
    assert!(c.len() > 1000, "{} policies", c.len());
    let ids: Vec<(String, Class)> = c
        .search("", None, None, "en-US", 0, usize::MAX)
        .1
        .into_iter()
        .map(|s| (s.id, s.class))
        .collect();
    let mut needs_input = 0;
    for (id, class) in &ids {
        let target = if *class == Class::User {
            Class::User
        } else {
            Class::Machine
        };
        if let Err(e) = c.resolve(id, target, State::Enabled, &Map::new()) {
            assert!(e.contains("is required"), "{id}: {e}");
            needs_input += 1;
        }
        c.resolve(id, target, State::Disabled, &Map::new())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert!(!c.detail(id, "en-US").unwrap()["title"]
            .as_str()
            .unwrap()
            .is_empty());
    }
    eprintln!(
        "{} policies, {} need a value to be enabled, {} categories",
        ids.len(),
        needs_input,
        c.categories("en-US").len()
    );
    let (n, hits) = c.search("lock screen camera", None, None, "en-US", 0, 5);
    assert!(n >= 1, "{hits:?}");
}
