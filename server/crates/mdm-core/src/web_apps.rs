// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Web apps as installable apps (PLAN.md, "Web apps as installable apps"; docs/contracts/v1.md
//! §28): the catalogue entry's fields and their checks, the icon set the server makes, and the
//! W3C Web App Manifest written from an entry. Shared by the server and the agents.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

/// Setting types (§28.2).
pub const DESKTOP_TYPE: &str = "desktop.web_app@1";
pub const ANDROID_TYPE: &str = "android.web_app@1";

/// PNG sizes made for every icon (`purpose: any`), §28.3.
pub const PNG_SIZES: &[u32] = &[16, 24, 32, 48, 64, 128, 256, 512];
/// Maskable PNG sizes (Android adaptive icons), with a 20 % safe zone.
pub const MASKABLE_SIZES: &[u32] = &[192, 512];
/// Sizes inside the Windows `.ico`.
pub const ICO_SIZES: &[u32] = &[16, 24, 32, 48, 64, 128, 256];

/// Display modes of the W3C manifest the catalogue offers.
pub const DISPLAY_MODES: &[&str] = &["standalone", "minimal-ui", "browser"];

/// The admin-written fields of a catalogue entry (§28.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fields {
    pub name: String,
    #[serde(default)]
    pub short_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    pub start_url: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default = "default_display")]
    pub display: String,
    #[serde(default)]
    pub theme_color: Option<String>,
    #[serde(default)]
    pub background_color: Option<String>,
}

fn default_display() -> String {
    "standalone".into()
}

/// One file of an entry's icon set, all in the content store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconRef {
    pub sha256: String,
    pub size: u64,
    /// Width and height in pixels (the largest one for an `.ico`).
    pub px: u32,
    /// `png`, `ico` or `svg`.
    pub format: String,
    /// `any` or `maskable`.
    pub purpose: String,
}

/// A field that failed its check (`400` naming the field).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {message}")]
pub struct FieldError {
    pub field: &'static str,
    pub message: String,
}

fn bad(field: &'static str, message: impl Into<String>) -> FieldError {
    FieldError {
        field,
        message: message.into(),
    }
}

fn text(field: &'static str, v: &Option<String>, max: usize) -> Result<Option<String>, FieldError> {
    let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > max {
        return Err(bad(field, format!("at most {max} characters")));
    }
    if s.chars().any(char::is_control) {
        return Err(bad(field, "no control characters"));
    }
    Ok(Some(s.to_string()))
}

fn colour(field: &'static str, v: &Option<String>) -> Result<Option<String>, FieldError> {
    let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let ok = s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(bad(field, "a colour as #rrggbb"));
    }
    Ok(Some(s.to_ascii_lowercase()))
}

/// Check a start URL: absolute, `https` (or `http` for a host in `http_hosts`), no user name or
/// password, at most 2048 characters. Parsed, never matched by prefix.
pub fn check_start_url(raw: &str, http_hosts: &[String]) -> Result<Url, FieldError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(bad("start_url", "required"));
    }
    if raw.len() > 2048 {
        return Err(bad("start_url", "at most 2048 characters"));
    }
    let u = Url::parse(raw).map_err(|e| bad("start_url", format!("not a URL: {e}")))?;
    let host = u
        .host_str()
        .ok_or_else(|| bad("start_url", "needs a host"))?
        .to_ascii_lowercase();
    match u.scheme() {
        "https" => {}
        "http" if http_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) => {}
        "http" => {
            return Err(bad(
                "start_url",
                "plain http:// only for hosts listed in the setting web_apps.http_hosts",
            ))
        }
        other => return Err(bad("start_url", format!("scheme {other} is not allowed"))),
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad("start_url", "no user name or password in the URL"));
    }
    Ok(u)
}

/// The default scope: the start URL's origin and directory.
fn default_scope(start: &Url) -> String {
    let path = start.path();
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    format!("{}{}", start.origin().ascii_serialization(), dir)
}

/// Check and normalise every field (§28.1): trimmed texts within their limits, colours as
/// lower-case `#rrggbb`, a known display mode, a start URL that passes [`check_start_url`] and a
/// scope on the same origin whose path is a prefix of the start URL's path (default: the start
/// URL's directory).
pub fn validate(f: &Fields, http_hosts: &[String]) -> Result<Fields, FieldError> {
    let name = text("name", &Some(f.name.clone()), 100)?.ok_or_else(|| bad("name", "required"))?;
    let start = check_start_url(&f.start_url, http_hosts)?;
    let scope = match f.scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => default_scope(&start),
        Some(raw) => {
            let s = Url::parse(raw).map_err(|e| bad("scope", format!("not a URL: {e}")))?;
            if s.origin() != start.origin() {
                return Err(bad("scope", "must be on the same origin as start_url"));
            }
            if !start.path().starts_with(s.path()) {
                return Err(bad("scope", "start_url must lie inside the scope"));
            }
            if s.query().is_some() || s.fragment().is_some() {
                return Err(bad("scope", "no query or fragment"));
            }
            s.to_string()
        }
    };
    if !DISPLAY_MODES.contains(&f.display.as_str()) {
        return Err(bad("display", "standalone, minimal-ui or browser"));
    }
    Ok(Fields {
        name,
        short_name: text("short_name", &f.short_name, 30)?,
        description: text("description", &f.description, 500)?,
        publisher: text("publisher", &f.publisher, 100)?,
        category: text("category", &f.category, 50)?,
        start_url: start.to_string(),
        scope: Some(scope),
        display: f.display.clone(),
        theme_color: colour("theme_color", &f.theme_color)?,
        background_color: colour("background_color", &f.background_color)?,
    })
}

impl Fields {
    /// The name for launchers: `short_name`, else `name`.
    pub fn label(&self) -> &str {
        self.short_name.as_deref().unwrap_or(&self.name)
    }
}

/// AMAPI's display mode for a W3C one (`android.web_app@1` `displayMode`).
pub fn amapi_display(display: &str) -> &'static str {
    match display {
        "minimal-ui" => "MINIMAL_UI",
        "browser" => "MINIMAL_UI",
        _ => "STANDALONE",
    }
}

/// The W3C Web App Manifest of an entry (`GET /api/v1/web-apps/{id}/manifest`). `icon_src` turns
/// an icon's SHA-256 into the address the manifest lists.
pub fn manifest(
    app_id: &str,
    f: &Fields,
    icons: &[IconRef],
    icon_src: impl Fn(&str) -> String,
) -> Value {
    let icons: Vec<Value> = icons
        .iter()
        .filter(|i| i.format == "png")
        .map(|i| {
            json!({"src": icon_src(&i.sha256), "sizes": format!("{0}x{0}", i.px),
                   "type": "image/png", "purpose": i.purpose})
        })
        .collect();
    let mut m = json!({
        "id": format!("mydm:{app_id}"),
        "name": f.name,
        "short_name": f.label(),
        "start_url": f.start_url,
        "scope": f.scope,
        "display": f.display,
        "icons": icons,
    });
    let o = m.as_object_mut().expect("object");
    for (k, v) in [
        ("description", &f.description),
        ("theme_color", &f.theme_color),
        ("background_color", &f.background_color),
    ] {
        if let Some(v) = v {
            o.insert(k.into(), Value::String(v.clone()));
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(start: &str) -> Fields {
        Fields {
            name: " Intranet ".into(),
            start_url: start.into(),
            display: "standalone".into(),
            ..Fields::default()
        }
    }

    #[test]
    fn start_urls_are_parsed_and_limited() {
        let hosts = vec!["wiki.corp.lan".to_string()];
        assert!(check_start_url("https://example.com/app/", &[]).is_ok());
        assert!(check_start_url("http://wiki.corp.lan/", &hosts).is_ok());
        assert!(check_start_url("http://WIKI.corp.lan/", &hosts).is_ok());
        for bad in [
            "",
            "http://example.com/",
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "https://user:pw@example.com/",
            "https://user@example.com/",
            "example.com",
            "ftp://example.com/",
        ] {
            assert!(check_start_url(bad, &hosts).is_err(), "{bad}");
        }
        let long = format!("https://example.com/{}", "a".repeat(2100));
        assert!(check_start_url(&long, &[]).is_err());
    }

    #[test]
    fn fields_are_normalised() {
        let mut x = f("https://example.com/portal/home?x=1");
        x.theme_color = Some("#AABBCC".into());
        x.short_name = Some("  ".into());
        let v = validate(&x, &[]).unwrap();
        assert_eq!(v.name, "Intranet");
        assert_eq!(v.short_name, None);
        assert_eq!(v.label(), "Intranet");
        assert_eq!(v.scope.as_deref(), Some("https://example.com/portal/"));
        assert_eq!(v.theme_color.as_deref(), Some("#aabbcc"));
    }

    #[test]
    fn scope_must_hold_the_start_url() {
        let mut x = f("https://example.com/portal/home");
        x.scope = Some("https://example.com/".into());
        assert!(validate(&x, &[]).is_ok());
        x.scope = Some("https://example.com/other/".into());
        assert_eq!(validate(&x, &[]).unwrap_err().field, "scope");
        x.scope = Some("https://evil.example/portal/".into());
        assert_eq!(validate(&x, &[]).unwrap_err().field, "scope");
    }

    #[test]
    fn bad_fields_are_named() {
        let mut x = f("https://example.com/");
        x.name = "".into();
        assert_eq!(validate(&x, &[]).unwrap_err().field, "name");
        let mut x = f("https://example.com/");
        x.short_name = Some("a".repeat(31));
        assert_eq!(validate(&x, &[]).unwrap_err().field, "short_name");
        let mut x = f("https://example.com/");
        x.description = Some("line\u{7}".into());
        assert_eq!(validate(&x, &[]).unwrap_err().field, "description");
        let mut x = f("https://example.com/");
        x.background_color = Some("red".into());
        assert_eq!(validate(&x, &[]).unwrap_err().field, "background_color");
        let mut x = f("https://example.com/");
        x.display = "fullscreen".into();
        assert_eq!(validate(&x, &[]).unwrap_err().field, "display");
    }

    #[test]
    fn manifest_lists_png_icons() {
        let v = validate(&f("https://example.com/a/"), &[]).unwrap();
        let icons = vec![
            IconRef {
                sha256: "ab".into(),
                size: 10,
                px: 192,
                format: "png".into(),
                purpose: "maskable".into(),
            },
            IconRef {
                sha256: "cd".into(),
                size: 10,
                px: 256,
                format: "ico".into(),
                purpose: "any".into(),
            },
        ];
        let m = manifest("id-1", &v, &icons, |s| format!("/i/{s}"));
        assert_eq!(m["id"], "mydm:id-1");
        assert_eq!(m["icons"].as_array().unwrap().len(), 1);
        assert_eq!(m["icons"][0]["sizes"], "192x192");
        assert_eq!(m["scope"], "https://example.com/a/");
        assert!(m.get("theme_color").is_none());
    }
}
