// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A database login per service (docs/design/database-roles-per-service.md): each service gets a
//! URL with its own role, and only `mdm-api` the owner's. The passwords are derived from the
//! owner's, so there is nothing to set and several containers on one database agree.

use std::time::Duration;
use tokio::sync::watch;

/// How long the other services wait for `mdm-api` to set up their roles. After the first start
/// the roles exist, so they are started anyway then: devices are served while `mdm-api` can't be.
const ROLES_WAIT: Duration = Duration::from_secs(120);

/// `mdm-api`'s answer: `None` not yet, `Some(true)` the roles are ready, `Some(false)` this
/// database login can't make them and every service uses it.
pub type Roles = watch::Sender<Option<bool>>;

/// A service, the last part of its role's name, and what it must not find in its environment.
struct Login {
    service: &'static str,
    role: &'static str,
    hide: &'static [&'static str],
}

const LOGINS: &[Login] = &[
    Login {
        service: "mdm-device",
        role: "device",
        hide: &[],
    },
    Login {
        service: "mdm-broker",
        role: "broker",
        hide: &[],
    },
    Login {
        service: "mdm-staging",
        role: "staging",
        hide: &["MDM_KEK"],
    },
];

/// Only `mdm-api` needs these.
const API_ONLY: &[&str] = &[
    "MDM_ADMIN_TOKENS",
    "MDM_ADMIN_TOKEN",
    "MDM_SETUP_CODE",
    LOGINS_VAR,
    "MDM_STAGING_DB_PASSWORD",
];

/// How `mdm-api` learns the logins to make: `<service>=<role>:<password>`, comma-separated.
const LOGINS_VAR: &str = "MDM_SERVICE_LOGINS";

/// A role belongs to the whole PostgreSQL server, so it is named after the database:
/// `mdm_device` for the usual `mdm`, and another one for another installation on that server.
fn role_name(database: &str, role: &str) -> String {
    let db: String = database
        .chars()
        .take(50)
        .map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9') => c,
            _ => '_',
        })
        .collect();
    format!("{db}_{role}")
}

/// Variables to take out of a service's environment, whatever login it uses.
pub fn hidden(service: &str) -> Vec<&'static str> {
    if service == "mdm-api" {
        return vec![];
    }
    let own = LOGINS.iter().find(|l| l.service == service);
    API_ONLY
        .iter()
        .chain(own.map(|l| l.hide).unwrap_or_default())
        .copied()
        .collect()
}

/// The password of `role`, from the owner's. Slow on purpose: a service that is taken over knows
/// its own password and must not get the owner's by trying.
fn derive(owner: &str, role: &str) -> anyhow::Result<String> {
    let mut out = [0u8; 24];
    argon2::Argon2::default()
        .hash_password_into(
            owner.as_bytes(),
            format!("mdm-db-login@1/{role}").as_bytes(),
            &mut out,
        )
        .map_err(|e| anyhow::anyhow!("deriving a database password: {e}"))?;
    Ok(out.iter().map(|b| format!("{b:02x}")).collect())
}

/// The logins of this supervisor's services.
#[derive(Default)]
pub struct Logins {
    /// (service, URL with its own role)
    urls: Vec<(&'static str, String)>,
    /// For `mdm-api`, which makes the roles ([`LOGINS_VAR`]).
    to_make: Vec<String>,
}

impl Logins {
    /// For the services beside `mdm-api`. Empty (one login for all, as before) where the URL has
    /// no password to derive from or isn't a URL.
    pub fn new(
        owner_url: &str,
        services: &[&'static str],
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let mut out = Self::default();
        if !services.contains(&"mdm-api") {
            return Ok(out);
        }
        let Ok(url) = reqwest::Url::parse(owner_url) else {
            return Ok(out);
        };
        let Some(owner) = url.password().filter(|p| !p.is_empty()) else {
            return Ok(out);
        };
        for l in LOGINS.iter().filter(|l| services.contains(&l.service)) {
            // Staging set up by hand keeps what the admin chose.
            if l.service == "mdm-staging"
                && (env("MDM_STAGING_DATABASE_URL").is_some()
                    || env("MDM_STAGING_MIGRATE").as_deref() == Some("1"))
            {
                continue;
            }
            let chosen = env("MDM_STAGING_DB_PASSWORD").filter(|_| l.service == "mdm-staging");
            let (role, password) = match chosen {
                // mdm-api makes this one from the same variable.
                Some(p) => ("mdm_staging".to_string(), p),
                None => {
                    let role = role_name(url.path().trim_matches('/'), l.role);
                    let password = derive(owner, &role)?;
                    out.to_make.push(format!("{}={role}:{password}", l.service));
                    (role, password)
                }
            };
            let mut u = url.clone();
            // PostgreSQL URLs always have a host here, so both calls succeed.
            if u.set_username(&role).is_err() || u.set_password(Some(&password)).is_err() {
                return Ok(Self::default());
            }
            out.urls.push((l.service, u.to_string()));
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
    }

    /// What `mdm-api` gets in its environment.
    pub fn for_api(&self) -> Vec<(String, String)> {
        vec![(LOGINS_VAR.to_string(), self.to_make.join(","))]
    }

    /// The URL of one service's own login.
    pub fn url(&self, service: &str) -> Option<String> {
        self.urls
            .iter()
            .find(|(s, _)| *s == service)
            .map(|(_, u)| u.clone())
    }
}

/// Wait for `mdm-api`'s answer; false when the services have to use the owner's login.
pub async fn own_login(roles: &mut watch::Receiver<Option<bool>>) -> bool {
    let answer = tokio::time::timeout(ROLES_WAIT, roles.wait_for(Option::is_some)).await;
    !matches!(answer, Ok(Ok(v)) if *v == Some(false))
}

/// `MDM-DB-ROLES ready|unavailable` on `mdm-api`'s standard output.
pub fn parse(line: &str) -> Option<bool> {
    match line.trim().strip_prefix("MDM-DB-ROLES ")? {
        "ready" => Some(true),
        "unavailable" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "postgres://mdm:p%40ss-owner@db:5432/mdm?sslmode=disable";
    const ALL: &[&str] = &["mdm-api", "mdm-device", "mdm-broker", "mdm-staging"];

    #[test]
    fn each_service_gets_its_own_login() {
        let l = Logins::new(URL, ALL, |_| None).unwrap();
        let u = reqwest::Url::parse(&l.url("mdm-device").unwrap()).unwrap();
        assert_eq!(u.username(), "mdm_device");
        assert_eq!(u.host_str(), Some("db"));
        assert_eq!((u.path(), u.query()), ("/mdm", Some("sslmode=disable")));
        assert_eq!(
            l.url("mdm-api"),
            None,
            "the owner's login stays with mdm-api"
        );
        // Distinct, without the owner's password, the same at the next start, new with a new one.
        let pw: std::collections::HashSet<_> = l
            .to_make
            .iter()
            .map(|p| p.rsplit(':').next().unwrap())
            .collect();
        assert_eq!(pw.len(), 3);
        for s in &ALL[1..] {
            assert!(!l.url(s).unwrap().contains("ss-owner"));
        }
        let again = Logins::new(URL, ALL, |_| None).unwrap();
        assert_eq!(again.to_make, l.to_make);
        let changed = Logins::new(&URL.replace("ss-owner", "new"), ALL, |_| None).unwrap();
        assert_ne!(changed.to_make, l.to_make);
        // Another installation's database on the same PostgreSQL server has its own roles.
        let other = Logins::new(&URL.replace("/mdm?", "/Lab-2?"), ALL, |_| None).unwrap();
        assert!(other
            .url("mdm-device")
            .unwrap()
            .starts_with("postgres://lab_2_device:"));
    }

    #[test]
    fn one_login_where_roles_make_no_sense() {
        let none = |u: &str, s: &[&'static str]| Logins::new(u, s, |_| None).unwrap().is_empty();
        assert!(none("postgres://mdm@db/mdm", ALL), "no password");
        assert!(none("host=db user=mdm", ALL), "not a URL");
        assert!(none(URL, &["mdm-device"]), "the old edge has no mdm-api");
    }

    #[test]
    fn staging_set_up_by_hand_is_kept() {
        let own = |k: &str| (k == "MDM_STAGING_DB_PASSWORD").then(|| "chosen-by-the-admin".into());
        let l = Logins::new(URL, ALL, own).unwrap();
        assert!(l
            .url("mdm-staging")
            .unwrap()
            .contains("mdm_staging:chosen-by-the-admin@"));
        let url = |k: &str| (k == "MDM_STAGING_DATABASE_URL").then(|| "postgres://x/y".into());
        assert_eq!(Logins::new(URL, ALL, url).unwrap().url("mdm-staging"), None);
    }

    #[test]
    fn secrets_stay_where_they_are_needed() {
        assert!(hidden("mdm-api").is_empty());
        assert!(hidden("mdm-device").contains(&"MDM_ADMIN_TOKENS"));
        assert!(!hidden("mdm-device").contains(&"MDM_KEK"));
        assert!(hidden("mdm-staging").contains(&"MDM_KEK"));
    }

    #[test]
    fn answers() {
        assert_eq!(parse("MDM-DB-ROLES ready"), Some(true));
        assert_eq!(parse("MDM-DB-ROLES unavailable\n"), Some(false));
        assert_eq!(parse("MDM-PROGRESS {}"), None);
    }

    #[tokio::test]
    async fn waits_for_the_answer() {
        let (tx, mut rx) = watch::channel(None);
        tx.send_replace(Some(false));
        assert!(!own_login(&mut rx).await);
        tx.send_replace(Some(true));
        assert!(own_login(&mut rx).await);
    }
}
