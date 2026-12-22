// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What each service gets of what they share (docs/design/
//! scalability-device-side-decisions-queues-and-server-pools.md, "Build spec: connections and CPU"):
//!
//! - **Database connections:** `MDM_DB_CONNECTIONS` is how many this container may open at most. Each
//!   service gets its part as `MDM_DB_POOL`. Unset: nothing is handed out and every service opens
//!   at most its built-in number.
//! - **CPU:** `mdm-staging` works in the background (downloads, scans, conversions), so it gives way
//!   to the services that answer devices and admins whenever the cores are busy.

/// A service's pool: the least it works with, and its built-in number, which is also its weight.
struct Pool {
    service: &'static str,
    least: u32,
    normal: u32,
}

const POOLS: [Pool; 4] = [
    Pool {
        service: "mdm-api",
        least: 4,
        normal: 10,
    },
    Pool {
        service: "mdm-device",
        least: 4,
        normal: 20,
    },
    Pool {
        service: "mdm-broker",
        least: 3,
        normal: 10,
    },
    Pool {
        service: "mdm-staging",
        least: 2,
        normal: 5,
    },
];

/// Connections `mdm-staging` keeps open beside its pool, one per listener (`LISTENERS` in its main.rs).
const STAGING_LISTENERS: u32 = 4;

/// Divide `total` connections among `services`. Everyone gets the least it works with, the rest goes
/// by weight, and the sum never exceeds `total`. An error when `total` is too small for that.
pub fn pools(total: u32, services: &[&'static str]) -> Result<Vec<(&'static str, u32)>, String> {
    let mine: Vec<&Pool> = POOLS
        .iter()
        .filter(|p| services.contains(&p.service))
        .collect();
    if mine.is_empty() {
        return Ok(vec![]);
    }
    let beside = if services.contains(&"mdm-staging") {
        STAGING_LISTENERS
    } else {
        0
    };
    let least = beside + mine.iter().map(|p| p.least).sum::<u32>();
    if total < least {
        return Err(format!(
            "MDM_DB_CONNECTIONS={total} is too small: these services need at least {least}"
        ));
    }
    let rest = u64::from(total - least);
    let weights: u64 = mine.iter().map(|p| u64::from(p.normal - p.least)).sum();
    Ok(mine
        .iter()
        .map(|p| {
            let extra = rest * u64::from(p.normal - p.least) / weights;
            (p.service, p.least + extra as u32)
        })
        .collect())
}

/// [`pools`] from the environment; nothing when `MDM_DB_CONNECTIONS` isn't set.
pub fn pools_from_env(services: &[&'static str]) -> Result<Vec<(&'static str, u32)>, String> {
    match std::env::var("MDM_DB_CONNECTIONS") {
        Ok(v) if !v.trim().is_empty() => {
            let total = v
                .trim()
                .parse()
                .map_err(|_| "MDM_DB_CONNECTIONS must be a whole number".to_string())?;
            pools(total, services)
        }
        _ => Ok(vec![]),
    }
}

/// How far a service steps back from the CPU (Unix niceness; 0 = not at all).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn niceness(service: &str) -> i32 {
    match service {
        "mdm-staging" => 10,
        _ => 0,
    }
}

/// Start `command` with [`niceness`]. Only ever lowers the priority, which needs no rights.
#[cfg(unix)]
pub fn give_way(command: &mut tokio::process::Command, service: &str) {
    extern "C" {
        fn nice(inc: i32) -> i32;
    }
    let by = niceness(service);
    if by > 0 {
        // SAFETY: runs between fork and exec, where only async-signal-safe calls are allowed. nice()
        // is a plain system call there: it allocates nothing and takes no lock.
        unsafe {
            command.pre_exec(move || {
                // A refusal is no reason not to start the service.
                nice(by);
                Ok(())
            });
        }
    }
}

#[cfg(not(unix))]
pub fn give_way(_: &mut tokio::process::Command, _: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [&str; 4] = ["mdm-api", "mdm-device", "mdm-broker", "mdm-staging"];

    #[test]
    fn the_built_in_numbers_come_out_of_their_own_total() {
        let total = STAGING_LISTENERS + POOLS.iter().map(|p| p.normal).sum::<u32>();
        assert_eq!(
            pools(total, &ALL).unwrap(),
            vec![
                ("mdm-api", 10),
                ("mdm-device", 20),
                ("mdm-broker", 10),
                ("mdm-staging", 5)
            ]
        );
    }

    #[test]
    fn never_more_than_the_total_and_never_less_than_needed() {
        for services in [&ALL[..], &ALL[..3], &ALL[1..2], &ALL[3..]] {
            let beside = if services.contains(&"mdm-staging") {
                STAGING_LISTENERS
            } else {
                0
            };
            for total in 0..400 {
                let Ok(p) = pools(total, services) else {
                    assert!(total < 17, "{total} should be enough for {services:?}");
                    continue;
                };
                assert_eq!(p.len(), services.len());
                assert!(beside + p.iter().map(|(_, n)| n).sum::<u32>() <= total);
                for (name, n) in p {
                    let pool = POOLS.iter().find(|x| x.service == name).unwrap();
                    assert!(n >= pool.least, "{name} {n} of {total}");
                }
            }
        }
    }

    #[test]
    fn too_few_says_how_many() {
        assert!(pools(16, &ALL).unwrap_err().contains("at least 17"));
        assert!(pools(17, &ALL).is_ok());
        // An edge has no database.
        assert_eq!(pools(1, &["mdm-edge"]), Ok(vec![]));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn staging_gives_way_and_the_others_do_not() {
        async fn started_with(service: &str) -> i32 {
            let mut c = tokio::process::Command::new("sh");
            c.args(["-c", "cut -d' ' -f19 /proc/self/stat"]);
            give_way(&mut c, service);
            let out = c.output().await.unwrap().stdout;
            String::from_utf8(out).unwrap().trim().parse().unwrap()
        }
        let usual = started_with("mdm-device").await;
        assert_eq!(started_with("mdm-staging").await, (usual + 10).min(19));
    }
}
