// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Lab only (Windows, run as SYSTEM): check the two Windows pieces of the Ask IT tile on a lab VM
//! without the tile (docs/contracts/v1.md §18).
//!
//!   uac_spike consent            waits up to 2 minutes for an administrator prompt, then prints
//!                                consent.exe's arguments, the AppInfo block's strings and the
//!                                program the agent reads from it
//!   uac_spike start <sid> <session> <program> [args…]
//!                                starts the program as that account, elevated, on that session's
//!                                desktop (the account must be an administrator already)

#[cfg(windows)]
fn main() {
    use mdm_agent::elevate;
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("consent") => {
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_secs(120) {
                let o = std::process::Command::new("tasklist")
                    .args(["/FI", "IMAGENAME eq consent.exe", "/FO", "CSV", "/NH"])
                    .output()
                    .expect("tasklist");
                let out = String::from_utf8_lossy(&o.stdout).to_string();
                if let Some(line) = out.lines().find(|l| l.contains("consent.exe")) {
                    let pid: u32 = line
                        .split(',')
                        .nth(1)
                        .map(|p| p.trim_matches('"'))
                        .and_then(|p| p.parse().ok())
                        .expect("pid");
                    println!("consent.exe pid {pid}");
                    match elevate::prompt_block(pid) {
                        Ok((cmd, block)) => {
                            println!("arguments: {cmd}");
                            println!("block: {} bytes", block.len());
                            for (i, c) in block.chunks(32).enumerate().take(64) {
                                let hex: Vec<String> =
                                    c.iter().map(|b| format!("{b:02x}")).collect();
                                println!("{:04x}  {}", i * 32, hex.join(" "));
                            }
                            for s in elevate::utf16_strings(&block, 3) {
                                println!("string: {s}");
                            }
                        }
                        Err(e) => println!("prompt_block failed: {e}"),
                    }
                    match elevate::prompt_program(pid) {
                        Ok(argv) => println!("program: {argv:?}"),
                        Err(e) => println!("prompt_program failed: {e}"),
                    }
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            println!("no prompt within 2 minutes");
        }
        Some("start") if args.len() >= 4 => {
            let session: u32 = args[2].parse().expect("session");
            match elevate::start_elevated(&args[1], session, &args[3..], None) {
                Ok(pid) => println!("started, process {pid}"),
                Err(e) => println!("start_elevated failed: {e}"),
            }
        }
        _ => eprintln!("usage: uac_spike consent | start <sid> <session> <program> [args…]"),
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
