//! Starts the real program with a stand-in for RustScan, which prints what RustScan prints.
#![cfg(unix)]
use std::{
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_porthound"))
        .args(["scan", "--no-banner", "--timeout", "1", "-f", "json"])
        .args(args)
        .env("PATH", dir)
        .env("HOME", dir)
        .env("XDG_DATA_HOME", dir)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn finds_ports_with_another_program() {
    let dir = std::env::temp_dir().join(format!("porthound-ports-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();

    // Nothing installed and nobody to ask.
    let o = run(&dir, &["127.0.0.1"]);
    let e = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(1));
    assert!(e.contains("Give ports, such as 127.0.0.1:22,80"), "{e}");
    assert!(o.stdout.is_empty());

    assert!(e.contains("no port scanner was found"), "{e}");

    let tool = dir.join("rustscan");
    let script = |body: &str| {
        std::fs::write(&tool, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    // An address nobody asked for must not be scanned.
    script(&format!(
        "echo \"$@\" > {}/args\necho '[!] warning'\necho '127.0.0.1 -> [{port}]'\necho '127.0.0.9 -> [{port}]'",
        dir.display()
    ));
    let o = run(&dir, &["localhost", "--exclude", "::1"]);
    let r: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(r["ports"].as_array().unwrap().len(), 1);
    assert_eq!(r["ports"][0]["port"], port);
    assert_eq!(r["ports"][0]["host"], "localhost");
    assert!(r["notes"].to_string().contains("found by RustScan"));
    assert!(String::from_utf8_lossy(&o.stderr).contains("Port discovery by RustScan"));
    let args = std::fs::read_to_string(dir.join("args")).unwrap();
    assert!(args.contains("--greppable") && args.trim().ends_with("--addresses 127.0.0.1"));

    // With ports, the other program is not started.
    std::fs::remove_file(dir.join("args")).unwrap();
    assert!(run(&dir, &[&format!("127.0.0.1:{port}")]).status.success());
    assert!(!dir.join("args").exists());

    // The one that was asked for is used, or none.
    let o = run(&dir, &["127.0.0.1", "--port-scanner", "naabu"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("Naabu is not installed"));

    // Nothing found, and a failure.
    script("exit 0");
    let o = run(&dir, &["127.0.0.1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("found no open TCP ports"));
    script("exit 3");
    let o = run(&dir, &["127.0.0.1"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("RustScan failed"));
    std::fs::remove_dir_all(&dir).unwrap();
}
