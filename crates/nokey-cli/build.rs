use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=NOKEY_VERSION");
    println!("cargo:rerun-if-env-changed=NOKEY_COMMIT");
    println!("cargo:rerun-if-env-changed=NOKEY_DATE");
    println!("cargo:rerun-if-env-changed=RUSTC");

    let version = std::env::var("NOKEY_VERSION")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "dev".to_string());
    let commit = std::env::var("NOKEY_COMMIT")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let date = std::env::var("NOKEY_DATE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rustc unknown".to_string());

    println!("cargo:rustc-env=NOKEY_VERSION={version}");
    println!("cargo:rustc-env=NOKEY_COMMIT={commit}");
    println!("cargo:rustc-env=NOKEY_DATE={date}");
    println!("cargo:rustc-env=NOKEY_RUSTC_VERSION={rustc_version}");
}
