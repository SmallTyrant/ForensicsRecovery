use std::path::Path;
use std::process::Command;

fn detect_git_commit_hash() -> String {
    let output = match Command::new("git").args(["rev-parse", "HEAD"]).output() {
        Ok(out) if out.status.success() => out,
        _ => return String::from("nogit"),
    };

    let raw = match std::str::from_utf8(&output.stdout) {
        Ok(text) => text.trim(),
        Err(_) => return String::from("nogit"),
    };

    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return String::from("nogit");
    }

    raw.to_ascii_lowercase()
}

fn main() {
    println!("cargo:rerun-if-env-changed=GIT_COMMIT_HASH");
    if Path::new("../../.git/HEAD").exists() {
        println!("cargo:rerun-if-changed=../../.git/HEAD");
    }
    if Path::new("../../.git/refs").exists() {
        println!("cargo:rerun-if-changed=../../.git/refs");
    }

    let commit_hash = detect_git_commit_hash();
    println!("cargo:rustc-env=GIT_COMMIT_HASH={commit_hash}");
}
