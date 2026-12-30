use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::error::AuditResult;

static BINARY_SHA256_ONCE: OnceLock<String> = OnceLock::new();

/// Streams a file from disk in 64 KiB chunks and returns its lowercase hex SHA-256 digest.
pub fn compute_file_sha256(path: &Path) -> AuditResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Computes the running executable's SHA-256 digest once on startup and caches it for the process lifetime.
pub fn current_binary_sha256() -> AuditResult<String> {
    if let Some(cached) = BINARY_SHA256_ONCE.get() {
        return Ok(cached.clone());
    }

    let exe_path = std::env::current_exe()?;
    let computed = compute_file_sha256(&exe_path)?;
    Ok(BINARY_SHA256_ONCE.get_or_init(|| computed).clone())
}
