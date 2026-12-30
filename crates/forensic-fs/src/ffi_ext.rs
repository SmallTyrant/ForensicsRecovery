//! Optional FFI Extension Interfaces & Clean License Boundary (`ewf`, `tsk`).
//!
//! ## License & Build Isolation Architecture
//!
//! The core workspace (`forensic-core`, `forensic-audit`, `forensic-io`, `forensic-partition`,
//! `forensic-fs`, `forensic-carver`, `forensic-cli`) is **100% pure Rust** under **`MIT OR Apache-2.0`**
//! and compiles standalone on Windows, Linux, and macOS without external C libraries (`libewf`, `libtsk`).
//!
//! Third-party C forensic libraries carry distinct licenses and build toolchains:
//! - **`libewf`** (Expert Witness Compression Format `.E01` / `.Ex01`): licensed under **LGPLv3+**.
//! - **`libtsk`** (The Sleuth Kit): licensed under **IPL-1.0 / CPL-1.0**.
//!
//! To prevent viral license contamination and external C linker failures in default builds:
//! 1. Both Cargo features (`--features ewf` and `--features tsk`) are **disabled by default** (`default = []`).
//! 2. External FFI backends plug into the pure-Rust pipeline strictly through the read-only trait slots below
//!    ([`EwfContainerProvider`] -> [`BlockDevice`], and [`TskFilesystemProvider`] -> [`FileSystemAdapter`]).

use std::path::Path;

use forensic_core::{BlockDevice, CoreResult, FileSystemAdapter};

/// Read-only trait adapter slot for opening compressed Expert Witness Format (`.E01` / `.Ex01`) evidence containers
/// as a standard [`BlockDevice`] when built with `--features ewf`.
pub trait EwfContainerProvider: Send + Sync {
    /// Provider identifier (e.g., `"libewf-ffi"`).
    fn provider_name(&self) -> &'static str;

    /// Returns `true` if `first_segment_path` starts with an `EVF\x09\x0D\x0A\xFF\x00` (`.E01`) or `EVF2` (`.Ex01`) signature.
    fn can_open_container(&self, first_segment_path: &Path) -> CoreResult<bool>;

    /// Opens the `.E01`/`.Ex01` segment chain strictly read-only and exposes the logical disk stream as a [`BlockDevice`].
    fn open_readonly_container(
        &self,
        first_segment_path: &Path,
    ) -> CoreResult<Box<dyn BlockDevice>>;
}

/// Read-only trait adapter slot for bridging The Sleuth Kit (`libtsk`) or additional legacy file systems
/// (HFS+, APFS, UFS, ISO9660) into [`FileSystemAdapter`] when built with `--features tsk`.
pub trait TskFilesystemProvider: Send + Sync {
    /// Provider identifier (e.g., `"libtsk-ffi"`).
    fn provider_name(&self) -> &'static str;

    /// Probes `device` and returns a read-only [`FileSystemAdapter`] backed by the external provider if recognized.
    fn probe_and_create_adapter(
        &self,
        device: &dyn BlockDevice,
    ) -> CoreResult<Option<Box<dyn FileSystemAdapter>>>;
}

/// Returns whether the optional `ewf` Cargo feature slot was enabled at compile time.
pub const fn is_ewf_feature_enabled() -> bool {
    cfg!(feature = "ewf")
}

/// Returns whether the optional `tsk` Cargo feature slot was enabled at compile time.
pub const fn is_tsk_feature_enabled() -> bool {
    cfg!(feature = "tsk")
}

/// Lists optional external FFI feature slots active in the current build (empty `&[]` in pure-Rust default builds).
pub fn active_optional_ffi_features() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut enabled: Vec<&'static str> = Vec::new();
    #[cfg(feature = "ewf")]
    {
        enabled.push("ewf");
    }
    #[cfg(feature = "tsk")]
    {
        enabled.push("tsk");
    }
    enabled
}
