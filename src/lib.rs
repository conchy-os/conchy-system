//! Declarative system state applicator and idempotent migration runner for Conchy OS.

pub mod device_profile;
pub mod init;
pub mod kdl_state;
pub mod migrations;
pub mod modules;
pub mod secureboot;
pub mod tpm;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Desired init system selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InitChoice {
    #[default]
    Auto,
    Runit,
    Systemd,
}

/// Options governing `conchy-system apply`.
#[derive(Debug, Clone)]
pub struct ApplyOptions {
    /// Target filesystem root (defaults to `/`).
    pub root: PathBuf,
    /// Package-shipped system state KDL directory (defaults to `<root>/usr/share/conchy/system`).
    pub system_dir: PathBuf,
    /// Directory containing hardware device profiles (`<vendor>/<product>.kdl`).
    pub device_profiles_dir: PathBuf,
    /// Admin override KDL directory (defaults to `<root>/etc/conchy/system.d`).
    pub override_dir: PathBuf,
    /// Optional profile KDL files loaded after system/overrides (e.g. hardware sleep tuning).
    pub extra_files: Vec<PathBuf>,
    /// When `true`, skip automatic DMI-based device profile loading.
    pub disable_device_profile: bool,
    /// Selected init implementation.
    pub init: InitChoice,
    /// When `true`, report differences without mutating disk or reloading live daemons.
    pub dry_run: bool,
    /// When `true`, skip external OS commands (`usermod`, `sysctl`, `udevadm`) even if root is `/`.
    pub no_live_commands: bool,
}

impl ApplyOptions {
    /// Builds default options rooted at `/`.
    pub fn system_default() -> Self {
        Self::for_root(PathBuf::from("/"))
    }

    /// Builds default options relative to an explicit root directory (live `/` or chroot/sandbox).
    pub fn for_root(root: PathBuf) -> Self {
        let system_dir = root.join("usr/share/conchy/system");
        let device_profiles_dir = root.join("usr/share/conchy/device-profiles");
        let override_dir = root.join("etc/conchy/system.d");
        let no_live_commands = root.as_os_str() != "/";
        Self {
            root,
            system_dir,
            device_profiles_dir,
            override_dir,
            extra_files: Vec::new(),
            disable_device_profile: false,
            init: InitChoice::Auto,
            dry_run: false,
            no_live_commands,
        }
    }
}

/// One planned or applied change recorded by a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub module: String,
    pub target: String,
    pub summary: String,
    pub applied: bool,
}

/// Aggregate result returned by `apply`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub init_backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_profile: Option<String>,
    pub source_files: Vec<String>,
    pub changes: Vec<ChangeRecord>,
    pub warnings: Vec<String>,
}

impl ApplyReport {
    /// Returns `true` when zero changes were needed or made.
    pub fn is_clean(&self) -> bool {
        self.changes.is_empty()
    }
}
