//! UEFI Secure Boot + Limine integration for Conchy OS.
//!
//! Manages `/etc/conchy/secureboot.conf`, `sbctl` key lifecycle (creation and
//! enrollment with optional `--microsoft` compatibility), UEFI efivar inspection
//! (`SecureBoot`, `SetupMode`), and delegates `limine.conf` BLAKE2b hashing +
//! `limine enroll-config` + `sbctl sign` to `conchy-snap-boot`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// EFI Global Variable GUID (`8be4df61-93ca-11d2-aa0d-00e098032b8c`).
const EFI_GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// Relative path under target root for Secure Boot configuration shared with `conchy-snap-boot`.
pub const SECUREBOOT_CONF_REL: &str = "etc/conchy/secureboot.conf";

/// Configuration stored in `/etc/conchy/secureboot.conf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureBootConfig {
    pub enabled: bool,
    pub microsoft_keys: bool,
    pub esp: PathBuf,
}

impl Default for SecureBootConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            microsoft_keys: true,
            esp: PathBuf::from("/boot"),
        }
    }
}

/// Machine-readable status reported by `conchy-system secureboot status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureBootStatus {
    pub uefi_booted: bool,
    pub secure_boot_active: bool,
    pub setup_mode: bool,
    pub config_enabled: bool,
    pub microsoft_keys: bool,
    pub sbctl_available: bool,
    pub limine_available: bool,
    pub keys_present: bool,
    pub esp: String,
    pub limine_efi_paths: Vec<String>,
}

/// Result of `secureboot setup` / `secureboot enroll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureBootActionReport {
    pub keys_created: bool,
    pub keys_enrolled: bool,
    pub setup_mode_required: bool,
    pub signed: bool,
    pub notes: Vec<String>,
}

/// Reads a single-byte boolean UEFI variable from `<efivars_dir>/<name>-<EFI_GLOBAL_GUID>`.
pub fn read_efi_bool_var(efivars_dir: &Path, name: &str) -> Option<bool> {
    let path = efivars_dir.join(format!("{name}-{EFI_GLOBAL_GUID}"));
    let data = fs::read(path).ok()?;
    // First 4 bytes are UEFI variable attributes (uint32); byte 4 is the payload byte.
    data.get(4).map(|&b| b != 0)
}

/// Reads `/etc/conchy/secureboot.conf` relative to `root` (returns defaults if missing).
pub fn load_config(root: &Path) -> SecureBootConfig {
    let path = root.join(SECUREBOOT_CONF_REL);
    let Ok(content) = fs::read_to_string(path) else {
        return SecureBootConfig::default();
    };
    parse_config(&content)
}

/// Parses key=value lines from `secureboot.conf`.
pub fn parse_config(content: &str) -> SecureBootConfig {
    let mut cfg = SecureBootConfig::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "enabled" => cfg.enabled = matches!(val, "true" | "1" | "yes"),
                "microsoft_keys" => cfg.microsoft_keys = matches!(val, "true" | "1" | "yes"),
                "esp" if !val.is_empty() => cfg.esp = PathBuf::from(val),
                _ => {}
            }
        }
    }
    cfg
}

/// Serializes `SecureBootConfig` to key=value text and writes it atomically.
pub fn save_config(root: &Path, cfg: &SecureBootConfig) -> Result<()> {
    let path = root.join(SECUREBOOT_CONF_REL);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let body = format!(
        "# Managed by conchy-system secureboot\nenabled={}\nmicrosoft_keys={}\nesp={}\n",
        cfg.enabled,
        cfg.microsoft_keys,
        cfg.esp.display()
    );
    fs::write(&path, body).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn command_exists(bin: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(bin).is_file() {
                return true;
            }
        }
    }
    false
}

fn run_checked(bin: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed to spawn `{bin}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "`{bin} {}` failed (exit {:?}): {} {}",
            args.join(" "),
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Checks whether `sbctl` key material exists under `<root>/var/lib/sbctl/keys` or `/usr/share/secureboot/keys`.
pub fn sbctl_keys_present(root: &Path) -> bool {
    let candidates = [
        root.join("var/lib/sbctl/keys/db/db.key"),
        root.join("usr/share/secureboot/keys/db/db.key"),
    ];
    candidates.iter().any(|p| p.is_file())
}

/// Discovers installed Limine EFI executables under `esp`.
pub fn discover_limine_efis(esp: &Path) -> Vec<PathBuf> {
    let candidates = [
        esp.join("EFI/BOOT/BOOTX64.EFI"),
        esp.join("EFI/limine/BOOTX64.EFI"),
    ];
    candidates.into_iter().filter(|p| p.is_file()).collect()
}

/// Update kernel parameters without invalidating the checksum embedded in Limine.
/// A fresh installation has no signing keys yet and will sign after setup.
pub fn update_limine_config(root: &Path, path: &Path, content: &str) -> Result<()> {
    if !sbctl_keys_present(root) {
        let current = fs::read_to_string(path)?;
        let contains_hash = current.lines().any(|line| {
            line.rsplit_once('#').is_some_and(|(_, hash)| {
                hash.len() == 128 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        });
        if contains_hash {
            bail!(
                "Secure Boot signing keys are missing; leaving the existing Limine configuration intact"
            );
        }
        fs::write(path, content)?;
        return Ok(());
    }
    if root.canonicalize()? != Path::new("/") {
        bail!(
            "Run conchy-system apply inside the target root to update its signed Limine configuration"
        );
    }
    let cfg = load_config(root);
    let esp = root.join(cfg.esp.strip_prefix("/").unwrap_or(&cfg.esp));
    let stock = root.join("usr/share/limine/BOOTX64.EFI");
    if !stock.is_file() {
        bail!("The stock Limine EFI executable is missing; leaving the existing boot files intact");
    }

    replace_signed_limine_files(&esp, path, content, |config, staged| {
        let digest = run_checked("b2sum", &[&config.to_string_lossy()])?;
        let hash = digest
            .split_whitespace()
            .next()
            .context("missing Limine configuration checksum")?;
        if hash.len() != 128 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("Invalid BLAKE2b-512 configuration checksum");
        }
        for image in staged {
            fs::copy(&stock, image)?;
            let image_path = image.to_string_lossy();
            run_checked("limine", &["enroll-config", &image_path, hash])?;
            run_checked("sbctl", &["sign", &image_path])?;
            if !fs::read(image)?
                .windows(hash.len())
                .any(|window| window == hash.as_bytes())
            {
                bail!(
                    "The signed Limine executable does not contain the new configuration checksum"
                );
            }
        }
        Ok(())
    })
}

/// Stage every replacement on the ESP before publishing. Retain the original
/// config and EFI binaries until all renames succeed so ordinary I/O or signing
/// failures cannot leave the config and bootloader out of sync.
fn replace_signed_limine_files(
    esp: &Path,
    config: &Path,
    content: &str,
    sign: impl FnOnce(&Path, &[PathBuf]) -> Result<()>,
) -> Result<()> {
    let images = discover_limine_efis(esp);
    if images.is_empty() {
        bail!(
            "No installed Limine EFI executable found under {}",
            esp.display()
        );
    }
    let work = tempfile::Builder::new()
        .prefix(".conchy-config-")
        .tempdir_in(esp)?;
    let staged_config = work.path().join("limine.conf.new");
    fs::write(&staged_config, content)?;
    let staged_images: Vec<_> = (0..images.len())
        .map(|index| work.path().join(format!("new-{index}.efi")))
        .collect();
    sign(&staged_config, &staged_images)?;

    let mut files: Vec<_> = images.into_iter().zip(staged_images).collect();
    files.push((config.to_path_buf(), staged_config));
    let mut backups = Vec::new();
    for (index, (target, staged)) in files.iter().enumerate() {
        let backup = work.path().join(format!("previous-{index}"));
        fs::copy(target, &backup)?;
        fs::File::open(&backup)?.sync_all()?;
        fs::File::open(staged)?.sync_all()?;
        backups.push(backup);
    }

    for (index, (target, staged)) in files.iter().enumerate() {
        if let Err(error) = fs::rename(staged, target) {
            for ((target, _), backup) in files[..index].iter().zip(&backups) {
                if let Err(restore_error) = fs::rename(backup, target) {
                    let retained = work.keep();
                    bail!(
                        "Failed to update and restore Limine: {error}; {restore_error}; backup at {}",
                        retained.display()
                    );
                }
            }
            return Err(error).context("publishing signed Limine configuration");
        }
    }
    Ok(())
}

/// Returns current UEFI Secure Boot and Conchy configuration status.
pub fn secureboot_status(root: &Path, esp_override: Option<&Path>) -> SecureBootStatus {
    let cfg = load_config(root);
    let esp = esp_override.unwrap_or(&cfg.esp);
    let efivars_dir = Path::new("/sys/firmware/efi/efivars");
    let uefi_booted = efivars_dir.is_dir();
    let secure_boot_active = read_efi_bool_var(efivars_dir, "SecureBoot").unwrap_or(false);
    let setup_mode = read_efi_bool_var(efivars_dir, "SetupMode").unwrap_or(false);
    let limine_efi_paths = discover_limine_efis(esp)
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();

    SecureBootStatus {
        uefi_booted,
        secure_boot_active,
        setup_mode,
        config_enabled: cfg.enabled,
        microsoft_keys: cfg.microsoft_keys,
        sbctl_available: command_exists("sbctl"),
        limine_available: command_exists("limine"),
        keys_present: sbctl_keys_present(root),
        esp: esp.display().to_string(),
        limine_efi_paths,
    }
}

/// Creates `sbctl` keys (if missing), optionally enrolls them if UEFI is in Setup Mode,
/// persists `/etc/conchy/secureboot.conf`, and runs `conchy-snap-boot sync --secure-boot`.
pub fn secureboot_setup(
    root: &Path,
    esp: &Path,
    enroll_keys: bool,
    microsoft: bool,
    skip_sign: bool,
) -> Result<SecureBootActionReport> {
    let mut report = SecureBootActionReport {
        keys_created: false,
        keys_enrolled: false,
        setup_mode_required: false,
        signed: false,
        notes: Vec::new(),
    };

    if !command_exists("sbctl") {
        bail!("`sbctl` is not installed; install it via `xbps-install -Sy sbctl`");
    }

    if !sbctl_keys_present(root) {
        run_checked("sbctl", &["create-keys"])?;
        report.keys_created = true;
    }

    let cfg = SecureBootConfig {
        enabled: true,
        microsoft_keys: microsoft,
        esp: esp.to_path_buf(),
    };
    save_config(root, &cfg)?;

    let efivars_dir = Path::new("/sys/firmware/efi/efivars");
    let setup_mode = read_efi_bool_var(efivars_dir, "SetupMode").unwrap_or(false);
    if enroll_keys {
        if setup_mode {
            let args: Vec<&str> = if microsoft {
                vec!["enroll-keys", "--microsoft"]
            } else {
                vec!["enroll-keys"]
            };
            run_checked("sbctl", &args)?;
            report.keys_enrolled = true;
        } else {
            report.setup_mode_required = true;
            report.notes.push(
                "UEFI is not in Setup Mode; keys were created but not enrolled. \
                 Switch Secure Boot to Setup Mode in UEFI firmware and run: \
                 `conchy-system secureboot enroll`"
                    .to_string(),
            );
        }
    }

    if !skip_sign {
        sign_limine_boot(esp)?;
        report.signed = true;
    }

    Ok(report)
}

/// Enrolls Secure Boot keys (requires UEFI Setup Mode) and signs Limine.
pub fn secureboot_enroll(
    root: &Path,
    esp: &Path,
    microsoft: bool,
) -> Result<SecureBootActionReport> {
    let efivars_dir = Path::new("/sys/firmware/efi/efivars");
    let setup_mode = read_efi_bool_var(efivars_dir, "SetupMode").unwrap_or(false);
    if !setup_mode {
        bail!(
            "UEFI is not in Setup Mode (SetupMode=0). Clear/reset Secure Boot keys in UEFI \
             firmware settings to enter Setup Mode, then re-run `conchy-system secureboot enroll`."
        );
    }
    secureboot_setup(root, esp, true, microsoft, false)
}

/// Invokes `conchy-snap-boot sync --secure-boot` to update BLAKE2b hashes, run
/// `limine enroll-config`, and sign `BOOTX64.EFI` with `sbctl`.
pub fn sign_limine_boot(esp: &Path) -> Result<()> {
    let esp_s = esp.to_string_lossy();
    let limine_conf = esp.join("limine.conf");
    let conf_s = limine_conf.to_string_lossy();
    if command_exists("conchy-snap-boot") {
        run_checked(
            "conchy-snap-boot",
            &[
                "sync",
                "--esp",
                &esp_s,
                "--limine-conf",
                &conf_s,
                "--secure-boot",
            ],
        )?;
        return Ok(());
    }
    bail!(
        "`conchy-snap-boot` not found in PATH; install `conchy-snap-boot` to hash and sign Limine"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn signed_config_updates_only_after_all_images_are_prepared() {
        let tmp = TempDir::new().unwrap();
        let esp = tmp.path();
        let config = esp.join("limine.conf");
        fs::write(&config, "old config").unwrap();
        for dir in ["EFI/BOOT", "EFI/limine"] {
            fs::create_dir_all(esp.join(dir)).unwrap();
            fs::write(esp.join(dir).join("BOOTX64.EFI"), "old EFI").unwrap();
        }
        let err = replace_signed_limine_files(esp, &config, "new config", |_, paths| {
            fs::write(&paths[0], "new EFI")?;
            bail!("second image signing failed");
        });
        assert!(err.is_err());
        assert_eq!(fs::read_to_string(&config).unwrap(), "old config");
        for image in discover_limine_efis(esp) {
            assert_eq!(fs::read_to_string(image).unwrap(), "old EFI");
        }
        replace_signed_limine_files(esp, &config, "new config", |staged, paths| {
            assert_eq!(fs::read_to_string(staged)?, "new config");
            for path in paths {
                fs::write(path, "new EFI")?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read_to_string(config).unwrap(), "new config");
        for image in discover_limine_efis(esp) {
            assert_eq!(fs::read_to_string(image).unwrap(), "new EFI");
        }
    }

    #[test]
    fn config_roundtrip_works() {
        let tmp = TempDir::new().unwrap();
        let cfg = SecureBootConfig {
            enabled: true,
            microsoft_keys: false,
            esp: PathBuf::from("/efi"),
        };
        save_config(tmp.path(), &cfg).unwrap();
        let loaded = load_config(tmp.path());
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn reads_synthetic_efi_bool_vars() {
        let tmp = TempDir::new().unwrap();
        let sb_path = tmp.path().join(format!("SecureBoot-{EFI_GLOBAL_GUID}"));
        let sm_path = tmp.path().join(format!("SetupMode-{EFI_GLOBAL_GUID}"));
        fs::write(&sb_path, [0x06, 0x00, 0x00, 0x00, 0x01]).unwrap();
        fs::write(&sm_path, [0x06, 0x00, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!(read_efi_bool_var(tmp.path(), "SecureBoot"), Some(true));
        assert_eq!(read_efi_bool_var(tmp.path(), "SetupMode"), Some(false));
        assert_eq!(read_efi_bool_var(tmp.path(), "MissingVar"), None);
    }
}
