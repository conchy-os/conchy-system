//! Init system abstraction (`runit` primary on Void Linux, `systemd` backend interface for Arch).

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::{ChangeRecord, InitChoice};

/// Trait implemented by init-system backends (M2: runit; M3/1.3: systemd).
pub trait InitBackend {
    fn name(&self) -> &'static str;

    /// Ensures a service is enabled or disabled idempotently, returning a change record if modified.
    fn reconcile_service(
        &self,
        root: &Path,
        service: &str,
        enabled: bool,
        dry_run: bool,
        no_live_commands: bool,
    ) -> Result<Option<ChangeRecord>>;
}

/// Resolves which `InitBackend` to use for the target root.
pub fn select_backend(root: &Path, choice: InitChoice) -> Box<dyn InitBackend> {
    match choice {
        InitChoice::Runit => Box::new(RunitBackend),
        InitChoice::Systemd => Box::new(SystemdBackend),
        InitChoice::Auto => {
            if root.join("etc/sv").exists()
                || root.join("etc/runit").exists()
                || !root.join("run/systemd/system").exists()
            {
                Box::new(RunitBackend)
            } else {
                Box::new(SystemdBackend)
            }
        }
    }
}

/// Void Linux `runit` backend (`/etc/sv/<name>` symlinked into `runsvdir`).
pub struct RunitBackend;

impl RunitBackend {
    fn service_link_dir(root: &Path) -> PathBuf {
        let default_dir = root.join("etc/runit/runsvdir/default");
        let var_service = root.join("var/service");
        if root == Path::new("/") && var_service.is_dir() {
            var_service
        } else {
            default_dir
        }
    }
}

impl InitBackend for RunitBackend {
    fn name(&self) -> &'static str {
        "runit"
    }

    fn reconcile_service(
        &self,
        root: &Path,
        service: &str,
        enabled: bool,
        dry_run: bool,
        _no_live_commands: bool,
    ) -> Result<Option<ChangeRecord>> {
        let sv_def = root.join("etc/sv").join(service);
        let link_dir = Self::service_link_dir(root);
        let link_path = link_dir.join(service);
        let target = PathBuf::from("/etc/sv").join(service);

        if enabled {
            if !sv_def.is_dir() {
                return Ok(Some(ChangeRecord {
                    module: "services".into(),
                    target: link_path.display().to_string(),
                    summary: format!(
                        "skipped enabling '{service}': {} not installed",
                        sv_def.display()
                    ),
                    applied: false,
                }));
            }
            if is_matching_symlink(&link_path, &target) {
                return Ok(None);
            }
            if !dry_run {
                fs::create_dir_all(&link_dir)
                    .with_context(|| format!("failed to create {}", link_dir.display()))?;
                if fs::symlink_metadata(&link_path).is_ok() {
                    fs::remove_file(&link_path)
                        .with_context(|| format!("failed to replace {}", link_path.display()))?;
                }
                symlink(&target, &link_path).with_context(|| {
                    format!(
                        "failed to symlink {} -> {}",
                        link_path.display(),
                        target.display()
                    )
                })?;
            }
            return Ok(Some(ChangeRecord {
                module: "services".into(),
                target: link_path.display().to_string(),
                summary: format!("enable runit service '{service}'"),
                applied: !dry_run,
            }));
        }

        if fs::symlink_metadata(&link_path).is_err() {
            return Ok(None);
        }
        if !dry_run {
            fs::remove_file(&link_path)
                .with_context(|| format!("failed to disable {}", link_path.display()))?;
        }
        Ok(Some(ChangeRecord {
            module: "services".into(),
            target: link_path.display().to_string(),
            summary: format!("disable runit service '{service}'"),
            applied: !dry_run,
        }))
    }
}

/// Systemd backend adapter kept ready for future Arch Linux support (M3 task `1.3.1`).
pub struct SystemdBackend;

impl InitBackend for SystemdBackend {
    fn name(&self) -> &'static str {
        "systemd"
    }

    fn reconcile_service(
        &self,
        root: &Path,
        service: &str,
        enabled: bool,
        dry_run: bool,
        no_live_commands: bool,
    ) -> Result<Option<ChangeRecord>> {
        let unit = if service.contains('.') {
            service.to_string()
        } else {
            format!("{service}.service")
        };
        let wants_link = root
            .join("etc/systemd/system/multi-user.target.wants")
            .join(&unit);
        let currently_enabled = fs::symlink_metadata(&wants_link).is_ok();
        if currently_enabled == enabled {
            return Ok(None);
        }

        let summary = if enabled {
            format!("enable systemd unit '{unit}'")
        } else {
            format!("disable systemd unit '{unit}'")
        };

        if !dry_run && !no_live_commands {
            let subcmd = if enabled { "enable" } else { "disable" };
            let mut cmd = Command::new("systemctl");
            if root != Path::new("/") {
                cmd.arg("--root").arg(root);
            }
            let status = cmd
                .arg(subcmd)
                .arg(&unit)
                .status()
                .context("failed to execute systemctl")?;
            if !status.success() {
                bail!("systemctl {subcmd} {unit} exited with {status}");
            }
        }

        Ok(Some(ChangeRecord {
            module: "services".into(),
            target: wants_link.display().to_string(),
            summary,
            applied: !dry_run && !no_live_commands,
        }))
    }
}

fn is_matching_symlink(link: &Path, expected_target: &Path) -> bool {
    match fs::read_link(link) {
        Ok(actual) => actual == expected_target,
        Err(_) => false,
    }
}
