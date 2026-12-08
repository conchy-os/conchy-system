//! Journaled one-shot system and user migrations (Conchy OS delivery layer 4).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use kdl::KdlDocument;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Journal entry recording a completed migration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedMigration {
    pub id: String,
    pub checksum: String,
    pub applied_at: String,
}

/// On-disk migration journal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationJournal {
    pub applied: BTreeMap<String, AppliedMigration>,
}

/// Result returned by running system or user migrations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationReport {
    pub scope: String,
    pub dry_run: bool,
    pub snapshot_taken: Option<String>,
    pub executed: Vec<String>,
    pub skipped_already_applied: Vec<String>,
}

/// Runs pending system migrations from `<root>/usr/share/conchy/migrations/system`.
pub fn run_system_migrations(
    root: &Path,
    migrations_dir: &Path,
    journal_path: &Path,
    dry_run: bool,
    no_live_commands: bool,
) -> Result<MigrationReport> {
    let entries = list_migrations(migrations_dir)?;
    let mut journal = load_journal(journal_path)?;
    let mut report = MigrationReport {
        scope: "system".into(),
        dry_run,
        ..Default::default()
    };

    let pending: Vec<_> = entries
        .into_iter()
        .filter(|(id, _)| {
            if journal.applied.contains_key(id) {
                report.skipped_already_applied.push(id.clone());
                false
            } else {
                true
            }
        })
        .collect();

    if pending.is_empty() {
        return Ok(report);
    }

    if !dry_run && !no_live_commands && root.join("etc/snapper/configs/root").is_file() {
        let names: Vec<&str> = pending.iter().map(|(id, _)| id.as_str()).collect();
        let desc = format!("pre-migration: {}", names.join(", "));
        if let Ok(status) = Command::new("snapper")
            .args(["-c", "root", "create", "-d", &desc])
            .status()
            && status.success()
        {
            report.snapshot_taken = Some(desc);
        }
    }

    for (id, path) in pending {
        let checksum = sha256_file(&path)?;
        if !dry_run {
            execute_migration_file(&path, root, None)?;
            journal.applied.insert(
                id.clone(),
                AppliedMigration {
                    id: id.clone(),
                    checksum,
                    applied_at: Utc::now().to_rfc3339(),
                },
            );
            save_journal(journal_path, &journal)?;
        }
        report.executed.push(id);
    }

    Ok(report)
}

/// Runs pending user migrations from `migrations_dir`, tracking state in `journal_path`.
pub fn run_user_migrations(
    migrations_dir: &Path,
    journal_path: &Path,
    user_home: &Path,
    xdg_config: &Path,
    xdg_state: &Path,
    dry_run: bool,
) -> Result<MigrationReport> {
    let entries = list_migrations(migrations_dir)?;
    let mut journal = load_journal(journal_path)?;
    let mut report = MigrationReport {
        scope: "user".into(),
        dry_run,
        ..Default::default()
    };

    for (id, path) in entries {
        if journal.applied.contains_key(&id) {
            report.skipped_already_applied.push(id);
            continue;
        }
        let checksum = sha256_file(&path)?;
        if !dry_run {
            let env_ctx = UserMigrationEnv {
                home: user_home,
                xdg_config,
                xdg_state,
            };
            execute_migration_file(&path, user_home, Some(&env_ctx))?;
            journal.applied.insert(
                id.clone(),
                AppliedMigration {
                    id: id.clone(),
                    checksum,
                    applied_at: Utc::now().to_rfc3339(),
                },
            );
            save_journal(journal_path, &journal)?;
        }
        report.executed.push(id);
    }

    Ok(report)
}

struct UserMigrationEnv<'a> {
    home: &'a Path,
    xdg_config: &'a Path,
    xdg_state: &'a Path,
}

fn list_migrations(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            (name, path)
        })
        .filter(|(name, path)| path.is_file() && !name.starts_with('.'))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(items)
}

fn execute_migration_file(
    path: &Path,
    base_dir: &Path,
    user_env: Option<&UserMigrationEnv<'_>>,
) -> Result<()> {
    if path.extension().and_then(|s| s.to_str()) == Some("kdl") {
        return execute_declarative_kdl(path, base_dir, user_env);
    }

    let mut cmd = Command::new(path);
    cmd.env("CONCHY_MIGRATION_ROOT", base_dir);
    if let Some(u) = user_env {
        cmd.env("HOME", u.home)
            .env("XDG_CONFIG_HOME", u.xdg_config)
            .env("XDG_STATE_HOME", u.xdg_state);
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed to execute migration {}", path.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "migration {} failed with {}: {}",
            path.display(),
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Safe non-destructive KDL migration primitives (`copy-if-missing`, `ensure-line`).
fn execute_declarative_kdl(
    path: &Path,
    base_dir: &Path,
    user_env: Option<&UserMigrationEnv<'_>>,
) -> Result<()> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let doc: KdlDocument = raw
        .parse()
        .with_context(|| format!("invalid KDL migration in {}", path.display()))?;

    let resolve = |rel: &str| -> Result<PathBuf> {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("migration path '{rel}' must be relative without '..'");
        }
        Ok(match user_env {
            Some(u) if rel.starts_with(".config/") => {
                u.xdg_config.join(rel.trim_start_matches(".config/"))
            }
            _ => base_dir.join(rel_path),
        })
    };

    for node in doc.nodes() {
        match node.name().value() {
            "copy-if-missing" => {
                let src = node
                    .get("from")
                    .and_then(|v| v.value().as_string())
                    .context("copy-if-missing requires 'from'")?;
                let dst = node
                    .get("to")
                    .and_then(|v| v.value().as_string())
                    .context("copy-if-missing requires 'to'")?;
                let src_path = Path::new(src);
                let dst_path = resolve(dst)?;
                if !dst_path.exists() && src_path.is_file() {
                    if let Some(p) = dst_path.parent() {
                        fs::create_dir_all(p)?;
                    }
                    fs::copy(src_path, &dst_path)?;
                }
            }
            "ensure-line" => {
                let target = node
                    .get("file")
                    .and_then(|v| v.value().as_string())
                    .context("ensure-line requires 'file'")?;
                let line = node
                    .get("line")
                    .and_then(|v| v.value().as_string())
                    .context("ensure-line requires 'line'")?;
                let dst_path = resolve(target)?;
                let existing = fs::read_to_string(&dst_path).unwrap_or_default();
                if !existing.lines().any(|l| l == line) {
                    if let Some(p) = dst_path.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let mut next = existing;
                    if !next.is_empty() && !next.ends_with('\n') {
                        next.push('\n');
                    }
                    next.push_str(line);
                    next.push('\n');
                    fs::write(&dst_path, next)?;
                }
            }
            other => bail!("unsupported declarative migration op '{other}'"),
        }
    }
    Ok(())
}

fn load_journal(path: &Path) -> Result<MigrationJournal> {
    if !path.is_file() {
        return Ok(MigrationJournal::default());
    }
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("invalid journal JSON {}", path.display()))
}

fn save_journal(path: &Path, journal: &MigrationJournal) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(journal)?;
    fs::write(path, body).with_context(|| format!("failed to write {}", path.display()))
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to hash {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    Ok(format!("{digest:x}"))
}
