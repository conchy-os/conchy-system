//! Loads and merges layered `.kdl` desired-state descriptors.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use kdl::{KdlDocument, KdlNode};

/// Complete merged declarative system state across all modules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemState {
    /// Service enablement (`name -> enabled`).
    pub services: BTreeMap<String, bool>,
    /// System groups to ensure exist (`group -> gid_opt`).
    pub ensure_groups: BTreeMap<String, Option<u32>>,
    /// Supplementary groups for users (`user -> sorted unique group names`).
    pub user_groups: BTreeMap<String, Vec<String>>,
    /// Kernel sysctl assignments (`key -> value`).
    pub sysctl: BTreeMap<String, String>,
    /// Udev rule blocks (`id -> rule line(s)`).
    pub udev_rules: BTreeMap<String, String>,
    /// Modprobe configuration lines (`id -> line`).
    pub modprobe_lines: BTreeMap<String, String>,
    /// Kernel modules to load at boot (`/etc/modules-load.d/90-conchy.conf`).
    pub modules_load: BTreeMap<String, bool>,
    /// PAM limits entries (`/etc/security/limits.d/90-conchy.conf`).
    pub limits: BTreeMap<String, LimitEntry>,
    /// Kernel cmdline flags (`key` or `key=value`; `present=false` removes by key).
    pub kernel_cmdline: BTreeMap<String, KernelParam>,
    /// Snapper desired settings (`config_name -> { key -> value }`).
    pub snapper_configs: BTreeMap<String, BTreeMap<String, String>>,
    /// Greetd configuration overrides.
    pub greetd: Option<GreetdState>,
    /// Binary format handler definitions (`name -> line`).
    pub binfmt: BTreeMap<String, String>,
    /// XBPS repositories (`filename_stem -> RepoSpec`).
    pub xbps_repos: BTreeMap<String, XbpsRepo>,
    /// Battery charge control thresholds persisted via udev rule.
    pub charge_limit: Option<ChargeLimit>,
    /// Sleep hook scripts installed under `/etc/elogind/system-sleep/<name>`.
    pub sleep_hooks: BTreeMap<String, SleepHook>,
    /// Declarative PAM fingerprint authentication settings (`/etc/pam.d/sudo`, `/etc/pam.d/greetd`).
    pub pam_fingerprint: Option<PamFingerprintState>,
}

/// Desired PAM fingerprint authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PamFingerprintState {
    pub enabled: bool,
    pub timeout: u32,
}

/// Desired `/etc/elogind/system-sleep/<name>` hook script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleepHook {
    pub script: String,
    pub present: bool,
}

/// Desired battery charge threshold settings (`/etc/udev/rules.d/91-conchy-charge-limit.rules`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargeLimit {
    pub end_threshold: u8,
    pub start_threshold: Option<u8>,
}

/// Desired kernel command-line parameter state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelParam {
    pub key: String,
    pub value: Option<String>,
    pub present: bool,
}

/// Desired `/etc/greetd/config.toml` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GreetdState {
    pub vt: Option<u32>,
    pub default_command: Option<String>,
    pub default_user: Option<String>,
    pub initial_command: Option<String>,
    pub initial_user: Option<String>,
}

/// Desired `/etc/xbps.d/<name>.conf` repository configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XbpsRepo {
    pub url: String,
    pub present: bool,
}

/// Desired `/etc/security/limits.d/90-conchy.conf` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitEntry {
    pub domain: String,
    pub limit_type: String,
    pub item: String,
    pub value: String,
}

/// Collects `.kdl` files in lexical order: package defaults -> optional device profile -> admin overrides -> extra files.
pub fn collect_state_files_with_profile(
    system_dir: &Path,
    device_profile: Option<&Path>,
    override_dir: &Path,
    extra_files: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect_kdl_dir(system_dir, &mut files)?;
    if let Some(profile) = device_profile
        && profile.is_file()
    {
        files.push(profile.to_path_buf());
    }
    collect_kdl_dir(override_dir, &mut files)?;
    for extra in extra_files {
        if extra.is_file() {
            files.push(extra.clone());
        }
    }
    Ok(files)
}

/// Collects `.kdl` files in lexical order from package defaults then admin overrides.
pub fn collect_state_files(
    system_dir: &Path,
    override_dir: &Path,
    extra_files: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    collect_state_files_with_profile(system_dir, None, override_dir, extra_files)
}

fn collect_kdl_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|e| e.ok().map(|v| v.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("kdl"))
        .collect();
    entries.sort();
    out.extend(entries);
    Ok(())
}

/// Loads and merges all discovered KDL files in priority order.
pub fn load_merged_state(files: &[PathBuf]) -> Result<SystemState> {
    let mut state = SystemState::default();
    for path in files {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read state file {}", path.display()))?;
        let doc: KdlDocument = raw
            .parse()
            .with_context(|| format!("invalid KDL in {}", path.display()))?;
        apply_doc(&mut state, &doc, path.parent())
            .with_context(|| format!("invalid system state schema in {}", path.display()))?;
    }
    Ok(state)
}

fn apply_doc(state: &mut SystemState, doc: &KdlDocument, base_dir: Option<&Path>) -> Result<()> {
    for node in doc.nodes() {
        match node.name().value() {
            "service" => parse_service(state, node)?,
            "group" => parse_group(state, node)?,
            "user-groups" => parse_user_groups(state, node)?,
            "sysctl" => parse_sysctl(state, node)?,
            "udev-rule" => parse_udev(state, node)?,
            "modprobe" => parse_modprobe(state, node)?,
            "modules-load" => parse_modules_load(state, node)?,
            "limits" => parse_limits(state, node)?,
            "kernel-param" => parse_kernel_param(state, node)?,
            "snapper" => parse_snapper(state, node)?,
            "greetd" => parse_greetd(state, node)?,
            "binfmt" => parse_binfmt(state, node)?,
            "xbps-repo" => parse_xbps_repo(state, node)?,
            "charge-limit" => parse_charge_limit(state, node)?,
            "sleep-hook" => parse_sleep_hook(state, node, base_dir)?,
            "pam-fingerprint" => parse_pam_fingerprint(state, node)?,
            "device-match" => {}
            other => bail!("unknown top-level system directive '{other}'"),
        }
    }
    Ok(())
}

fn first_string_arg(node: &KdlNode, field: &str) -> Result<String> {
    node.get(0)
        .and_then(|e| e.value().as_string())
        .map(|s| s.to_string())
        .with_context(|| format!("'{}' requires a string argument", field))
}

fn prop_str<'a>(node: &'a KdlNode, key: &str) -> Option<&'a str> {
    node.get(key).and_then(|e| e.value().as_string())
}

fn prop_bool(node: &KdlNode, key: &str) -> Option<bool> {
    node.get(key).and_then(|e| e.value().as_bool())
}

fn child_str<'a>(doc: &'a KdlDocument, name: &str) -> Option<&'a str> {
    doc.get(name)
        .and_then(|n| n.get(0))
        .and_then(|e| e.value().as_string())
}

fn child_i64(doc: &KdlDocument, name: &str) -> Option<i64> {
    doc.get(name)
        .and_then(|n| n.get(0))
        .and_then(|e| e.value().as_i64())
}

fn parse_service(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let name = first_string_arg(node, "service")?;
    let enabled = prop_bool(node, "enabled").unwrap_or(true);
    state.services.insert(name, enabled);
    Ok(())
}

fn parse_group(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let name = first_string_arg(node, "group")?;
    let gid = node
        .get("gid")
        .and_then(|e| e.value().as_i64())
        .map(|v| u32::try_from(v).context("group gid must be non-negative"))
        .transpose()?;
    state.ensure_groups.insert(name, gid);
    Ok(())
}

fn parse_user_groups(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let user = first_string_arg(node, "user-groups")?;
    let add = prop_str(node, "add")
        .context("'user-groups' requires add=\"g1,g2\" property")?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let entry = state.user_groups.entry(user).or_default();
    for grp in add {
        if !entry.iter().any(|g| g == grp) {
            entry.push(grp.to_string());
        }
    }
    entry.sort();
    Ok(())
}

fn parse_sysctl(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    if let Some(children) = node.children() {
        for child in children.nodes() {
            let val = match child.get(0).map(|e| e.value()) {
                Some(kdl::KdlValue::String(s)) => s.clone(),
                Some(kdl::KdlValue::Base10(n)) => n.to_string(),
                Some(kdl::KdlValue::Bool(b)) => {
                    if *b {
                        "1".into()
                    } else {
                        "0".into()
                    }
                }
                _ => bail!("sysctl child '{}' requires a value", child.name().value()),
            };
            state.sysctl.insert(child.name().value().to_string(), val);
        }
        return Ok(());
    }
    let key = first_string_arg(node, "sysctl")?;
    let value = prop_str(node, "value")
        .map(str::to_string)
        .or_else(|| {
            node.get(1)
                .and_then(|e| e.value().as_string())
                .map(str::to_string)
        })
        .context("'sysctl' requires value property or second string argument")?;
    state.sysctl.insert(key, value);
    Ok(())
}

fn parse_udev(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let name = first_string_arg(node, "udev-rule")?;
    let rule = prop_str(node, "rule")
        .or_else(|| node.get(1).and_then(|e| e.value().as_string()))
        .or_else(|| node.children().and_then(|d| child_str(d, "rule")))
        .context("'udev-rule' requires rule=\"...\" content")?;
    state.udev_rules.insert(name, rule.trim().to_string());
    Ok(())
}

fn parse_modprobe(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let name = first_string_arg(node, "modprobe")?;
    let line = prop_str(node, "line")
        .or_else(|| node.get(1).and_then(|e| e.value().as_string()))
        .context("'modprobe' requires line=\"...\"")?;
    state.modprobe_lines.insert(name, line.trim().to_string());
    Ok(())
}

fn parse_modules_load(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let module = first_string_arg(node, "modules-load")?;
    let enabled = prop_bool(node, "enabled").unwrap_or(true);
    state.modules_load.insert(module, enabled);
    Ok(())
}

fn parse_limits(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let id = first_string_arg(node, "limits")?;
    let domain = prop_str(node, "domain")
        .context("'limits' requires domain=\"...\"")?
        .to_string();
    let limit_type = prop_str(node, "limit_type")
        .or_else(|| prop_str(node, "type"))
        .context("'limits' requires limit_type=\"soft|hard|-\"")?
        .to_string();
    let item = prop_str(node, "item")
        .context("'limits' requires item=\"...\"")?
        .to_string();
    let value = prop_str(node, "value")
        .map(str::to_string)
        .or_else(|| {
            node.get("value")
                .and_then(|e| e.value().as_i64())
                .map(|n| n.to_string())
        })
        .context("'limits' requires value=\"...\"")?;
    state.limits.insert(
        id,
        LimitEntry {
            domain,
            limit_type,
            item,
            value,
        },
    );
    Ok(())
}

fn parse_kernel_param(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let key = first_string_arg(node, "kernel-param")?;
    let value = prop_str(node, "value").map(str::to_string);
    let present = prop_bool(node, "present").unwrap_or(true);
    state.kernel_cmdline.insert(
        key.clone(),
        KernelParam {
            key,
            value,
            present,
        },
    );
    Ok(())
}

fn parse_snapper(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let config_name = first_string_arg(node, "snapper")?;
    let entry = state.snapper_configs.entry(config_name).or_default();
    if let Some(children) = node.children() {
        for child in children.nodes() {
            let val = match child.get(0).map(|e| e.value()) {
                Some(kdl::KdlValue::String(s)) => s.clone(),
                Some(kdl::KdlValue::Base10(n)) => n.to_string(),
                Some(kdl::KdlValue::Bool(b)) => {
                    if *b {
                        "yes".into()
                    } else {
                        "no".into()
                    }
                }
                _ => bail!(
                    "snapper setting '{}' requires a value",
                    child.name().value()
                ),
            };
            entry.insert(child.name().value().to_string(), val);
        }
    }
    Ok(())
}

fn parse_greetd(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let mut g = state.greetd.clone().unwrap_or_default();
    if let Some(children) = node.children() {
        if let Some(vt) = child_i64(children, "vt") {
            g.vt = Some(u32::try_from(vt).context("greetd vt must be positive")?);
        }
        if let Some(v) = child_str(children, "default-command") {
            g.default_command = Some(v.to_string());
        }
        if let Some(v) = child_str(children, "default-user") {
            g.default_user = Some(v.to_string());
        }
        if let Some(v) = child_str(children, "initial-command") {
            g.initial_command = Some(v.to_string());
        }
        if let Some(v) = child_str(children, "initial-user") {
            g.initial_user = Some(v.to_string());
        }
    }
    state.greetd = Some(g);
    Ok(())
}

fn parse_binfmt(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let name = first_string_arg(node, "binfmt")?;
    if let Some(line) = prop_str(node, "line") {
        state.binfmt.insert(name, line.trim().to_string());
        return Ok(());
    }
    let children = node.children();
    let kind = prop_str(node, "type")
        .or_else(|| children.and_then(|c| child_str(c, "type")))
        .unwrap_or("M");
    let offset = prop_str(node, "offset")
        .or_else(|| children.and_then(|c| child_str(c, "offset")))
        .unwrap_or("");
    let magic = prop_str(node, "magic")
        .or_else(|| children.and_then(|c| child_str(c, "magic")))
        .context("binfmt requires 'magic'")?;
    let mask = prop_str(node, "mask")
        .or_else(|| children.and_then(|c| child_str(c, "mask")))
        .unwrap_or("");
    let interpreter = prop_str(node, "interpreter")
        .or_else(|| children.and_then(|c| child_str(c, "interpreter")))
        .context("binfmt requires 'interpreter'")?;
    let flags = prop_str(node, "flags")
        .or_else(|| children.and_then(|c| child_str(c, "flags")))
        .unwrap_or("");
    let formatted = format!(":{name}:{kind}:{offset}:{magic}:{mask}:{interpreter}:{flags}");
    state.binfmt.insert(name, formatted);
    Ok(())
}

fn parse_xbps_repo(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let name = first_string_arg(node, "xbps-repo")?;
    let present = prop_bool(node, "present").unwrap_or(true);
    let url = prop_str(node, "url").unwrap_or_default().trim().to_string();
    if present && url.is_empty() {
        bail!("xbps-repo '{name}' requires url=\"...\" when present=true");
    }
    state.xbps_repos.insert(name, XbpsRepo { url, present });
    Ok(())
}

fn parse_charge_limit(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let end_raw = node
        .get("end")
        .or_else(|| node.get(0))
        .and_then(|e| e.value().as_i64())
        .context("'charge-limit' requires end=<20..=100>")?;
    if !(20..=100).contains(&end_raw) {
        bail!("charge-limit end must be between 20 and 100, got {end_raw}");
    }
    let start_threshold = match node.get("start").and_then(|e| e.value().as_i64()) {
        Some(s) => {
            if !(0..end_raw).contains(&s) {
                bail!("charge-limit start ({s}) must be in 0..{end_raw}");
            }
            Some(s as u8)
        }
        None => None,
    };
    state.charge_limit = Some(ChargeLimit {
        end_threshold: end_raw as u8,
        start_threshold,
    });
    Ok(())
}

fn parse_sleep_hook(
    state: &mut SystemState,
    node: &KdlNode,
    base_dir: Option<&Path>,
) -> Result<()> {
    let name = first_string_arg(node, "sleep-hook")?;
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        bail!("invalid sleep-hook name '{name}': must be a plain filename");
    }
    let present = prop_bool(node, "present").unwrap_or(true);
    if !present {
        state.sleep_hooks.insert(
            name,
            SleepHook {
                script: String::new(),
                present: false,
            },
        );
        return Ok(());
    }

    let inline_script = prop_str(node, "script")
        .or_else(|| node.children().and_then(|d| child_str(d, "script")))
        .map(str::to_string);
    let source_path =
        prop_str(node, "source").or_else(|| node.children().and_then(|d| child_str(d, "source")));

    let mut script = match (inline_script, source_path) {
        (Some(_), Some(_)) => {
            bail!("sleep-hook '{name}' cannot specify both 'script' and 'source'")
        }
        (Some(s), None) => s,
        (None, Some(src)) => {
            let src_path = Path::new(src);
            let resolved = if src_path.is_absolute() {
                src_path.to_path_buf()
            } else if let Some(dir) = base_dir {
                dir.join(src_path)
            } else {
                src_path.to_path_buf()
            };
            fs::read_to_string(&resolved).with_context(|| {
                format!(
                    "sleep-hook '{name}' failed to read source script {}",
                    resolved.display()
                )
            })?
        }
        (None, None) => {
            bail!("sleep-hook '{name}' requires script=\"...\" or source=\"...\"")
        }
    };

    if script.trim().is_empty() {
        bail!("sleep-hook '{name}' script content cannot be empty");
    }
    if !script.ends_with('\n') {
        script.push('\n');
    }

    state.sleep_hooks.insert(
        name,
        SleepHook {
            script,
            present: true,
        },
    );
    Ok(())
}

fn parse_pam_fingerprint(state: &mut SystemState, node: &KdlNode) -> Result<()> {
    let prev = state.pam_fingerprint.clone();
    let enabled = prop_bool(node, "enabled")
        .or_else(|| prev.as_ref().map(|p| p.enabled))
        .unwrap_or(true);
    let timeout = match node.get("timeout").and_then(|e| e.value().as_i64()) {
        Some(t) => u32::try_from(t)
            .ok()
            .filter(|&v| v > 0)
            .context("pam-fingerprint timeout must be a positive integer")?,
        None => prev.as_ref().map(|p| p.timeout).unwrap_or(10),
    };
    state.pam_fingerprint = Some(PamFingerprintState { enabled, timeout });
    Ok(())
}
