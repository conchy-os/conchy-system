//! Module appliers for declarative Conchy OS system state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::device_profile::{find_matching_profile, read_dmi_identity};
use crate::init::select_backend;
use crate::kdl_state::{
    GreetdState, KernelParam, SystemState, collect_state_files_with_profile, load_merged_state,
};
use crate::{ApplyOptions, ApplyReport, ChangeRecord};

const HEADER: &str = "# Managed by conchy-system; edit /etc/conchy/system.d/*.kdl instead.\n";

/// Loads desired state for `opts` and applies (or dry-runs) every module idempotently.
pub fn run_apply(opts: &ApplyOptions) -> Result<ApplyReport> {
    let matched_profile = if opts.disable_device_profile {
        None
    } else {
        let dmi = read_dmi_identity(&opts.root);
        find_matching_profile(&opts.device_profiles_dir, &dmi)
    };
    let files = collect_state_files_with_profile(
        &opts.system_dir,
        matched_profile.as_deref(),
        &opts.override_dir,
        &opts.extra_files,
    )?;
    let state = load_merged_state(&files)?;
    let backend = select_backend(&opts.root, opts.init);

    let mut report = ApplyReport {
        dry_run: opts.dry_run,
        init_backend: backend.name().to_string(),
        device_profile: matched_profile.map(|p| p.display().to_string()),
        source_files: files.iter().map(|p| p.display().to_string()).collect(),
        ..Default::default()
    };

    for (svc, enabled) in &state.services {
        if let Some(rec) = backend.reconcile_service(
            &opts.root,
            svc,
            *enabled,
            opts.dry_run,
            opts.no_live_commands,
        )? {
            report.changes.push(rec);
        }
    }

    apply_groups(&state, opts, &mut report)?;
    apply_sysctl(&state, opts, &mut report)?;
    apply_udev(&state, opts, &mut report)?;
    apply_modprobe(&state, opts, &mut report)?;
    apply_modules_load(&state, opts, &mut report)?;
    apply_limits(&state, opts, &mut report)?;
    apply_kernel_cmdline(&state, opts, &mut report)?;
    apply_snapper(&state, opts, &mut report)?;
    apply_greetd(&state, opts, &mut report)?;
    apply_binfmt(&state, opts, &mut report)?;
    apply_xbps_repos(&state, opts, &mut report)?;
    apply_charge_limit(&state, opts, &mut report)?;
    apply_sleep_hooks(&state, opts, &mut report)?;
    apply_pam_fingerprint(&state, opts, &mut report)?;

    Ok(report)
}

fn write_if_changed(
    path: &Path,
    expected: &str,
    module: &str,
    summary: String,
    dry_run: bool,
    report: &mut ApplyReport,
) -> Result<bool> {
    let current = fs::read_to_string(path).ok();
    if current.as_deref() == Some(expected) {
        return Ok(false);
    }
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        fs::write(path, expected).with_context(|| format!("failed to write {}", path.display()))?;
    }
    report.changes.push(ChangeRecord {
        module: module.to_string(),
        target: path.display().to_string(),
        summary,
        applied: !dry_run,
    });
    Ok(true)
}

fn write_executable_if_changed(
    path: &Path,
    expected: &str,
    module: &str,
    summary: String,
    dry_run: bool,
    report: &mut ApplyReport,
) -> Result<bool> {
    let current = fs::read_to_string(path).ok();
    #[cfg(unix)]
    let mode_matches = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .is_some_and(|m| (m.permissions().mode() & 0o777) == 0o755)
    };
    #[cfg(not(unix))]
    let mode_matches = true;

    if current.as_deref() == Some(expected) && mode_matches {
        return Ok(false);
    }
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        fs::write(path, expected).with_context(|| format!("failed to write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("failed to chmod 0755 {}", path.display()))?;
        }
    }
    report.changes.push(ChangeRecord {
        module: module.to_string(),
        target: path.display().to_string(),
        summary,
        applied: !dry_run,
    });
    Ok(true)
}

fn remove_if_present(
    path: &Path,
    module: &str,
    summary: String,
    dry_run: bool,
    report: &mut ApplyReport,
) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    if !dry_run {
        fs::remove_file(path).with_context(|| format!("failed to remove {}", path.display()))?;
    }
    report.changes.push(ChangeRecord {
        module: module.to_string(),
        target: path.display().to_string(),
        summary,
        applied: !dry_run,
    });
    Ok(true)
}

fn apply_groups(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    if state.ensure_groups.is_empty() && state.user_groups.is_empty() {
        return Ok(());
    }
    let group_file = opts.root.join("etc/group");
    let passwd_file = opts.root.join("etc/passwd");
    let group_raw = fs::read_to_string(&group_file).unwrap_or_default();
    let passwd_raw = fs::read_to_string(&passwd_file).unwrap_or_default();
    let existing_users: BTreeSet<&str> = passwd_raw
        .lines()
        .filter_map(|l| l.split(':').next())
        .collect();

    let mut groups = parse_group_file(&group_raw);

    for (grp, gid) in &state.ensure_groups {
        if groups.contains_key(grp) {
            continue;
        }
        let target_gid = gid.unwrap_or_else(|| next_free_gid(&groups));
        groups.insert(
            grp.clone(),
            GroupEntry {
                gid: target_gid,
                members: BTreeSet::new(),
            },
        );
        if !opts.dry_run && !opts.no_live_commands {
            let mut cmd = Command::new("groupadd");
            if opts.root != Path::new("/") {
                cmd.arg("-R").arg(&opts.root);
            }
            if let Some(g) = gid {
                cmd.arg("-g").arg(g.to_string());
            }
            let _ = cmd.arg(grp).status();
        }
        report.changes.push(ChangeRecord {
            module: "groups".into(),
            target: group_file.display().to_string(),
            summary: format!("ensure group '{grp}'"),
            applied: !opts.dry_run,
        });
    }

    let mut edited_offline = false;
    for (user, desired_groups) in &state.user_groups {
        if !existing_users.contains(user.as_str()) {
            continue;
        }
        let mut missing = Vec::new();
        for grp in desired_groups {
            if let Some(entry) = groups.get(grp)
                && !entry.members.contains(user)
            {
                missing.push(grp.clone());
            }
        }
        if missing.is_empty() {
            continue;
        }
        if !opts.dry_run {
            if opts.no_live_commands {
                for grp in &missing {
                    if let Some(entry) = groups.get_mut(grp) {
                        entry.members.insert(user.clone());
                        edited_offline = true;
                    }
                }
            } else {
                let mut cmd = Command::new("usermod");
                if opts.root != Path::new("/") {
                    cmd.arg("-R").arg(&opts.root);
                }
                let joined = missing.join(",");
                let status = cmd
                    .arg("-aG")
                    .arg(&joined)
                    .arg(user)
                    .status()
                    .context("failed to run usermod")?;
                if !status.success() {
                    bail!("usermod -aG {joined} {user} exited with {status}");
                }
            }
        }
        report.changes.push(ChangeRecord {
            module: "groups".into(),
            target: format!("user:{user}"),
            summary: format!("add '{user}' to groups {}", missing.join(",")),
            applied: !opts.dry_run,
        });
    }

    if edited_offline && !opts.dry_run && group_file.exists() {
        let updated = update_group_members(&group_raw, &groups);
        fs::write(&group_file, updated)
            .with_context(|| format!("failed to update {}", group_file.display()))?;
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct GroupEntry {
    gid: u32,
    members: BTreeSet<String>,
}

fn parse_group_file(raw: &str) -> BTreeMap<String, GroupEntry> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else {
            continue;
        };
        let _pw = parts.next();
        let Some(gid_str) = parts.next() else {
            continue;
        };
        let Ok(gid) = gid_str.parse::<u32>() else {
            continue;
        };
        let members = parts
            .next()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .collect();
        map.insert(name.to_string(), GroupEntry { gid, members });
    }
    map
}

fn next_free_gid(existing: &BTreeMap<String, GroupEntry>) -> u32 {
    let max_gid = existing
        .values()
        .map(|g| g.gid)
        .filter(|g| *g < 1000)
        .max()
        .unwrap_or(950);
    max_gid + 1
}

fn update_group_members(raw: &str, groups: &BTreeMap<String, GroupEntry>) -> String {
    let mut seen = BTreeSet::new();
    let mut lines: Vec<String> = raw
        .lines()
        .map(|line| {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4
                && let Some(entry) = groups.get(cols[0])
            {
                seen.insert(cols[0].to_string());
                let joined: Vec<&str> = entry.members.iter().map(String::as_str).collect();
                return format!("{}:{}:{}:{}", cols[0], cols[1], cols[2], joined.join(","));
            }
            line.to_string()
        })
        .collect();
    for (name, entry) in groups {
        if !seen.contains(name) {
            let joined: Vec<&str> = entry.members.iter().map(String::as_str).collect();
            lines.push(format!("{name}:x:{}:{}", entry.gid, joined.join(",")));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn apply_sysctl(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    let path = opts.root.join("etc/sysctl.d/90-conchy.conf");
    if state.sysctl.is_empty() {
        remove_if_present(
            &path,
            "sysctl",
            "remove empty sysctl drop-in".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    }
    let mut body = String::from(HEADER);
    for (k, v) in &state.sysctl {
        body.push_str(&format!("{k} = {v}\n"));
    }
    let changed = write_if_changed(
        &path,
        &body,
        "sysctl",
        format!("update sysctl ({} key(s))", state.sysctl.len()),
        opts.dry_run,
        report,
    )?;
    if changed && !opts.dry_run && !opts.no_live_commands {
        let _ = Command::new("sysctl").arg("--system").status();
    }
    Ok(())
}

fn apply_udev(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    let path = opts.root.join("etc/udev/rules.d/90-conchy-system.rules");
    if state.udev_rules.is_empty() {
        remove_if_present(
            &path,
            "udev",
            "remove empty udev rule drop-in".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    }
    let mut body = String::from(HEADER);
    for (id, rule) in &state.udev_rules {
        body.push_str(&format!("# {id}\n{rule}\n"));
    }
    let changed = write_if_changed(
        &path,
        &body,
        "udev",
        format!("update udev rules ({} rule(s))", state.udev_rules.len()),
        opts.dry_run,
        report,
    )?;
    if changed && !opts.dry_run && !opts.no_live_commands {
        let _ = Command::new("udevadm")
            .args(["control", "--reload-rules"])
            .status();
    }
    Ok(())
}

fn apply_modprobe(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    let path = opts.root.join("etc/modprobe.d/90-conchy.conf");
    if state.modprobe_lines.is_empty() {
        remove_if_present(
            &path,
            "modprobe",
            "remove empty modprobe drop-in".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    }
    let mut body = String::from(HEADER);
    for (id, line) in &state.modprobe_lines {
        body.push_str(&format!("# {id}\n{line}\n"));
    }
    write_if_changed(
        &path,
        &body,
        "modprobe",
        format!("update modprobe ({} rule(s))", state.modprobe_lines.len()),
        opts.dry_run,
        report,
    )?;
    Ok(())
}

fn apply_modules_load(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    let path = opts.root.join("etc/modules-load.d/90-conchy.conf");
    let enabled: Vec<&String> = state
        .modules_load
        .iter()
        .filter_map(|(m, on)| if *on { Some(m) } else { None })
        .collect();
    if enabled.is_empty() {
        remove_if_present(
            &path,
            "modules-load",
            "remove empty modules-load drop-in".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    }
    let mut content = String::from(HEADER);
    for module in enabled {
        content.push_str(module);
        content.push('\n');
    }
    write_if_changed(
        &path,
        &content,
        "modules-load",
        "sync /etc/modules-load.d/90-conchy.conf".into(),
        opts.dry_run,
        report,
    )?;
    Ok(())
}

fn apply_limits(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    let path = opts.root.join("etc/security/limits.d/90-conchy.conf");
    if state.limits.is_empty() {
        remove_if_present(
            &path,
            "limits",
            "remove empty limits.d drop-in".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    }
    let mut content = String::from(HEADER);
    for (id, entry) in &state.limits {
        content.push_str(&format!(
            "# {id}\n{} {} {} {}\n",
            entry.domain, entry.limit_type, entry.item, entry.value
        ));
    }
    write_if_changed(
        &path,
        &content,
        "limits",
        "sync /etc/security/limits.d/90-conchy.conf".into(),
        opts.dry_run,
        report,
    )?;
    Ok(())
}

fn apply_charge_limit(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    let path = opts
        .root
        .join("etc/udev/rules.d/91-conchy-charge-limit.rules");
    let Some(limit) = &state.charge_limit else {
        remove_if_present(
            &path,
            "charge-limit",
            "remove battery charge-limit udev rule".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    };
    let mut content = String::from(HEADER);
    content.push_str(&format!(
        "ACTION==\"add|change\", SUBSYSTEM==\"power_supply\", KERNEL==\"BAT*\", TEST==\"charge_control_end_threshold\", ATTR{{charge_control_end_threshold}}==\"*\", ATTR{{charge_control_end_threshold}}=\"{}\", RUN+=\"/bin/chgrp wheel /sys$devpath/charge_control_end_threshold\", RUN+=\"/bin/chmod 0664 /sys$devpath/charge_control_end_threshold\"\n",
        limit.end_threshold
    ));
    if let Some(start) = limit.start_threshold {
        content.push_str(&format!(
            "ACTION==\"add|change\", SUBSYSTEM==\"power_supply\", KERNEL==\"BAT*\", TEST==\"charge_control_start_threshold\", ATTR{{charge_control_start_threshold}}==\"*\", ATTR{{charge_control_start_threshold}}=\"{start}\", RUN+=\"/bin/chgrp wheel /sys$devpath/charge_control_start_threshold\", RUN+=\"/bin/chmod 0664 /sys$devpath/charge_control_start_threshold\"\n"
        ));
    }
    write_if_changed(
        &path,
        &content,
        "charge-limit",
        format!(
            "persist battery charge limit ({}%) via udev",
            limit.end_threshold
        ),
        opts.dry_run,
        report,
    )?;
    Ok(())
}

fn apply_kernel_cmdline(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    if state.kernel_cmdline.is_empty() {
        return Ok(());
    }
    let default_limine = opts.root.join("etc/default/limine");
    let drop_line = format_kernel_params_env(&state.kernel_cmdline);
    let existing = fs::read_to_string(&default_limine).unwrap_or_default();
    let updated_env = upsert_limine_env(&existing, &drop_line);
    write_if_changed(
        &default_limine,
        &updated_env,
        "kernel-cmdline",
        "sync /etc/default/limine kernel params".into(),
        opts.dry_run,
        report,
    )?;

    let limine_conf = find_limine_conf(&opts.root);
    if let Some(conf_path) = limine_conf {
        let conf_raw = fs::read_to_string(&conf_path)
            .with_context(|| format!("failed to read {}", conf_path.display()))?;
        let patched = patch_limine_conf(&conf_raw, &state.kernel_cmdline);
        if conf_raw != patched {
            let secure_boot = crate::secureboot::load_config(&opts.root);
            if secure_boot.enabled && !opts.dry_run {
                crate::secureboot::update_limine_config(&opts.root, &conf_path, &patched)?;
                report.changes.push(ChangeRecord {
                    module: "kernel-cmdline".into(),
                    target: conf_path.display().to_string(),
                    summary: "sync kernel cmdline and Secure Boot configuration checksum".into(),
                    applied: true,
                });
            } else {
                write_if_changed(
                    &conf_path,
                    &patched,
                    "kernel-cmdline",
                    format!("sync kernel cmdline in {}", conf_path.display()),
                    opts.dry_run,
                    report,
                )?;
            }
        }
    }
    Ok(())
}

fn format_kernel_params_env(params: &BTreeMap<String, KernelParam>) -> String {
    let active: Vec<String> = params
        .values()
        .filter(|p| p.present)
        .map(|p| match &p.value {
            Some(v) => format!("{}={}", p.key, v),
            None => p.key.clone(),
        })
        .collect();
    format!("CONCHY_KERNEL_PARAMS=\"{}\"", active.join(" "))
}

fn upsert_limine_env(existing: &str, assignment: &str) -> String {
    let mut found = false;
    let mut lines: Vec<String> = existing
        .lines()
        .map(|l| {
            if l.starts_with("CONCHY_KERNEL_PARAMS=") {
                found = true;
                assignment.to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(assignment.to_string());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn find_limine_conf(root: &Path) -> Option<PathBuf> {
    [
        root.join("boot/limine.conf"),
        root.join("boot/limine/limine.conf"),
        root.join("boot/EFI/limine/limine.conf"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

/// Applies desired kernel parameter additions/removals to `cmdline:` lines in `limine.conf`.
pub fn patch_limine_conf(raw: &str, params: &BTreeMap<String, KernelParam>) -> String {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_start();
        let indent_len = line.len() - trimmed.len();
        let indent = &line[..indent_len];
        if let Some(rest) = trimmed.strip_prefix("cmdline:") {
            let updated_tokens = reconcile_cmdline_tokens(rest.trim(), params);
            out.push(format!("{indent}cmdline: {updated_tokens}"));
        } else {
            out.push(line.to_string());
        }
    }
    let mut joined = out.join("\n");
    if raw.ends_with('\n') || !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn reconcile_cmdline_tokens(existing: &str, params: &BTreeMap<String, KernelParam>) -> String {
    let mut tokens: Vec<String> = existing.split_whitespace().map(str::to_string).collect();
    for param in params.values() {
        let first = tokens.iter().position(|tok| {
            let tok_key = tok.split_once('=').map(|(k, _)| k).unwrap_or(tok);
            tok_key == param.key
        });
        tokens.retain(|tok| {
            let tok_key = tok.split_once('=').map(|(k, _)| k).unwrap_or(tok);
            tok_key != param.key
        });
        if param.present {
            let token = match &param.value {
                Some(v) => format!("{}={}", param.key, v),
                None => param.key.clone(),
            };
            tokens.insert(first.unwrap_or(tokens.len()).min(tokens.len()), token);
        }
    }
    tokens.join(" ")
}

fn apply_snapper(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    if state.snapper_configs.is_empty() {
        return Ok(());
    }

    let conf_d = opts.root.join("etc/conf.d/snapper");
    let current_conf_d = fs::read_to_string(&conf_d).unwrap_or_default();
    let updated_conf_d = merge_snapper_sysconfig(&current_conf_d, state.snapper_configs.keys());
    write_if_changed(
        &conf_d,
        &updated_conf_d,
        "snapper",
        "update SNAPPER_CONFIGS in /etc/conf.d/snapper".into(),
        opts.dry_run,
        report,
    )?;

    let tmpl_path = opts.root.join("usr/share/snapper/config-templates/default");
    let template_raw = fs::read_to_string(&tmpl_path).unwrap_or_default();

    for (name, overrides) in &state.snapper_configs {
        let cfg_path = opts.root.join("etc/snapper/configs").join(name);
        let base_raw = fs::read_to_string(&cfg_path).unwrap_or_else(|_| template_raw.clone());
        let patched = merge_shell_kv(&base_raw, overrides);
        write_if_changed(
            &cfg_path,
            &patched,
            "snapper",
            format!("reconcile snapper config '{name}'"),
            opts.dry_run,
            report,
        )?;
    }
    Ok(())
}

fn merge_snapper_sysconfig<'a>(raw: &str, desired: impl Iterator<Item = &'a String>) -> String {
    let mut names: BTreeSet<String> = raw
        .lines()
        .find_map(|l| l.trim().strip_prefix("SNAPPER_CONFIGS="))
        .map(|val| {
            val.trim_matches('"')
                .split_whitespace()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    for d in desired {
        names.insert(d.clone());
    }
    let joined: Vec<String> = names.into_iter().collect();
    let kv = BTreeMap::from([("SNAPPER_CONFIGS".to_string(), joined.join(" "))]);
    merge_shell_kv(raw, &kv)
}

fn merge_shell_kv(raw: &str, updates: &BTreeMap<String, String>) -> String {
    let mut seen = BTreeSet::new();
    let mut lines: Vec<String> = raw
        .lines()
        .map(|line| {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && let Some((k, _)) = trimmed.split_once('=')
            {
                let key = k.trim();
                if let Some(val) = updates.get(key) {
                    seen.insert(key.to_string());
                    return format!("{key}=\"{val}\"");
                }
            }
            line.to_string()
        })
        .collect();
    for (k, v) in updates {
        if !seen.contains(k) {
            lines.push(format!("{k}=\"{v}\""));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn apply_greetd(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    let Some(g) = &state.greetd else {
        return Ok(());
    };
    let path = opts.root.join("etc/greetd/config.toml");
    let rendered = render_greetd_toml(g);
    write_if_changed(
        &path,
        &rendered,
        "greetd",
        "sync /etc/greetd/config.toml".into(),
        opts.dry_run,
        report,
    )?;
    Ok(())
}

fn render_greetd_toml(g: &GreetdState) -> String {
    let mut out = String::from(HEADER);
    out.push_str(&format!("[terminal]\nvt = {}\n\n", g.vt.unwrap_or(7)));
    if let (Some(cmd), Some(user)) = (&g.default_command, &g.default_user) {
        out.push_str(&format!(
            "[default_session]\ncommand = \"{cmd}\"\nuser = \"{user}\"\n"
        ));
    }
    if let (Some(cmd), Some(user)) = (&g.initial_command, &g.initial_user) {
        out.push_str(&format!(
            "\n[initial_session]\ncommand = \"{cmd}\"\nuser = \"{user}\"\n"
        ));
    }
    out
}

fn apply_binfmt(state: &SystemState, opts: &ApplyOptions, report: &mut ApplyReport) -> Result<()> {
    let path = opts.root.join("etc/binfmt.d/90-conchy.conf");
    if state.binfmt.is_empty() {
        remove_if_present(
            &path,
            "binfmt",
            "remove empty binfmt drop-in".into(),
            opts.dry_run,
            report,
        )?;
        return Ok(());
    }
    let mut body = String::from(HEADER);
    for (name, line) in &state.binfmt {
        body.push_str(&format!("# {name}\n{line}\n"));
    }
    write_if_changed(
        &path,
        &body,
        "binfmt",
        format!("update binfmt ({} handler(s))", state.binfmt.len()),
        opts.dry_run,
        report,
    )?;
    Ok(())
}

fn apply_xbps_repos(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    for (name, repo) in &state.xbps_repos {
        let filename = if name.ends_with(".conf") {
            name.clone()
        } else {
            format!("{name}.conf")
        };
        let path = opts.root.join("etc/xbps.d").join(&filename);
        if repo.present {
            let expected = format!("{HEADER}repository={}\n", repo.url);
            write_if_changed(
                &path,
                &expected,
                "xbps-repos",
                format!("configure repository '{filename}'"),
                opts.dry_run,
                report,
            )?;
        } else {
            remove_if_present(
                &path,
                "xbps-repos",
                format!("remove repository '{filename}'"),
                opts.dry_run,
                report,
            )?;
        }
    }
    Ok(())
}

fn apply_sleep_hooks(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    for (name, hook) in &state.sleep_hooks {
        let path = opts.root.join("etc/elogind/system-sleep").join(name);
        if hook.present {
            write_executable_if_changed(
                &path,
                &hook.script,
                "sleep-hook",
                format!("install sleep hook '{name}' (0755)"),
                opts.dry_run,
                report,
            )?;
        } else {
            remove_if_present(
                &path,
                "sleep-hook",
                format!("remove sleep hook '{name}'"),
                opts.dry_run,
                report,
            )?;
        }
    }
    Ok(())
}

fn has_pam_fprintd(root: &Path) -> bool {
    [
        "usr/lib/security/pam_fprintd.so",
        "lib/security/pam_fprintd.so",
        "usr/lib64/security/pam_fprintd.so",
    ]
    .iter()
    .any(|rel| root.join(rel).is_file())
}

fn pam_tokens(line: &str) -> Option<Vec<&str>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

fn is_auth_type(token: &str) -> bool {
    matches!(token, "auth" | "-auth")
}

fn is_auth_line(line: &str) -> bool {
    pam_tokens(line).is_some_and(|t| is_auth_type(t[0]))
}

fn is_fprintd_line(line: &str) -> bool {
    pam_tokens(line).is_some_and(|t| {
        is_auth_type(t[0])
            && t.iter()
                .skip(1)
                .any(|tok| *tok == "pam_fprintd.so" || tok.ends_with("/pam_fprintd.so"))
    })
}

fn is_pam_shells_line(line: &str) -> bool {
    pam_tokens(line).is_some_and(|t| {
        is_auth_type(t[0])
            && t.iter()
                .skip(1)
                .any(|tok| *tok == "pam_shells.so" || tok.ends_with("/pam_shells.so"))
    })
}

fn is_auth_include_system_local_login(line: &str) -> bool {
    pam_tokens(line).is_some_and(|t| {
        is_auth_type(t[0])
            && t.windows(2)
                .any(|w| w[0] == "include" && w[1] == "system-local-login")
    })
}

fn join_pam_lines(lines: &[String], had_trailing_newline: bool) -> String {
    let mut out = lines.join("\n");
    if had_trailing_newline || !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Reconciles `/etc/pam.d/sudo` so `-auth\t\tsufficient\tpam_fprintd.so timeout=<N>`
/// appears right before the first `auth` rule when enabled, or removes managed
/// `pam_fprintd.so` rules when disabled.
pub fn reconcile_pam_sudo(raw: &str, enabled: bool, timeout: u32) -> String {
    let mut lines: Vec<String> = raw
        .lines()
        .filter(|line| !is_fprintd_line(line))
        .map(str::to_string)
        .collect();

    if enabled && let Some(first_auth) = lines.iter().position(|line| is_auth_line(line)) {
        lines.insert(
            first_auth,
            format!("-auth\t\tsufficient\tpam_fprintd.so timeout={timeout}"),
        );
    }

    join_pam_lines(&lines, raw.ends_with('\n'))
}

/// Reconciles `/etc/pam.d/greetd` so `auth       required     pam_shells.so` and
/// `-auth      sufficient   pam_fprintd.so max-tries=1 timeout=<N>` appear right before
/// `auth ... include ... system-local-login` when enabled, or removes managed
/// `pam_fprintd.so` rules when disabled.
pub fn reconcile_pam_greetd(raw: &str, enabled: bool, timeout: u32) -> String {
    let mut lines: Vec<String> = raw
        .lines()
        .filter(|line| !is_fprintd_line(line))
        .map(str::to_string)
        .collect();

    if enabled {
        let fprintd_line = format!("-auth      sufficient   pam_fprintd.so max-tries=1 timeout={timeout}");
        if let Some(include_idx) = lines
            .iter()
            .position(|line| is_auth_include_system_local_login(line))
        {
            let has_shells = lines.iter().any(|line| is_pam_shells_line(line));
            let mut insert_at = include_idx;
            if !has_shells {
                lines.insert(insert_at, "auth       required     pam_shells.so".into());
                insert_at += 1;
            }
            lines.insert(insert_at, fprintd_line);
        } else if let Some(first_auth) = lines.iter().position(|line| is_auth_line(line)) {
            lines.insert(first_auth, fprintd_line);
        }
    }

    join_pam_lines(&lines, raw.ends_with('\n'))
}

fn apply_pam_fingerprint(
    state: &SystemState,
    opts: &ApplyOptions,
    report: &mut ApplyReport,
) -> Result<()> {
    let Some(fp) = &state.pam_fingerprint else {
        return Ok(());
    };
    if fp.enabled && !has_pam_fprintd(&opts.root) {
        return Ok(());
    }

    let sudo_path = opts.root.join("etc/pam.d/sudo");
    if sudo_path.is_file() {
        let raw = fs::read_to_string(&sudo_path)
            .with_context(|| format!("failed to read {}", sudo_path.display()))?;
        let updated = reconcile_pam_sudo(&raw, fp.enabled, fp.timeout);
        let summary = if fp.enabled {
            format!(
                "ensure pam_fprintd.so (timeout={}) in /etc/pam.d/sudo",
                fp.timeout
            )
        } else {
            "remove pam_fprintd.so from /etc/pam.d/sudo".into()
        };
        write_if_changed(
            &sudo_path,
            &updated,
            "pam-fingerprint",
            summary,
            opts.dry_run,
            report,
        )?;
    }

    let greetd_path = opts.root.join("etc/pam.d/greetd");
    if greetd_path.is_file() {
        let raw = fs::read_to_string(&greetd_path)
            .with_context(|| format!("failed to read {}", greetd_path.display()))?;
        let updated = reconcile_pam_greetd(&raw, fp.enabled, fp.timeout);
        let summary = if fp.enabled {
            format!(
                "ensure pam_fprintd.so (timeout={}) in /etc/pam.d/greetd",
                fp.timeout
            )
        } else {
            "remove pam_fprintd.so from /etc/pam.d/greetd".into()
        };
        write_if_changed(
            &greetd_path,
            &updated,
            "pam-fingerprint",
            summary,
            opts.dry_run,
            report,
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ApplyOptions;
    use tempfile::TempDir;

    const VOID_SUDO_PAM: &str = "\
#%PAM-1.0
auth\t\tinclude\t\tsystem-auth
account\t\tinclude\t\tsystem-auth
password\tinclude\t\tsystem-auth
session\t\tinclude\t\tsystem-auth
";

    const VOID_GREETD_PAM: &str = "\
#%PAM-1.0

auth       required     pam_securetty.so
auth       requisite    pam_nologin.so
auth       include      system-local-login
account    include      system-local-login
session    include      system-local-login
";

    #[test]
    fn pam_fingerprint_reconciles_void_sudo_and_greetd_idempotently_and_removes_when_disabled() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // Install pam_fprintd.so and fresh Void PAM files under tempdir root.
        fs::create_dir_all(root.join("usr/lib/security")).unwrap();
        fs::write(root.join("usr/lib/security/pam_fprintd.so"), b"elf").unwrap();
        fs::create_dir_all(root.join("etc/pam.d")).unwrap();
        fs::write(root.join("etc/pam.d/sudo"), VOID_SUDO_PAM).unwrap();
        fs::write(root.join("etc/pam.d/greetd"), VOID_GREETD_PAM).unwrap();
        fs::create_dir_all(root.join("usr/share/conchy/system")).unwrap();
        fs::create_dir_all(root.join("etc/conchy/system.d")).unwrap();
        fs::write(
            root.join("usr/share/conchy/system/10-base.kdl"),
            "pam-fingerprint enabled=true timeout=10\n",
        )
        .unwrap();

        let opts = ApplyOptions::for_root(root.to_path_buf());

        // 1. First apply adds pam_fprintd.so to both sudo and greetd.
        let rep1 = run_apply(&opts).unwrap();
        assert_eq!(rep1.changes.len(), 2);

        let sudo = fs::read_to_string(root.join("etc/pam.d/sudo")).unwrap();
        assert_eq!(
            sudo,
            "\
#%PAM-1.0
-auth\t\tsufficient\tpam_fprintd.so timeout=10
auth\t\tinclude\t\tsystem-auth
account\t\tinclude\t\tsystem-auth
password\tinclude\t\tsystem-auth
session\t\tinclude\t\tsystem-auth
"
        );

        let greetd = fs::read_to_string(root.join("etc/pam.d/greetd")).unwrap();
        assert_eq!(
            greetd,
            "\
#%PAM-1.0

auth       required     pam_securetty.so
auth       requisite    pam_nologin.so
auth       required     pam_shells.so
-auth      sufficient   pam_fprintd.so max-tries=1 timeout=10
auth       include      system-local-login
account    include      system-local-login
session    include      system-local-login
"
        );

        // 2. Second apply is strictly idempotent (0 changes, no duplicates).
        let rep2 = run_apply(&opts).unwrap();
        assert!(
            rep2.is_clean(),
            "expected 0 changes on second apply, got: {:?}",
            rep2.changes
        );

        // 3. Updating timeout updates in-place without duplicating.
        fs::write(
            root.join("etc/conchy/system.d/99-timeout.kdl"),
            "pam-fingerprint timeout=20\n",
        )
        .unwrap();
        let rep3 = run_apply(&opts).unwrap();
        assert_eq!(rep3.changes.len(), 2);
        let sudo_t20 = fs::read_to_string(root.join("etc/pam.d/sudo")).unwrap();
        assert_eq!(sudo_t20.matches("pam_fprintd.so").count(), 1);
        assert!(sudo_t20.contains("-auth\t\tsufficient\tpam_fprintd.so timeout=20"));
        let greetd_t20 = fs::read_to_string(root.join("etc/pam.d/greetd")).unwrap();
        assert_eq!(greetd_t20.matches("pam_fprintd.so").count(), 1);
        assert_eq!(greetd_t20.matches("pam_shells.so").count(), 1);
        assert!(greetd_t20.contains("-auth      sufficient   pam_fprintd.so max-tries=1 timeout=20"));

        // 4. Disabling via enabled=false cleanly removes pam_fprintd.so lines.
        fs::write(
            root.join("etc/conchy/system.d/99-timeout.kdl"),
            "pam-fingerprint enabled=false\n",
        )
        .unwrap();
        let rep4 = run_apply(&opts).unwrap();
        assert_eq!(rep4.changes.len(), 2);
        let sudo_off = fs::read_to_string(root.join("etc/pam.d/sudo")).unwrap();
        assert_eq!(sudo_off, VOID_SUDO_PAM);
        let greetd_off = fs::read_to_string(root.join("etc/pam.d/greetd")).unwrap();
        assert!(!greetd_off.contains("pam_fprintd.so"));
        assert!(greetd_off.contains("auth       include      system-local-login"));

        // 5. Re-applying while disabled is also idempotent.
        let rep5 = run_apply(&opts).unwrap();
        assert!(rep5.is_clean());
    }

    #[test]
    fn pam_fingerprint_skips_missing_module_and_missing_pam_files() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("etc/pam.d")).unwrap();
        fs::write(root.join("etc/pam.d/sudo"), VOID_SUDO_PAM).unwrap();
        fs::create_dir_all(root.join("usr/share/conchy/system")).unwrap();
        fs::write(
            root.join("usr/share/conchy/system/10-base.kdl"),
            "pam-fingerprint enabled=true timeout=10\n",
        )
        .unwrap();

        let opts = ApplyOptions::for_root(root.to_path_buf());

        // Without pam_fprintd.so installed, nothing is touched.
        let rep1 = run_apply(&opts).unwrap();
        assert!(rep1.is_clean());
        assert_eq!(
            fs::read_to_string(root.join("etc/pam.d/sudo")).unwrap(),
            VOID_SUDO_PAM
        );

        // With pam_fprintd.so installed, only existing /etc/pam.d/sudo is touched;
        // missing /etc/pam.d/greetd is NOT created.
        fs::create_dir_all(root.join("usr/lib/security")).unwrap();
        fs::write(root.join("usr/lib/security/pam_fprintd.so"), b"elf").unwrap();
        let rep2 = run_apply(&opts).unwrap();
        assert_eq!(rep2.changes.len(), 1);
        assert!(
            fs::read_to_string(root.join("etc/pam.d/sudo"))
                .unwrap()
                .contains("pam_fprintd.so timeout=10")
        );
        assert!(!root.join("etc/pam.d/greetd").exists());
    }
}
