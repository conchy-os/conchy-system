use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use conchy_system::{ApplyOptions, InitChoice};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_conchy-system")
}

#[test]
fn apply_dry_run_and_idempotent_second_run_across_all_modules() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Seed target root fixtures: runit services, passwd/group, snapper template, limine.conf.
    for svc in ["dbus", "seatd", "greetd"] {
        fs::create_dir_all(root.join("etc/sv").join(svc)).unwrap();
    }
    fs::create_dir_all(root.join("etc/runit/runsvdir/default")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(
        root.join("etc/passwd"),
        "_greeter:x:997:997::/var/lib/_greeter:/sbin/nologin\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/group"),
        "video:x:13:\ninput:x:25:\n_seatd:x:994:\n_greeter:x:997:\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("usr/share/snapper/config-templates")).unwrap();
    fs::write(
        root.join("usr/share/snapper/config-templates/default"),
        "SUBVOLUME=\"/\"\nTIMELINE_LIMIT_HOURLY=\"10\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("boot")).unwrap();
    fs::write(
        root.join("boot/limine.conf"),
        "timeout: 5\n\n/Conchy OS\n    protocol: linux\n    path: boot():/vmlinuz\n    cmdline: root=UUID=1234 rootflags=subvol=@ rw quiet\n",
    )
    .unwrap();

    fs::create_dir_all(root.join("usr/share/conchy/system")).unwrap();
    fs::write(
        root.join("usr/share/conchy/system/10-base.kdl"),
        r#"
service "dbus" enabled=true
service "seatd" enabled=true
group "gamers" gid=980
user-groups "_greeter" add="video,input,_seatd"
sysctl {
    vm.swappiness 10
    net.ipv4.ip_forward 0
}
udev-rule "90-wakeup" rule="ACTION==\"add\", SUBSYSTEM==\"usb\", ATTR{power/wakeup}=\"disabled\""
kernel-param "mem_sleep_default" value="deep"
snapper "root" {
    TIMELINE_LIMIT_HOURLY "6"
}
greetd {
    vt 7
    default-command "conchy-wm --greeter -- conchy-greet"
    default-user "_greeter"
}
binfmt "dosexe" magic="MZ" mask="\\xff\\xff" interpreter="/usr/bin/wine"
xbps-repo "10-conchy" url="https://conchy-os.github.io/conchy-packages/x86_64"
"#,
    )
    .unwrap();

    // Admin override changes swappiness 10 -> 20 and adds greetd initial_session.
    fs::create_dir_all(root.join("etc/conchy/system.d")).unwrap();
    fs::write(
        root.join("etc/conchy/system.d/99-local.kdl"),
        r#"
sysctl {
    vm.swappiness 20
}
"#,
    )
    .unwrap();

    // 1. Dry-run reports pending changes and mutates nothing on disk.
    let dry = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("would apply"), "{dry_stdout}");
    assert!(!root.join("etc/sysctl.d/90-conchy.conf").exists());

    // 2. First real apply converges everything.
    let first = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        fs::read_link(root.join("etc/runit/runsvdir/default/dbus")).unwrap(),
        std::path::Path::new("/etc/sv/dbus")
    );
    assert!(root.join("etc/sysctl.d/90-conchy.conf").is_file());
    let sysctl_text = fs::read_to_string(root.join("etc/sysctl.d/90-conchy.conf")).unwrap();
    assert!(sysctl_text.contains("vm.swappiness = 20"));
    assert!(
        fs::read_to_string(root.join("etc/group"))
            .unwrap()
            .contains("_seatd:x:994:_greeter")
    );
    assert!(
        fs::read_to_string(root.join("etc/group"))
            .unwrap()
            .contains("gamers:x:980:")
    );
    assert!(
        fs::read_to_string(root.join("boot/limine.conf"))
            .unwrap()
            .contains("mem_sleep_default=deep")
    );
    assert!(
        fs::read_to_string(root.join("etc/snapper/configs/root"))
            .unwrap()
            .contains("TIMELINE_LIMIT_HOURLY=\"6\"")
    );
    assert!(
        fs::read_to_string(root.join("etc/binfmt.d/90-conchy.conf"))
            .unwrap()
            .contains(":dosexe:M::MZ:")
    );
    assert!(
        fs::read_to_string(root.join("etc/xbps.d/10-conchy.conf"))
            .unwrap()
            .contains("https://conchy-os.github.io/conchy-packages/x86_64")
    );

    // 3. Second consecutive apply reports zero changes.
    let second = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(second.status.success());
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        second_stdout.contains("no changes"),
        "expected 'no changes', got: {second_stdout}"
    );
}

#[test]
fn systemd_backend_dry_run_works_cleanly() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("usr/share/conchy/system")).unwrap();
    fs::write(
        root.join("usr/share/conchy/system/10.kdl"),
        "service \"seatd\" enabled=true\n",
    )
    .unwrap();
    let mut opts = ApplyOptions::for_root(root.to_path_buf());
    opts.init = InitChoice::Systemd;
    opts.dry_run = true;
    let rep = conchy_system::modules::run_apply(&opts).unwrap();
    assert_eq!(rep.init_backend, "systemd");
    assert_eq!(rep.changes.len(), 1);
}

#[test]
fn system_and_user_migrations_execute_once_without_data_loss() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let m_sys = root.join("usr/share/conchy/migrations/system");
    let m_usr = root.join("usr/share/conchy/migrations/user");
    let journal_sys = root.join("var/lib/conchy/migrations/journal.json");
    fs::create_dir_all(&m_sys).unwrap();
    fs::create_dir_all(&m_usr).unwrap();

    let marker_sys = root.join("var/lib/conchy/sys_ran");
    fs::create_dir_all(marker_sys.parent().unwrap()).unwrap();
    let sys_script = m_sys.join("20261208-01-mark.sh");
    fs::write(
        &sys_script,
        format!("#!/bin/sh\necho ran >> \"{}\"\n", marker_sys.display()),
    )
    .unwrap();
    fs::set_permissions(&sys_script, fs::Permissions::from_mode(0o755)).unwrap();

    // User declarative migration must not overwrite existing file contents.
    let home = root.join("home/alice");
    let cfg = home.join(".config");
    let state = home.join(".local/state");
    fs::create_dir_all(cfg.join("conchy")).unwrap();
    fs::write(cfg.join("conchy/keep.txt"), "user-custom\n").unwrap();
    let seed = root.join("usr/share/conchy/seed.txt");
    fs::write(&seed, "factory\n").unwrap();

    fs::write(
        m_usr.join("20261208-01-user.kdl"),
        format!(
            "copy-if-missing from=\"{}\" to=\".config/conchy/keep.txt\"\nensure-line file=\".config/conchy/extra.txt\" line=\"hello=1\"\n",
            seed.display()
        ),
    )
    .unwrap();

    // Run system migration twice.
    let out1 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "--json",
            "migrate",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let out2 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "--json",
            "migrate",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(fs::read_to_string(&marker_sys).unwrap().lines().count(), 1);
    assert!(journal_sys.is_file());

    // Run user migration twice.
    let u1 = Command::new(bin())
        .env("XDG_CONFIG_HOME", &cfg)
        .env("XDG_STATE_HOME", &state)
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "user-migrate",
            "--home",
            home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        u1.status.success(),
        "{}",
        String::from_utf8_lossy(&u1.stderr)
    );
    let u2 = Command::new(bin())
        .env("XDG_CONFIG_HOME", &cfg)
        .env("XDG_STATE_HOME", &state)
        .args([
            "--root",
            root.to_str().unwrap(),
            "--json",
            "user-migrate",
            "--home",
            home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(u2.status.success());

    assert_eq!(
        fs::read_to_string(cfg.join("conchy/keep.txt")).unwrap(),
        "user-custom\n"
    );
    assert_eq!(
        fs::read_to_string(cfg.join("conchy/extra.txt")).unwrap(),
        "hello=1\n"
    );
    assert!(String::from_utf8_lossy(&u2.stdout).contains("skipped_already_applied"));
}

#[test]
fn macbook_device_profile_matches_dmi_and_applies_bcm5974_quirks_idempotently() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Fake DMI identity for an Apple MacBook Pro.
    let dmi = root.join("sys/class/dmi/id");
    fs::create_dir_all(&dmi).unwrap();
    fs::write(dmi.join("sys_vendor"), "Apple Inc.\n").unwrap();
    fs::write(dmi.join("product_name"), "MacBookPro16,1\n").unwrap();
    fs::write(dmi.join("product_family"), "MacBook Pro\n").unwrap();

    // Seed the MacBook profile from conchy-os/device-profiles/apple/macbookpro.kdl.
    let profiles_dir = root.join("usr/share/conchy/device-profiles/apple");
    fs::create_dir_all(&profiles_dir).unwrap();
    let macbook_kdl = r#"
device-match vendor="Apple Inc." product="MacBookPro"
kernel-param "mem_sleep_default" value="deep"
modprobe "90-conchy-macbook-hid-apple" line="options hid_apple fnmode=2"
udev-rule "90-conchy-macbook-bcm5974" rule="ACTION==\"add|change\", SUBSYSTEM==\"input\", ATTRS{name}==\"*bcm5974*\", ENV{LIBINPUT_ATTR_PRESSURE_RANGE}=\"10:8\""
"#;
    fs::write(profiles_dir.join("macbookpro.kdl"), macbook_kdl).unwrap();

    // 1. `conchy-system device-profile --json` detects the profile.
    let dp_out = Command::new(bin())
        .args(["--root", root.to_str().unwrap(), "--json", "device-profile"])
        .output()
        .unwrap();
    assert!(dp_out.status.success());
    let dp_json: serde_json::Value = serde_json::from_slice(&dp_out.stdout).unwrap();
    assert!(
        dp_json["profile"]
            .as_str()
            .unwrap()
            .ends_with("apple/macbookpro.kdl")
    );

    // 2. `conchy-system apply` automatically loads and applies the MacBook profile.
    let apply1 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "--json",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        apply1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply1.stderr)
    );
    let rep1: serde_json::Value = serde_json::from_slice(&apply1.stdout).unwrap();
    assert!(
        rep1["device_profile"]
            .as_str()
            .unwrap()
            .ends_with("apple/macbookpro.kdl")
    );
    assert!(
        fs::read_to_string(root.join("etc/udev/rules.d/90-conchy-system.rules"))
            .unwrap()
            .contains("bcm5974")
    );
    assert!(
        fs::read_to_string(root.join("etc/modprobe.d/90-conchy.conf"))
            .unwrap()
            .contains("hid_apple fnmode=2")
    );
    assert!(
        fs::read_to_string(root.join("etc/default/limine"))
            .unwrap()
            .contains("mem_sleep_default=deep")
    );

    // 3. Re-running apply is idempotent.
    let apply2 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(apply2.status.success());
    assert!(String::from_utf8_lossy(&apply2.stdout).contains("no changes"));
}

#[test]
fn gaming_profile_applies_sysctl_ntsync_limits_and_multilib_repos_idempotently() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sys_dir = root.join("usr/share/conchy/system");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::write(
        sys_dir.join("20-conchy-gaming.kdl"),
        include_str!("../resources/20-conchy-gaming.kdl"),
    )
    .unwrap();

    let out1 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    assert!(
        fs::read_to_string(root.join("etc/sysctl.d/90-conchy.conf"))
            .unwrap()
            .contains("vm.max_map_count = 2147483642")
    );
    assert!(
        fs::read_to_string(root.join("etc/modules-load.d/90-conchy.conf"))
            .unwrap()
            .contains("ntsync")
    );
    let limits = fs::read_to_string(root.join("etc/security/limits.d/90-conchy.conf")).unwrap();
    assert!(limits.contains("* soft nofile 524288"));
    assert!(limits.contains("* hard nofile 1048576"));
    assert!(root.join("etc/xbps.d/20-void-nonfree.conf").is_file());
    assert!(root.join("etc/xbps.d/20-void-multilib.conf").is_file());

    let out2 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("no changes"));
}

#[test]
fn winrun_binfmt_and_battery_charge_limit_apply_idempotently() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sys_dir = root.join("usr/share/conchy/system");
    let ovr_dir = root.join("etc/conchy/system.d");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::create_dir_all(&ovr_dir).unwrap();

    fs::write(
        sys_dir.join("25-conchy-winrun-binfmt.kdl"),
        include_str!("../resources/25-conchy-winrun-binfmt.kdl"),
    )
    .unwrap();
    fs::write(
        ovr_dir.join("91-battery.kdl"),
        "charge-limit end=80 start=75\n",
    )
    .unwrap();

    let out1 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let binfmt = fs::read_to_string(root.join("etc/binfmt.d/90-conchy.conf")).unwrap();
    assert!(binfmt.contains(":conchy-winrun:M:0:MZ::/usr/bin/conchy-winrun:OC"));

    let udev =
        fs::read_to_string(root.join("etc/udev/rules.d/91-conchy-charge-limit.rules")).unwrap();
    assert!(udev.contains("ATTR{charge_control_end_threshold}=\"80\""));
    assert!(udev.contains("ATTR{charge_control_start_threshold}=\"75\""));

    let out2 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("no changes"));
}

#[test]
fn sleep_hook_inline_source_mode_0755_and_removal_work_idempotently() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sys_dir = root.join("usr/share/conchy/system");
    let ovr_dir = root.join("etc/conchy/system.d");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::create_dir_all(&ovr_dir).unwrap();

    fs::write(
        sys_dir.join("external-hook.sh"),
        "#!/bin/sh\necho from-source\n",
    )
    .unwrap();
    fs::write(
        sys_dir.join("30-sleep.kdl"),
        r##"
sleep-hook "10-inline" script=r#"#!/bin/sh
echo inline
"#
sleep-hook "20-from-source" source="external-hook.sh"
"##,
    )
    .unwrap();

    // First apply installs both hooks with mode 0755.
    let out1 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let inline_path = root.join("etc/elogind/system-sleep/10-inline");
    let source_path = root.join("etc/elogind/system-sleep/20-from-source");
    assert_eq!(
        fs::read_to_string(&inline_path).unwrap(),
        "#!/bin/sh\necho inline\n"
    );
    assert_eq!(
        fs::read_to_string(&source_path).unwrap(),
        "#!/bin/sh\necho from-source\n"
    );
    assert_eq!(
        fs::metadata(&inline_path).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&source_path).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // Second apply is idempotent.
    let out2 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("no changes"));

    // Admin override with present=false removes the hook cleanly.
    fs::write(
        ovr_dir.join("99-disable-hook.kdl"),
        "sleep-hook \"20-from-source\" present=false\n",
    )
    .unwrap();
    let out3 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(out3.status.success());
    assert!(!source_path.exists());
    assert!(inline_path.exists());
}

#[test]
fn xiaomi_tm2424_device_profile_matches_dmi_and_applies_sleep_hook_and_params() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Fake DMI identity matching Xiaomi Book Pro 14 (2026) / Bitland TM2424.
    let dmi = root.join("sys/class/dmi/id");
    fs::create_dir_all(&dmi).unwrap();
    fs::write(dmi.join("sys_vendor"), "XIAOMI\n").unwrap();
    fs::write(dmi.join("product_name"), "Xiaomi Book Pro 14\n").unwrap();
    fs::write(dmi.join("board_name"), "TM2424\n").unwrap();

    // Write the Xiaomi Book Pro 14 (2026) TM2424 device profile fixture directly so this test
    // works in isolated CI checkouts without requiring sibling repo `../conchy-os`.
    let profiles_dir = root.join("usr/share/conchy/device-profiles/xiaomi");
    fs::create_dir_all(&profiles_dir).unwrap();
    let profile_contents = r###"device-match vendor="XIAOMI" product="Xiaomi Book Pro 14" board="TM2424"
kernel-param "i8042.dumbkbd" value="1"
kernel-param "xe.enable_psr" value="0"
sleep-hook "90-bitland-wmi" script=r#"#!/bin/sh
DEV="B60BFB48-3E5B-49E4-A0E9-8CFFE1B3434B-4"
DRIVER_PATH="/sys/bus/wmi/drivers/bitland-mifs-wmi"
case "$1" in
  pre)  [ -d "$DRIVER_PATH/$DEV" ] && printf '%s' "$DEV" > "$DRIVER_PATH/unbind" 2>/dev/null || true ;;
  post) [ -d "$DRIVER_PATH" ] && [ ! -d "$DRIVER_PATH/$DEV" ] && printf '%s' "$DEV" > "$DRIVER_PATH/bind" 2>/dev/null || true ;;
esac
"#
charge-limit end=80
"###;
    fs::write(profiles_dir.join("tm2424.kdl"), profile_contents).unwrap();

    let out1 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "--json",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert!(
        rep["device_profile"]
            .as_str()
            .unwrap()
            .ends_with("xiaomi/tm2424.kdl")
    );

    let limine = fs::read_to_string(root.join("etc/default/limine")).unwrap();
    assert!(limine.contains("i8042.dumbkbd=1"));
    assert!(limine.contains("xe.enable_psr=0"));

    let hook_path = root.join("etc/elogind/system-sleep/90-bitland-wmi");
    let hook_text = fs::read_to_string(&hook_path).unwrap();
    assert!(hook_text.contains("bitland-mifs-wmi"));
    assert!(hook_text.contains("B60BFB48-3E5B-49E4-A0E9-8CFFE1B3434B-4"));
    assert_eq!(
        fs::metadata(&hook_path).unwrap().permissions().mode() & 0o777,
        0o755
    );

    let charge_udev =
        fs::read_to_string(root.join("etc/udev/rules.d/91-conchy-charge-limit.rules")).unwrap();
    assert!(charge_udev.contains("ATTR{charge_control_end_threshold}=\"80\""));

    // Idempotent second run.
    let out2 = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("no changes"));
}

#[test]
fn base_state_decouples_greetd_into_conchy_de_descriptor() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sys_dir = root.join("usr/share/conchy/system");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::write(
        sys_dir.join("10-conchy-base.kdl"),
        include_str!("../resources/10-conchy-base.kdl"),
    )
    .unwrap();

    // Applying only 10-conchy-base.kdl must NOT write /etc/greetd/config.toml.
    let base_out = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        base_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&base_out.stderr)
    );
    assert!(!root.join("etc/greetd/config.toml").exists());

    // Adding 20-conchy-de.kdl configures greetd with conchy-wm --greeter.
    fs::write(
        sys_dir.join("20-conchy-de.kdl"),
        include_str!("../resources/20-conchy-de.kdl"),
    )
    .unwrap();
    let de_out = Command::new(bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "--no-live-commands",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(
        de_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&de_out.stderr)
    );
    let greetd_cfg = fs::read_to_string(root.join("etc/greetd/config.toml")).unwrap();
    assert!(greetd_cfg.contains("conchy-wm --greeter -- conchy-greet"));
}
