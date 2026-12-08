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
