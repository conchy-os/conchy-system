//! CLI entry point for `conchy-system`.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use conchy_system::migrations::{run_system_migrations, run_user_migrations};
use conchy_system::modules::run_apply;
use conchy_system::{ApplyOptions, InitChoice};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InitArg {
    Auto,
    Runit,
    Systemd,
}

impl From<InitArg> for InitChoice {
    fn from(value: InitArg) -> Self {
        match value {
            InitArg::Auto => InitChoice::Auto,
            InitArg::Runit => InitChoice::Runit,
            InitArg::Systemd => InitChoice::Systemd,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "conchy-system",
    about = "Apply declarative Conchy OS system state and journaled migrations"
)]
struct Cli {
    /// Target filesystem root (defaults to /).
    #[arg(long, default_value = "/", global = true)]
    root: PathBuf,

    /// Override package state directory (defaults to <root>/usr/share/conchy/system).
    #[arg(long, global = true)]
    system_dir: Option<PathBuf>,

    /// Override hardware device profiles directory (defaults to <root>/usr/share/conchy/device-profiles).
    #[arg(long, global = true)]
    device_profiles_dir: Option<PathBuf>,

    /// Override admin state directory (defaults to <root>/etc/conchy/system.d).
    #[arg(long, global = true)]
    override_dir: Option<PathBuf>,

    /// Init backend selection.
    #[arg(long, value_enum, default_value = "auto", global = true)]
    init: InitArg,

    /// Skip external OS commands (usermod/sysctl/udevadm/snapper) even on root /.
    #[arg(long, global = true)]
    no_live_commands: bool,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Reconcile system state modules from KDL descriptions.
    Apply {
        /// Compute and print pending changes without modifying anything.
        #[arg(long)]
        dry_run: bool,
        /// Additional KDL descriptor file(s) layered last.
        #[arg(long)]
        extra: Vec<PathBuf>,
    },
    /// Check system convergence without modifying anything (alias for `apply --dry-run`).
    Status,
    /// Show detected DMI hardware identity and matched device profile.
    DeviceProfile,
    /// Run pending system migrations once, recording state in /var/lib/conchy/migrations.
    Migrate {
        /// Report pending migrations without running them.
        #[arg(long)]
        dry_run: bool,
        /// Override migrations source directory.
        #[arg(long)]
        migrations_dir: Option<PathBuf>,
        /// Override journal file path.
        #[arg(long)]
        journal: Option<PathBuf>,
    },
    /// Run pending user-level migrations once, tracking state under XDG_STATE_HOME.
    UserMigrate {
        /// Report pending user migrations without running them.
        #[arg(long)]
        dry_run: bool,
        /// Override user migrations directory.
        #[arg(long)]
        migrations_dir: Option<PathBuf>,
        /// Override user home directory.
        #[arg(long)]
        home: Option<PathBuf>,
        /// Override journal file path.
        #[arg(long)]
        journal: Option<PathBuf>,
    },
    /// Manage TPM2 + PIN LUKS2 unlocking (`conchy-tpm2` token).
    Tpm {
        #[command(subcommand)]
        action: TpmAction,
    },
    /// Manage UEFI Secure Boot keys (`sbctl`) and Limine signing.
    Secureboot {
        #[command(subcommand)]
        action: SecurebootAction,
    },
}

#[derive(Subcommand)]
enum TpmAction {
    /// Show TPM2 hardware, tools, PCR 7 value, and optional LUKS2 enrollment status.
    Status {
        /// Optional LUKS2 block device to inspect for `conchy-tpm2` tokens.
        #[arg(long)]
        device: Option<PathBuf>,
    },
    /// Seal a new LUKS2 keyslot to TPM2 PCR policy + user PIN.
    Enroll {
        /// LUKS2 block device (e.g. /dev/nvme0n1p2).
        #[arg(long)]
        device: PathBuf,
        /// Comma-separated PCR indices (default: 7).
        #[arg(long, default_value = conchy_system::tpm::DEFAULT_PCRS)]
        pcrs: String,
        /// PCR hash bank (default: sha256).
        #[arg(long, default_value = conchy_system::tpm::DEFAULT_PCR_BANK)]
        bank: String,
        /// Read TPM2 PIN from file.
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Read TPM2 PIN from environment variable.
        #[arg(long)]
        pin_env: Option<String>,
        /// Read existing LUKS2 passphrase from file.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read existing LUKS2 passphrase from environment variable.
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Remove existing `conchy-tpm2` tokens before enrolling.
        #[arg(long, default_value_t = true)]
        wipe_existing: bool,
    },
    /// Unseal the `conchy-tpm2` token using the user PIN (and optionally unlock LUKS2).
    Unseal {
        /// LUKS2 block device.
        #[arg(long)]
        device: PathBuf,
        /// Read TPM2 PIN from file.
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Read TPM2 PIN from environment variable.
        #[arg(long)]
        pin_env: Option<String>,
        /// Directly open the LUKS2 device under /dev/mapper/<name>.
        #[arg(long)]
        unlock_name: Option<String>,
    },
    /// Remove all `conchy-tpm2` tokens and their keyslots from a LUKS2 device.
    Wipe {
        /// LUKS2 block device.
        #[arg(long)]
        device: PathBuf,
        /// Read existing LUKS2 recovery passphrase from file.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Read existing LUKS2 recovery passphrase from environment variable.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum SecurebootAction {
    /// Inspect UEFI Secure Boot, Setup Mode, sbctl keys, and Limine EFI binaries.
    Status {
        /// EFI System Partition mountpoint (default: /boot).
        #[arg(long)]
        esp: Option<PathBuf>,
    },
    /// Create sbctl keys, enable Secure Boot config, optionally enroll keys, and sign Limine.
    Setup {
        /// EFI System Partition mountpoint (default: /boot).
        #[arg(long, default_value = "/boot")]
        esp: PathBuf,
        /// Attempt to enroll keys automatically when UEFI is in Setup Mode.
        #[arg(long, default_value_t = true)]
        enroll_keys: bool,
        /// Include Microsoft UEFI CA keys (`sbctl enroll-keys --microsoft`).
        #[arg(long, default_value_t = true)]
        microsoft: bool,
        /// Skip running `conchy-snap-boot sync --secure-boot`.
        #[arg(long)]
        skip_sign: bool,
    },
    /// Enroll Secure Boot keys into UEFI (requires Setup Mode) and sign Limine.
    Enroll {
        /// EFI System Partition mountpoint (default: /boot).
        #[arg(long, default_value = "/boot")]
        esp: PathBuf,
        /// Include Microsoft UEFI CA keys (`sbctl enroll-keys --microsoft`).
        #[arg(long, default_value_t = true)]
        microsoft: bool,
    },
    /// Re-hash limine.conf, enroll config hash into BOOTX64.EFI, and sign with sbctl.
    Sign {
        /// EFI System Partition mountpoint (default: /boot).
        #[arg(long, default_value = "/boot")]
        esp: PathBuf,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("conchy-system: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let mut base_opts = ApplyOptions::for_root(cli.root.clone());
    if let Some(dir) = cli.system_dir {
        base_opts.system_dir = dir;
    }
    if let Some(dir) = cli.device_profiles_dir {
        base_opts.device_profiles_dir = dir;
    }
    if let Some(dir) = cli.override_dir {
        base_opts.override_dir = dir;
    }
    base_opts.init = cli.init.into();
    if cli.no_live_commands {
        base_opts.no_live_commands = true;
    }

    match cli.command {
        Commands::Apply { dry_run, extra } => {
            base_opts.dry_run = dry_run;
            base_opts.extra_files = extra;
            let report = run_apply(&base_opts)?;
            print_apply_report(&report, cli.json);
        }
        Commands::Status => {
            base_opts.dry_run = true;
            let report = run_apply(&base_opts)?;
            print_apply_report(&report, cli.json);
        }
        Commands::DeviceProfile => {
            let dmi = conchy_system::device_profile::read_dmi_identity(&base_opts.root);
            let matched = conchy_system::device_profile::find_matching_profile(
                &base_opts.device_profiles_dir,
                &dmi,
            );
            if cli.json {
                let payload = serde_json::json!({
                    "dmi": dmi,
                    "profile": matched.map(|p| p.display().to_string()),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "vendor={} product={} family={} board={}",
                    dmi.sys_vendor.as_deref().unwrap_or("-"),
                    dmi.product_name.as_deref().unwrap_or("-"),
                    dmi.product_family.as_deref().unwrap_or("-"),
                    dmi.board_name.as_deref().unwrap_or("-"),
                );
                match matched {
                    Some(p) => println!("matched profile: {}", p.display()),
                    None => println!("matched profile: none"),
                }
            }
        }
        Commands::Migrate {
            dry_run,
            migrations_dir,
            journal,
        } => {
            let mdir = migrations_dir
                .unwrap_or_else(|| cli.root.join("usr/share/conchy/migrations/system"));
            let jpath =
                journal.unwrap_or_else(|| cli.root.join("var/lib/conchy/migrations/journal.json"));
            let report = run_system_migrations(
                &cli.root,
                &mdir,
                &jpath,
                dry_run,
                base_opts.no_live_commands,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.executed.is_empty() {
                println!("conchy-system: no pending system migrations");
            } else {
                println!(
                    "conchy-system: system migrations ({}): {}",
                    if dry_run { "dry-run" } else { "applied" },
                    report.executed.join(", ")
                );
            }
        }
        Commands::UserMigrate {
            dry_run,
            migrations_dir,
            home,
            journal,
        } => {
            let user_home = home
                .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            let xdg_config = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| user_home.join(".config"));
            let xdg_state = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| user_home.join(".local/state"));
            let mdir =
                migrations_dir.unwrap_or_else(|| cli.root.join("usr/share/conchy/migrations/user"));
            let jpath = journal.unwrap_or_else(|| xdg_state.join("conchy/migrations/journal.json"));
            let report =
                run_user_migrations(&mdir, &jpath, &user_home, &xdg_config, &xdg_state, dry_run)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.executed.is_empty() {
                println!("conchy-system: no pending user migrations");
            } else {
                println!(
                    "conchy-system: user migrations ({}): {}",
                    if dry_run { "dry-run" } else { "applied" },
                    report.executed.join(", ")
                );
            }
        }
        Commands::Tpm { action } => handle_tpm(action, cli.json)?,
        Commands::Secureboot { action } => handle_secureboot(action, &cli.root, cli.json)?,
    }
    Ok(())
}

fn handle_tpm(action: TpmAction, json: bool) -> Result<()> {
    use conchy_system::tpm;
    match action {
        TpmAction::Status { device } => {
            let status = tpm::tpm_status(device.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "tpm_device={} present={} tpm2_tools={} cryptsetup={}",
                    status.tpm_device,
                    status.tpm_device_present,
                    status.tpm2_tools_available,
                    status.cryptsetup_available
                );
                if let Some(pcr7) = &status.pcr7_sha256 {
                    println!("pcr7(sha256)={pcr7}");
                }
                if status.enrolled_tokens.is_empty() {
                    println!("enrolled_tokens=0");
                } else {
                    for tok in &status.enrolled_tokens {
                        println!(
                            "token={} keyslots={:?} bank={} pcrs={:?}",
                            tok.token_id, tok.keyslots, tok.bank, tok.pcrs
                        );
                    }
                }
            }
        }
        TpmAction::Enroll {
            device,
            pcrs,
            bank,
            pin_file,
            pin_env,
            passphrase_file,
            passphrase_env,
            wipe_existing,
        } => {
            let pcr_list = tpm::parse_pcr_list(&pcrs)?;
            let pin =
                tpm::read_secret_input(pin_file.as_deref(), pin_env.as_deref(), "New TPM2 PIN: ")?;
            let passphrase = tpm::read_secret_input(
                passphrase_file.as_deref(),
                passphrase_env.as_deref(),
                "Existing LUKS2 passphrase: ",
            )?;
            let token = tpm::enroll_tpm2_luks(&tpm::EnrollParams {
                device: device.clone(),
                pcrs: pcr_list,
                bank,
                pin,
                passphrase,
                wipe_existing,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&token)?);
            } else {
                println!(
                    "conchy-system: enrolled TPM2+PIN token on {} (keyslots={:?}, pcrs={:?})",
                    device.display(),
                    token.keyslots,
                    token.pcrs
                );
            }
        }
        TpmAction::Unseal {
            device,
            pin_file,
            pin_env,
            unlock_name,
        } => {
            let pin =
                tpm::read_secret_input(pin_file.as_deref(), pin_env.as_deref(), "TPM2 PIN: ")?;
            let key = tpm::unseal_tpm2_luks(&tpm::UnsealParams {
                device: device.clone(),
                pin,
                unlock_name: unlock_name.clone(),
            })?;
            if let Some(name) = unlock_name {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "unlocked": true,
                            "device": device.display().to_string(),
                            "mapper": format!("/dev/mapper/{name}")
                        }))?
                    );
                } else {
                    println!("conchy-system: unlocked /dev/mapper/{name} via TPM2+PIN");
                }
            } else {
                use std::io::Write as _;
                std::io::stdout().write_all(&key)?;
            }
        }
        TpmAction::Wipe {
            device,
            passphrase_file,
            passphrase_env,
        } => {
            let existing = tpm::list_conchy_tokens(&device)?;
            let removed = if existing.is_empty() {
                0
            } else {
                let passphrase = tpm::read_secret_input(
                    passphrase_file.as_deref(),
                    passphrase_env.as_deref(),
                    "Existing LUKS2 recovery passphrase: ",
                )?;
                tpm::wipe_tpm2_tokens(&device, Some(&passphrase))?
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "device": device.display().to_string(),
                        "removed_tokens": removed
                    }))?
                );
            } else {
                println!(
                    "conchy-system: removed {removed} conchy-tpm2 token(s) from {}",
                    device.display()
                );
            }
        }
    }
    Ok(())
}

fn handle_secureboot(action: SecurebootAction, root: &std::path::Path, json: bool) -> Result<()> {
    use conchy_system::secureboot;
    match action {
        SecurebootAction::Status { esp } => {
            let status = secureboot::secureboot_status(root, esp.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "uefi={} secure_boot={} setup_mode={} config_enabled={} keys_present={}",
                    status.uefi_booted,
                    status.secure_boot_active,
                    status.setup_mode,
                    status.config_enabled,
                    status.keys_present
                );
                println!(
                    "esp={} efi_binaries={:?}",
                    status.esp, status.limine_efi_paths
                );
            }
        }
        SecurebootAction::Setup {
            esp,
            enroll_keys,
            microsoft,
            skip_sign,
        } => {
            let report =
                secureboot::secureboot_setup(root, &esp, enroll_keys, microsoft, skip_sign)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "conchy-system: secureboot setup (keys_created={} keys_enrolled={} signed={})",
                    report.keys_created, report.keys_enrolled, report.signed
                );
                for note in &report.notes {
                    eprintln!("note: {note}");
                }
            }
        }
        SecurebootAction::Enroll { esp, microsoft } => {
            let report = secureboot::secureboot_enroll(root, &esp, microsoft)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "conchy-system: secureboot keys enrolled and Limine signed (microsoft={microsoft})"
                );
            }
        }
        SecurebootAction::Sign { esp } => {
            secureboot::sign_limine_boot(&esp)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "signed": true,
                        "esp": esp.display().to_string()
                    }))?
                );
            } else {
                println!(
                    "conchy-system: Limine hashed, enrolled, and signed in {}",
                    esp.display()
                );
            }
        }
    }
    Ok(())
}

fn print_apply_report(report: &conchy_system::ApplyReport, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).expect("serializable ApplyReport")
        );
        return;
    }
    if report.is_clean() {
        println!("no changes (init={})", report.init_backend);
        return;
    }
    let verb = if report.dry_run {
        "would apply"
    } else {
        "applied"
    };
    println!(
        "{verb} {} change(s) (init={}):",
        report.changes.len(),
        report.init_backend
    );
    for ch in &report.changes {
        println!("  [{}] {}: {}", ch.module, ch.target, ch.summary);
    }
}
