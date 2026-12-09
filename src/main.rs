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
