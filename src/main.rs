#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use agentward::credits::get_about_info;
use agentward::lock::{create_lockfile, verify_lockfile};
use agentward::mcp::run_mcp_server;
use agentward::ports::scan_local_ai_ports;
use agentward::report::{format_json, format_sarif, format_terminal};
use agentward::scanner::{audit_local_agents, scan_path};
use agentward::types::{ScanConfig, ScanReport, Severity};
use agentward::ui::run_ui_server;
use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "agentward",
    version,
    about = "Fast Rust security scanner for AI agent skills, MCP configs, hidden Unicode, PII, and secret leaks"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a file, repository, or AI skill directory for security threats
    Scan {
        /// Path to the file or directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format (terminal, json, sarif)
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Minimum severity to report
        #[arg(long, value_enum, default_value_t = SeverityArg::Low)]
        min_severity: SeverityArg,

        /// Fail with exit code 1 if any finding is at or above this severity
        #[arg(long, value_enum, default_value_t = SeverityArg::High)]
        fail_on: SeverityArg,

        /// Write report to a file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Disable Shannon entropy check for generic secret assignments
        #[arg(long, default_value_t = false)]
        no_entropy: bool,
    },

    /// Audit local AI agent installations (~/.claude, ~/.cursor, ~/.gemini, ~/.codex)
    AuditAgents {
        /// Output format (terminal, json, sarif)
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,

        /// Minimum severity to report
        #[arg(long, value_enum, default_value_t = SeverityArg::Medium)]
        min_severity: SeverityArg,

        /// Write report to a file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Scan well-known local AI service ports (Ollama, ComfyUI, LM Studio, vLLM) for 0.0.0.0 exposure
    ScanPorts {
        /// Output JSON instead of text table
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Pin SHA-256 hashes of a skill/MCP directory into a lockfile (anti-Rug-Pull)
    Lock {
        /// Path to the skill or repository directory to pin
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output lockfile path
        #[arg(short, long, default_value = "agentward-lock.json")]
        lockfile: PathBuf,
    },

    /// Verify a skill/MCP directory against a previously generated SHA-256 lockfile
    Verify {
        /// Path to the skill or repository directory to verify
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Lockfile path to verify against
        #[arg(short, long, default_value = "agentward-lock.json")]
        lockfile: PathBuf,
    },

    /// Start a local MCP (Model Context Protocol) server over stdio
    Mcp,

    /// Launch the interactive desktop/web GUI (default when run without arguments)
    Ui {
        /// Localhost port to bind
        #[arg(short, long, default_value_t = 8787)]
        port: u16,

        /// Do not open the window/browser automatically
        #[arg(long, default_value_t = false)]
        no_open: bool,
    },

    /// Show application info and credits for open-source security projects
    About {
        /// Language: en (default), ru, or zh
        #[arg(long, default_value = "en")]
        lang: String,
    },
}

fn emit_report(
    report: &ScanReport,
    format: OutputFormat,
    output_path: Option<&PathBuf>,
) -> Result<(), String> {
    let rendered = match format {
        OutputFormat::Terminal => format_terminal(report),
        OutputFormat::Json => format_json(report)?,
        OutputFormat::Sarif => format_sarif(report)?,
    };

    if let Some(path) = output_path {
        fs::write(path, rendered).map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    } else {
        print!("{rendered}");
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn attach_parent_console_for_cli() {
    // Because we build with `windows_subsystem = "windows"`, double-clicking
    // agentward.exe from Explorer never opens or flashes a cmd/Terminal window.
    // When invoked with CLI arguments from an interactive terminal (where stdout
    // is not already redirected to a pipe/file, e.g. MCP or CI), attach to the
    // parent console so CLI output and --help print normally.
    if std::env::args_os().len() <= 1 {
        return;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> isize;
        fn AttachConsole(dwProcessId: u32) -> i32;
    }

    let stdout_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if stdout_handle == 0 || stdout_handle == INVALID_HANDLE_VALUE {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "windows")]
    attach_parent_console_for_cli();

    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Commands::Ui {
        port: 8787,
        no_open: false,
    });

    match command {
        Commands::Scan {
            path,
            format,
            min_severity,
            fail_on,
            output,
            no_entropy,
        } => {
            let config = ScanConfig {
                min_severity: min_severity.into(),
                check_entropy: !no_entropy,
                ..ScanConfig::default()
            };

            match scan_path(&path, &config) {
                Ok(report) => {
                    if let Err(err) = emit_report(&report, format, output.as_ref()) {
                        eprintln!("Error: {err}");
                        return ExitCode::from(2);
                    }
                    let threshold: Severity = fail_on.into();
                    if report.findings.iter().any(|f| f.severity >= threshold) {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::AuditAgents {
            format,
            min_severity,
            output,
        } => {
            let config = ScanConfig {
                min_severity: min_severity.into(),
                ..ScanConfig::default()
            };
            let report = audit_local_agents(&config);
            if let Err(err) = emit_report(&report, format, output.as_ref()) {
                eprintln!("Error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Commands::ScanPorts { json } => {
            let report = scan_local_ai_ports();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "AI Local Ports: checked={}, open={}, exposed(0.0.0.0)={}",
                    report.total_checked, report.open_count, report.exposed_count
                );
                for p in &report.ports {
                    println!(
                        "  [{:<9}] {:<24} {:<18} {}",
                        p.status, p.service, p.bind_address, p.note
                    );
                }
            }
            if report.exposed_count > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Commands::Lock { path, lockfile } => match create_lockfile(&path, &lockfile) {
            Ok(lock) => {
                println!(
                    "Pinned {} file(s) from {} -> {}",
                    lock.files.len(),
                    path.display(),
                    lockfile.display()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Lock error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Verify { path, lockfile } => match verify_lockfile(&path, &lockfile) {
            Ok(rep) => {
                if rep.ok {
                    println!("OK: all {} pinned file(s) match {}", rep.checked, lockfile.display());
                    ExitCode::SUCCESS
                } else {
                    eprintln!("RUG-PULL / TAMPER ALERT against {}:", lockfile.display());
                    for m in &rep.modified {
                        eprintln!("  [MODIFIED] {m}");
                    }
                    for a in &rep.added {
                        eprintln!("  [ADDED]    {a}");
                    }
                    for r in &rep.removed {
                        eprintln!("  [REMOVED]  {r}");
                    }
                    ExitCode::from(1)
                }
            }
            Err(err) => {
                eprintln!("Verify error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Mcp => {
            if let Err(err) = run_mcp_server() {
                eprintln!("MCP server error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Commands::Ui { port, no_open } => {
            if let Err(err) = run_ui_server(port, !no_open) {
                eprintln!("GUI server error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Commands::About { lang } => {
            let info = get_about_info();
            let l = lang.to_lowercase();
            println!("{} v{}", info.app_name, info.version);
            println!("{}\n", info.description.for_lang(&l));
            println!("{}\n", info.research_summary.for_lang(&l));
            let header = match l.as_str() {
                "ru" => "Авторы и open-source проекты, решения которых использованы:",
                "zh" => "所借鉴的开源项目与作者致谢：",
                _ => "Open-source projects & authors credited:",
            };
            println!("{header}");
            for c in &info.credits {
                println!(
                    "  [Cycle {}] {} — {} ({}) [{}]\n    -> {}",
                    c.cycle,
                    c.repo,
                    c.author,
                    c.license,
                    c.url,
                    c.contribution.for_lang(&l)
                );
            }
            ExitCode::SUCCESS
        }
    }
}
