mod analyze;
mod bitwarden;
mod crypto;
mod prompt;

use std::fs;
use std::path::PathBuf;

use analyze::analyze_vault;
use bitwarden::load_export;
use clap::Parser;
use prompt::prompt_password;
use thiserror::Error;

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Analyze local Bitwarden exports without leaving the device."
)]
struct Cli {
    /// Bitwarden JSON export files. Defaults to every .json file under data/.
    paths: Vec<PathBuf>,

    /// zxcvbn score at or below this value is reported as weak.
    #[arg(long, default_value_t = 2)]
    weak_score: u8,

    /// Report passwords whose newest password-history date is at least this old.
    #[arg(long, default_value_t = 365)]
    old_days: i64,

    /// Include actual password values in findings.
    #[arg(long)]
    show_passwords: bool,
}

#[derive(Debug, Error)]
enum AppError {
    #[error("{0}")]
    Analyze(#[from] analyze::AnalyzeError),
    #[error("{0}")]
    Bitwarden(#[from] bitwarden::BitwardenError),
    #[error("failed to read data directory: {0}")]
    DataDir(std::io::Error),
    #[error("no export files were provided and data/ has no .json files")]
    NoInputs,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    let paths = resolve_paths(cli.paths)?;

    for path in paths {
        let vault = load_export(&path, prompt_password)?;
        let report = analyze_vault(&vault, cli.weak_score, cli.old_days, cli.show_passwords)?;

        println!("\n{}", path.display());
        print!("{report}");
    }

    Ok(())
}

fn resolve_paths(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>, AppError> {
    if !paths.is_empty() {
        return Ok(paths);
    }

    let mut discovered = Vec::new();
    let entries = fs::read_dir("data").map_err(AppError::DataDir)?;
    for entry in entries {
        let path = entry.map_err(AppError::DataDir)?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            discovered.push(path);
        }
    }
    discovered.sort();

    if discovered.is_empty() {
        return Err(AppError::NoInputs);
    }

    Ok(discovered)
}
