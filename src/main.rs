//! pqscan: find quantum-vulnerable cryptography in code and key files.

mod detect;
mod report;

use clap::{Parser, ValueEnum};
use rayon::prelude::*;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Files larger than this are skipped: they are data, not source or keys.
const MAX_FILE_SIZE: u64 = 4 * 1024 * 1024;

#[derive(Parser)]
#[command(
    version,
    about = "Find quantum-vulnerable cryptography in code and key files, and write a CBOM"
)]
struct Cli {
    /// Directory or file to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the output to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Exit with status 2 when anything quantum-vulnerable is found (for CI).
    #[arg(long)]
    fail_on_vulnerable: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Cbom,
    Sarif,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let files: Vec<PathBuf> = ignore::WalkBuilder::new(&cli.path)
        .build()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .map(ignore::DirEntry::into_path)
        .collect();

    let mut findings: Vec<_> = files
        .par_iter()
        .flat_map(|p| scan_file(&cli.path, p))
        .collect();
    findings.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));

    let rendered = match cli.format {
        Format::Text => report::text(&findings, files.len()),
        Format::Cbom => pretty(&report::cbom(&findings)),
        Format::Sarif => pretty(&report::sarif(&findings)),
    };
    let written = match &cli.output {
        Some(path) => std::fs::write(path, rendered),
        None => {
            print!("{rendered}");
            Ok(())
        }
    };
    if let Err(e) = written {
        eprintln!("pqscan: cannot write output: {e}");
        return ExitCode::FAILURE;
    }
    let vulnerable = findings
        .iter()
        .any(|f| f.algorithm.status == detect::Status::Vulnerable);
    if cli.fail_on_vulnerable && vulnerable {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn scan_file(root: &Path, path: &Path) -> Vec<detect::Finding> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file.take(MAX_FILE_SIZE).read_to_end(&mut bytes).is_err() || bytes.contains(&0) {
        return Vec::new(); // unreadable or binary
    }
    let text = String::from_utf8_lossy(&bytes);
    let shown = path.strip_prefix(root).unwrap_or(path).to_string_lossy();
    let shown = if shown.is_empty() {
        path.to_string_lossy()
    } else {
        shown
    };
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    detect::scan(&shown, &ext, &text)
}

fn pretty(v: &serde_json::Value) -> String {
    serde_json::to_string_pretty(v).expect("JSON values serialize") + "\n"
}
