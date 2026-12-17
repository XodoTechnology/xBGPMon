use std::path::{Path, PathBuf};
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Path of the git ref HEAD points at (branch ref or detached HEAD
/// file itself). Cargo doesn't track .git, so without an explicit
/// rerun-if-changed the embedded sha goes stale whenever a commit
/// only touches other workspace crates.
fn head_watch_file(manifest: &Path) -> Option<PathBuf> {
    let git_dir = manifest.join("../../.git");
    let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    if let Some(r) = head.strip_prefix("ref: ") {
        Some(git_dir.join(r))
    } else {
        Some(git_dir.join("HEAD"))
    }
}

fn main() {
    // Embed the git sha so /api/version and the UI footer can show
    // exactly which commit is running. "-dirty" marks uncommitted
    // builds; tarball builds without .git get "unknown".
    let sha = git(&["rev-parse", "--short=12", "HEAD"])
        .map(|s| {
            let dirty = git(&["status", "--porcelain"])
                .map(|p| !p.is_empty())
                .unwrap_or(false);
            if dirty { format!("{s}-dirty") } else { s }
        })
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=XBM_GIT_SHA={sha}");
    println!("cargo:rerun-if-env-changed=XBM_GIT_SHA");
    if let Some(f) = head_watch_file(Path::new(env!("CARGO_MANIFEST_DIR"))) {
        println!("cargo:rerun-if-changed={}", f.display());
    }
}
