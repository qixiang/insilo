fn main() {
    // Build a version string with git hash, e.g. "0.1.0 (abc1234)".
    let version = env!("CARGO_PKG_VERSION");
    let full_version = if let Ok(output) = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
    {
        if output.status.success() {
            let hash = String::from_utf8_lossy(&output.stdout).trim().to_string();
            format!("{version} ({hash})")
        } else {
            version.to_string()
        }
    } else {
        version.to_string()
    };

    println!("cargo:rustc-env=INSILO_VERSION={full_version}");
    // Rerun if HEAD changes (new commits).
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/refs/heads/");
}
