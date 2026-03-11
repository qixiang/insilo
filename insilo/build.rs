use std::path::Path;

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

    generate_presets();
}

fn generate_presets() {
    let presets_dir = Path::new("../data/presets");
    let hosts_dir = presets_dir.join("hosts");

    println!("cargo:rerun-if-changed={}", presets_dir.display());

    // Discover presets: every .txt file in hosts/ except global.txt is a preset.
    let mut presets = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&hosts_dir)
        .expect("cannot read data/presets/hosts/")
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("txt") {
            continue;
        }
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        if name == "global" {
            continue;
        }

        let hosts_content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));

        // Extract description from `# description: ...` line.
        let description = hosts_content
            .lines()
            .find_map(|l| {
                l.strip_prefix("# description:")
                    .map(|d| d.trim().to_string())
            })
            .unwrap_or_else(|| name.clone());

        // Check if a TOML overlay exists for this preset.
        let overlay_path = presets_dir.join(format!("{name}.toml"));
        let overlay = if overlay_path.exists() {
            Some(
                std::fs::read_to_string(&overlay_path)
                    .unwrap_or_else(|e| panic!("cannot read {}: {e}", overlay_path.display())),
            )
        } else {
            None
        };

        presets.push(PresetData {
            name,
            description,
            hosts: hosts_content,
            overlay,
        });
    }

    // Read global hosts and base config.
    let global_hosts = std::fs::read_to_string(hosts_dir.join("global.txt"))
        .expect("cannot read data/presets/hosts/global.txt");
    let base_config = std::fs::read_to_string(presets_dir.join("base.toml"))
        .expect("cannot read data/presets/base.toml");

    // Generate Rust source.
    let out_dir = std::env::var("OUT_DIR").unwrap();
    let out_path = Path::new(&out_dir).join("presets_generated.rs");
    let mut code = String::new();

    code.push_str(&format!("const PRESET_BASE: &str = {:?};\n", base_config));
    code.push_str(&format!(
        "const HOSTS_GLOBAL: &str = {:?};\n\n",
        global_hosts
    ));

    // Preset entries array.
    code.push_str("struct PresetEntry {\n");
    code.push_str("    name: &'static str,\n");
    code.push_str("    description: &'static str,\n");
    code.push_str("    hosts: &'static str,\n");
    code.push_str("    overlay: Option<&'static str>,\n");
    code.push_str("}\n\n");
    code.push_str("const PRESETS: &[PresetEntry] = &[\n");
    for p in &presets {
        let overlay_expr = match &p.overlay {
            Some(ov) => format!("Some({:?})", ov),
            None => "None".to_string(),
        };
        code.push_str(&format!(
            "    PresetEntry {{ name: {:?}, description: {:?}, hosts: {:?}, overlay: {} }},\n",
            p.name, p.description, p.hosts, overlay_expr
        ));
    }
    code.push_str("];\n");

    std::fs::write(&out_path, code)
        .unwrap_or_else(|e| panic!("cannot write {}: {e}", out_path.display()));
}

struct PresetData {
    name: String,
    description: String,
    hosts: String,
    overlay: Option<String>,
}
