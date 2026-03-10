//! Generate man pages for `insilo` and its subcommands.
//!
//! Usage: `insilo-mangen <output-dir>`
//!
//! Writes `insilo.1`, `insilo-run.1`, `insilo-init.1`, etc. to the output directory.

#[allow(dead_code)]
mod broker;
#[allow(dead_code)]
mod cli;
#[allow(dead_code)]
mod commands;
#[allow(dead_code)]
mod config;

use clap::CommandFactory;
use std::path::PathBuf;

fn main() {
    let out_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("man"));

    std::fs::create_dir_all(&out_dir).expect("cannot create output directory");

    let cmd = cli::Cli::command();
    generate_manpages(&cmd, &out_dir);

    eprintln!("insilo-mangen: wrote man pages to {}", out_dir.display());
}

/// Leak a String to get a `&'static str` — fine for a short-lived generator.
fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn write_man(cmd: clap::Command, out_dir: &std::path::Path) {
    let name = cmd.get_name().to_string();
    let path = out_dir.join(format!("{name}.1"));
    let mut buf = Vec::new();
    clap_mangen::Man::new(cmd)
        .render(&mut buf)
        .expect("render man page");
    std::fs::write(&path, buf).expect("write man page");
}

fn generate_manpages(cmd: &clap::Command, out_dir: &std::path::Path) {
    write_man(cmd.clone(), out_dir);

    for sub in cmd.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        let sub_name = leak(format!("{}-{}", cmd.get_name(), sub.get_name()));
        write_man(sub.clone().name(sub_name), out_dir);

        // Second-level subcommands (e.g. config show, proxy log)
        for subsub in sub.get_subcommands() {
            if subsub.get_name() == "help" {
                continue;
            }
            let subsub_name = leak(format!(
                "{}-{}-{}",
                cmd.get_name(),
                sub.get_name(),
                subsub.get_name()
            ));
            write_man(subsub.clone().name(subsub_name), out_dir);
        }
    }
}
