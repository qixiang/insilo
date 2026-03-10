mod broker;
mod cli;
mod commands;
mod config;

use clap::Parser;
use cli::{Cli, Command};

fn init_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};
    fmt()
        .with_env_filter(
            EnvFilter::try_from_env("INSILO_LOG").unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
}

fn main() {
    init_tracing();
    let cli = Cli::parse();
    let exit_code = match cli.command {
        Command::Run(args) => commands::run::run(*args),
        Command::Init(args) => {
            if args.list {
                commands::init::list_presets()
            } else {
                commands::init::init(args.output, args.force, args.preset.as_deref())
            }
        }
        Command::Config(args) => commands::config::config(args.subcommand),
        Command::Log(args) => commands::log::log(args),
        Command::Gate(args) => commands::gate::gate(args),
        Command::Proxy(args) => commands::proxy::proxy(args),
        Command::Doctor(args) => commands::doctor::doctor(args.config.as_ref(), args.json),
        Command::Clean(args) => commands::clean::clean(args),
        Command::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut <Cli as clap::CommandFactory>::command(),
                "insilo",
                &mut std::io::stdout(),
            );
            0
        }
    };
    std::process::exit(exit_code);
}
