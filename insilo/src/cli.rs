use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "insilo",
    about = "AI Agent Sandbox — isolate AI agent processes",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a command inside the sandbox
    Run(RunArgs),
    /// Show or validate configuration
    Config(ConfigArgs),
}

#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// Config file path (default: insilo.toml in current directory)
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<std::path::PathBuf>,

    /// Command and arguments to run inside the sandbox
    #[arg(trailing_var_arg = true, required = true)]
    pub cmd: Vec<String>,
}

#[derive(clap::Args, Debug)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub subcommand: ConfigSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSubcommand {
    /// Print the effective configuration (defaults merged with config file)
    Show {
        /// Config file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_run_subcommand() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo", "hello"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.cmd, vec!["echo", "hello"]);
                assert!(args.config.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_config() {
        let cli = Cli::parse_from(["insilo", "run", "--config", "insilo.toml", "--", "sh"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.cmd, vec!["sh"]);
                assert_eq!(args.config.unwrap().to_str().unwrap(), "insilo.toml");
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_config_show() {
        let cli = Cli::parse_from(["insilo", "config", "show"]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Show { config } => assert!(config.is_none()),
            },
            _ => panic!("expected Config"),
        }
    }
}
