use crate::{cli::ConfigSubcommand, config::Config};

pub fn config(sub: ConfigSubcommand) -> i32 {
    match sub {
        ConfigSubcommand::Show { config } => show(config.as_ref()),
    }
}

fn show(path: Option<&std::path::PathBuf>) -> i32 {
    match Config::load(path) {
        Ok(cfg) => {
            print!("{}", cfg.to_toml());
            0
        }
        Err(e) => {
            eprintln!("insilo: {e}");
            1
        }
    }
}
