use anyhow::Result;

use crate::args::Args;

mod args;
mod build;
mod ext;
mod run;
mod adb;
mod pack;

struct BuildConfigs {
    target: String,
    release: bool
}

impl From<&Args> for BuildConfigs {
    fn from(args: &Args) -> Self {
        Self {
            target: args.device.target(),
            release: args.release
        }
    }
}

impl BuildConfigs {
    fn profile(&self) -> &str {
        if self.release {
            "release"
        } else {
            "debug"
        }
    }
}

fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if matches!(argv.first().map(|s| s.as_str()), Some("pack") | Some("audit")) {
        let code = pack::run_cli(&argv);
        std::process::exit(code);
    }
    let args = args::parse();
    let build_configs = BuildConfigs::from(&args);
    
    build::build_project(&build_configs)?;
    
    if args.run {
        run::run(&build_configs)?;
    }
    
    Ok(())
}
