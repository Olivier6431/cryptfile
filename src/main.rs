// Interdit hors des tests : une donnée lue ne doit jamais faire planter.
#![cfg_attr(not(test), warn(clippy::unwrap_used))]

mod cli;

use anyhow::Result;
use clap::{CommandFactory, Parser};

use cli::args::{Cli, Commands};

fn main() -> Result<()> {
    if std::env::args_os().len() == 1 {
        Cli::command().print_help()?;
        println!();
        return Ok(());
    }
    let cli = Cli::parse();
    match cli.command {
        Commands::Encrypt(args) => cli::encrypt::run(args),
        Commands::Decrypt(args) => cli::decrypt::run(args),
        Commands::Shred(args) => cli::shred::run(args),
    }
}
