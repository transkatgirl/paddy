//! Paddy: information-theoretically secure encryption and authentication.

// `fsutil` needs platform-specific APIs to keep keys private and to tell
// files apart. Building without them would leave keys readable by anyone.
#[cfg(not(any(unix, windows)))]
compile_error!("paddy supports Unix and Windows only");

mod armor;
mod cli;
mod commands;
mod entropy;
mod fsutil;
mod interrupt;
mod label;
mod pad;
mod paper;
mod quality;
mod store;
#[cfg(test)]
mod testutil;
mod transfer;
mod ui;
mod units;

use clap::Parser;
use cli::{Cli, Command};
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Contacts(cmd) => commands::contacts::run(cmd),
        Command::Keys { username, action } => commands::keys::run(&username, action),
        Command::Generate(args) => commands::generate::run(args),
        // Ctrl-C is taken over for these two, which can reach a point where
        // stopping would lose a message.
        Command::Encrypt(args) => interrupt::install().and_then(|()| commands::encrypt::run(args)),
        Command::Decrypt(args) => interrupt::install().and_then(|()| commands::decrypt::run(args)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
