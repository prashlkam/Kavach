//! The `kavach` command line interface.
//!
//! All vault logic lives in `kavach-core`. This crate owns exactly three things:
//! argument parsing, prompting, and deciding what to print and which exit code
//! to return.

mod commands;
mod util;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "kavach",
    version,
    about = "A local, encrypted secrets vault for developers",
    long_about = "Kavach keeps project secrets in an encrypted vault instead of a plaintext \
                  .env file, and hands them to a process only for the lifetime of that \
                  process.\n\n\
                  Typical use:\n  \
                  kavach init                create a vault in this project\n  \
                  kavach set -f .env         import an existing .env, then delete it\n  \
                  kavach run -- npm start    run a command with the secrets in its environment\n\n\
                  Kavach protects secrets at rest. It does not protect them from the command \
                  you choose to run — see the threat model in the README."
)]
struct Cli {
    /// Use this .kavach directory instead of searching upward from the current directory
    #[arg(long, global = true, value_name = "DIR")]
    vault: Option<PathBuf>,

    /// Emit machine-readable JSON where the command supports it
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an encrypted vault for this project
    ///
    /// Prompts for a passphrase, writes .kavach/vault.enc, and adds the vault
    /// directory to .gitignore.
    Init {
        /// Recreate the vault even if one already exists. This destroys every
        /// secret currently stored in it.
        #[arg(long)]
        force: bool,
    },

    /// Add or update a secret
    ///
    /// `kavach set KEY=VALUE` sets a value directly. `kavach set KEY` prompts
    /// for it without echoing, which keeps it out of your shell history.
    Set {
        /// KEY=VALUE, or just KEY to be prompted for the value
        #[arg(value_name = "KEY[=VALUE]", required_unless_present = "file")]
        assignment: Option<String>,

        /// Import every key from a .env file
        #[arg(short = 'f', long = "file", value_name = "PATH", conflicts_with_all = ["assignment", "stdin"])]
        file: Option<PathBuf>,

        /// Read the value from stdin rather than prompting
        #[arg(long)]
        stdin: bool,

        /// Replace keys that already exist
        #[arg(long)]
        overwrite: bool,
    },

    /// Print one secret to stdout
    ///
    /// Intended for scripts. Prefer `kavach run`, which never puts the value on
    /// a terminal or in your shell history.
    Get { key: String },

    /// List key names and when they changed
    ///
    /// Reads the unencrypted manifest, so it does not require the passphrase and
    /// never shows values. Pass --verify to unlock and confirm the manifest
    /// matches what is actually in the vault.
    List {
        /// Unlock the vault and check the manifest against its real contents
        #[arg(long)]
        verify: bool,
    },

    /// Run a command with the vault's secrets in its environment
    ///
    /// The secrets are decrypted in memory and passed to the child process
    /// only. They are never written to disk and never enter the calling shell.
    Run {
        /// Inject only these keys (comma separated)
        #[arg(long, value_name = "KEYS", value_delimiter = ',')]
        only: Option<Vec<String>>,

        /// The command to run, and its arguments
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required = true,
            value_name = "COMMAND"
        )]
        command: Vec<String>,
    },

    /// Remove a secret
    Rm { key: String },

    /// Change the vault passphrase
    ///
    /// Re-wraps the data key under a new passphrase. Secrets are not
    /// re-encrypted, so this is instant regardless of vault size.
    Rotate,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Init { force } => commands::init(cli.vault.as_deref(), force),
        Command::Set {
            assignment,
            file,
            stdin,
            overwrite,
        } => commands::set(cli.vault.as_deref(), assignment, file, stdin, overwrite),
        Command::Get { key } => commands::get(cli.vault.as_deref(), &key),
        Command::List { verify } => commands::list(cli.vault.as_deref(), verify, cli.json),
        Command::Run { only, command } => commands::run(cli.vault.as_deref(), only, command),
        Command::Rm { key } => commands::rm(cli.vault.as_deref(), &key),
        Command::Rotate => commands::rotate(cli.vault.as_deref()),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("kavach: {err}");
            for cause in err.chain().skip(1) {
                eprintln!("  caused by: {cause}");
            }
            // Core errors carry stable exit codes; anything else is 1.
            let code = err
                .downcast_ref::<kavach_core::Error>()
                .map(|e| e.exit_code())
                .unwrap_or(1);
            ExitCode::from(code as u8)
        }
    }
}
