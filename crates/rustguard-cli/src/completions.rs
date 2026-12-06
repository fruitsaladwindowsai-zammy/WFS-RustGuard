use clap::CommandFactory;
use clap_complete::{generate, Shell};

/// Generate shell completion script for `rustguardctl`.
pub fn print_completions(shell: Shell) {
    let mut cmd = crate::commands::Cli::command();
    generate(shell, &mut cmd, "rustguardctl", &mut std::io::stdout());
}
