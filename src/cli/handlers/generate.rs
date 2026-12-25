//! Password generation command.

use crate::cli::ui::*;
use crate::cli::CommandCtx;

#[allow(clippy::too_many_arguments)]
pub fn generate(
    _ctx: &CommandCtx,
    length: usize,
    no_uppercase: bool,
    no_lowercase: bool,
    no_digits: bool,
    no_symbols: bool,
    passphrase: bool,
    words: usize,
    copy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if passphrase {
        Output::info(&format!("Generating {}-word passphrase...", words));
        let generator = crate::crypto::PasswordGenerator::new(words * 5).with_lowercase(true);
        println!("\n  {}\n", generator.generate());
    } else {
        generate_and_display_password(
            length,
            !no_uppercase,
            !no_lowercase,
            !no_digits,
            !no_symbols,
            copy,
        );
    }
    Ok(())
}
