use ruff_macros::{ViolationMetadata, derive_message_formats};

use crate::Violation;
use crate::codes::Category;

/// ## What it does
/// Checks for unsupported format types in `printf`-style format strings.
///
/// ## Why is this bad?
/// An invalid format string character will result in an error at runtime.
///
/// ## Example
/// ```python
/// # `z` is not a valid format type.
/// print("%z" % "1")
/// ```
#[derive(ViolationMetadata)]
#[violation_metadata(stable_since = "v0.0.283", category = Category::Correctness)]
pub(crate) struct BadStringFormatCharacter {
    pub(crate) format_char: char,
}

impl Violation for BadStringFormatCharacter {
    #[derive_message_formats]
    fn message(&self) -> String {
        let BadStringFormatCharacter { format_char } = self;
        format!("Unsupported format character '{format_char}'")
    }
}
