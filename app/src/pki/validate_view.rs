//! The Validate screen (filled in by a later task).

use crate::app::RustyApp;

/// What the Validate screen remembers between frames.
#[derive(Default)]
pub struct ValidateState {}

/// Whether a validation result exists to export.
pub fn has_result(_app: &RustyApp) -> bool {
    false
}

/// Ask where to save the validation report, and write it.
pub fn export_dialog(_app: &mut RustyApp) {}
