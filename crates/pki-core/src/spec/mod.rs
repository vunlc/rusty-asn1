//! Subjects, extension specifications and templates: what a user asks for
//! when creating a certificate or request, before any key signs it.

pub mod extensions;
pub mod subject;
pub mod template;

/// A problem with what the user asked for, in words they can act on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {message}")]
pub struct SpecError {
    pub field: &'static str,
    pub message: String,
}

impl SpecError {
    pub(crate) fn new(field: &'static str, message: impl Into<String>) -> SpecError {
        SpecError {
            field,
            message: message.into(),
        }
    }
}
