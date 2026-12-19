//! An open document in the workbench. Extended by later tasks.

pub struct DocTab {
    pub name: String,
}

impl DocTab {
    /// A new, empty input-text document.
    pub fn new_input(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    pub fn is_dirty(&self) -> bool {
        false
    }
}
