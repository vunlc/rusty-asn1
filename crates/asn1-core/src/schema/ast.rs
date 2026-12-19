//! Syntax tree for parsed ASN.1 modules.

use crate::tag::{Tag, TagClass};

/// Module-wide tagging default from the `DEFINITIONS` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggingDefault {
    Explicit,
    Implicit,
    Automatic,
}

/// Explicit tagging mode written on a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagMode {
    Explicit,
    Implicit,
}

/// A named component of a SEQUENCE, SET or CHOICE.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
    pub optional: bool,
    pub has_default: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    Sequence(Vec<Field>),
    Set(Vec<Field>),
    Choice(Vec<Field>),
    SequenceOf(Box<Type>),
    SetOf(Box<Type>),
    /// `[n]`, `[APPLICATION n]` or `[PRIVATE n]`; `mode` is `None` when neither
    /// IMPLICIT nor EXPLICIT is written, so the module default applies.
    Tagged {
        class: TagClass,
        number: u32,
        mode: Option<TagMode>,
        inner: Box<Type>,
    },
    Builtin(Tag),
    Reference(String),
    Any,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Module {
    pub name: String,
    pub tagging: TaggingDefault,
    pub types: Vec<(String, Type)>,
}
