//! Parser for the ASN.1 module notation used by the bundled schema files.

mod ast;
mod lexer;
mod parser;

pub use ast::{Field, Module, TagMode, TaggingDefault, Type};
pub use parser::{SchemaError, parse_module};
mod matcher;

pub use matcher::{Labels, SchemaSet};
