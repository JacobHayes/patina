//! Errors produced when loading, parsing, validating, or evaluating Patina rules.

use std::fmt;

/// Error returned while loading, parsing, validating, or running rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Io(String),
    Manifest(String),
    Parse {
        rule: String,
        pos: usize,
        message: String,
    },
    Schema {
        rule: String,
        message: String,
    },
    DuplicateRule(String),
    InvalidDeadline {
        rule: String,
        message: String,
    },
}

impl Error {
    pub fn parse(rule: impl Into<String>, pos: usize, message: impl Into<String>) -> Self {
        Self::Parse {
            rule: rule.into(),
            pos,
            message: message.into(),
        }
    }

    pub fn schema(rule: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Schema {
            rule: rule.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(msg) => write!(f, "rules I/O error: {msg}"),
            Error::Manifest(msg) => write!(f, "rules manifest error: {msg}"),
            Error::Parse { rule, pos, message } => {
                if rule.is_empty() {
                    write!(f, "rule syntax error at offset {pos}: {message}")
                } else {
                    write!(f, "rule `{rule}` syntax error at offset {pos}: {message}")
                }
            }
            Error::Schema { rule, message } => {
                if rule.is_empty() {
                    write!(f, "rule schema error: {message}")
                } else {
                    write!(f, "rule `{rule}` schema error: {message}")
                }
            }
            Error::DuplicateRule(id) => write!(f, "duplicate rule id `{id}`"),
            Error::InvalidDeadline { rule, message } => {
                write!(f, "invalid deadline on rule `{rule}`: {message}")
            }
        }
    }
}

impl std::error::Error for Error {}
