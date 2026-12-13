//! Wireshark tarzı display filter ayrıştırıcı, derleyici ve değerlendirici.
//!
//! ```text
//! expr    := or
//! or      := and (("||" | "or") and)*
//! and     := unary (("&&" | "and") unary)*
//! unary   := ("!" | "not") unary | "(" expr ")" | field [cmp value]
//! cmp     := == != > < >= <= eq ne gt lt ge le contains
//! value   := sayı (10, 0x1f) | "string" | IPv4[/n] | IPv6[/n] | aa:bb:.. | true | false
//! ```

use std::ops::Range;

use thiserror::Error;

mod compile;
pub mod lexer;
pub mod parser;

pub use compile::{FieldCatalog, Filter, complete, levenshtein, validate};
pub use lexer::CmpOp;
pub use parser::{Expr, FieldRef, Literal, parse};

/// Konumlu filtre hatası (`span` kaynakta bayt ofseti aralığı).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{msg} (konum {}..{})", span.start, span.end)]
pub struct FilterError {
    pub span: Range<usize>,
    pub msg: String,
}

impl FilterError {
    #[must_use]
    pub fn new(span: Range<usize>, msg: impl Into<String>) -> Self {
        Self {
            span,
            msg: msg.into(),
        }
    }
}
