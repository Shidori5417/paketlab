//! Display filter sözcük çözümleyicisi (lexer).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use super::FilterError;

/// Karşılaştırma operatörü.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
}

/// Sözcük birimi türü.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    Ident(String),
    Number(u64),
    Str(String),
    Ipv4 { addr: Ipv4Addr, prefix: u8 },
    Ipv6 { addr: Ipv6Addr, prefix: u8 },
    Bytes(Vec<u8>),
    Cmp(CmpOp),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

/// Konumlu sözcük birimi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub tok: Tok,
    pub span: Range<usize>,
}

const fn word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b':' | b'/')
}

/// Kaynağı sözcük birimlerine ayırır.
///
/// # Errors
/// Geçersiz karakter, kapanmamış string veya bozuk adres/sayı.
pub fn lex(src: &str) -> Result<Vec<Token>, FilterError> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        let two = b.get(i..i + 2);
        let (tok, len) = match (c, two) {
            (_, Some(b"==")) => (Tok::Cmp(CmpOp::Eq), 2),
            (_, Some(b"!=")) => (Tok::Cmp(CmpOp::Ne), 2),
            (_, Some(b">=")) => (Tok::Cmp(CmpOp::Ge), 2),
            (_, Some(b"<=")) => (Tok::Cmp(CmpOp::Le), 2),
            (_, Some(b"&&")) => (Tok::And, 2),
            (_, Some(b"||")) => (Tok::Or, 2),
            (b'>', _) => (Tok::Cmp(CmpOp::Gt), 1),
            (b'<', _) => (Tok::Cmp(CmpOp::Lt), 1),
            (b'!', _) => (Tok::Not, 1),
            (b'(', _) => (Tok::LParen, 1),
            (b')', _) => (Tok::RParen, 1),
            (b'"', _) => {
                let (s, end) = lex_string(src, i)?;
                (Tok::Str(s), end - i)
            }
            _ if word_char(c) => {
                let mut j = i;
                while j < b.len() && word_char(b[j]) {
                    j += 1;
                }
                (classify(&src[i..j], i..j)?, j - i)
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('?');
                return Err(FilterError::new(
                    i..i + ch.len_utf8(),
                    format!("beklenmeyen karakter: '{ch}'"),
                ));
            }
        };
        i += len;
        out.push(Token {
            tok,
            span: start..i,
        });
    }
    Ok(out)
}

fn lex_string(src: &str, start: usize) -> Result<(String, usize), FilterError> {
    let mut s = String::new();
    let mut chars = src[start + 1..].char_indices();
    while let Some((k, ch)) = chars.next() {
        match ch {
            '"' => return Ok((s, start + 1 + k + 1)),
            '\\' => match chars.next() {
                Some((_, e @ ('"' | '\\'))) => s.push(e),
                Some((k2, e)) => {
                    let at = start + 1 + k2;
                    return Err(FilterError::new(
                        at - 1..at + e.len_utf8(),
                        format!("geçersiz kaçış: \\{e}"),
                    ));
                }
                None => break,
            },
            _ => s.push(ch),
        }
    }
    Err(FilterError::new(start..src.len(), "kapanmamış string"))
}

fn keyword(w: &str) -> Option<Tok> {
    Some(match w {
        "and" => Tok::And,
        "or" => Tok::Or,
        "not" => Tok::Not,
        "eq" => Tok::Cmp(CmpOp::Eq),
        "ne" => Tok::Cmp(CmpOp::Ne),
        "gt" => Tok::Cmp(CmpOp::Gt),
        "lt" => Tok::Cmp(CmpOp::Lt),
        "ge" => Tok::Cmp(CmpOp::Ge),
        "le" => Tok::Cmp(CmpOp::Le),
        "contains" => Tok::Cmp(CmpOp::Contains),
        _ => return None,
    })
}

fn classify(w: &str, span: Range<usize>) -> Result<Tok, FilterError> {
    if let Some(k) = keyword(w) {
        return Ok(k);
    }
    let bad = |what: &str| FilterError::new(span.clone(), format!("geçersiz {what}: {w}"));
    let first = w.as_bytes()[0];
    if w.contains(':') {
        return lex_colon(w).ok_or_else(|| bad("adres"));
    }
    if first.is_ascii_alphabetic() || first == b'_' {
        if w.contains('/') {
            return Err(bad("tanımlayıcı"));
        }
        return Ok(Tok::Ident(w.to_owned()));
    }
    if let Some(n) = parse_number(w) {
        return Ok(Tok::Number(n));
    }
    if first.is_ascii_digit() && w.contains('.') {
        let (a, p) = split_prefix(w, 32).ok_or_else(|| bad("önek"))?;
        let addr: Ipv4Addr = a.parse().map_err(|_| bad("IPv4 adresi"))?;
        return Ok(Tok::Ipv4 { addr, prefix: p });
    }
    Err(bad("değer"))
}

fn parse_number(w: &str) -> Option<u64> {
    if let Some(h) = w.strip_prefix("0x").or_else(|| w.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    if w.bytes().all(|c| c.is_ascii_digit()) {
        return w.parse().ok();
    }
    None
}

fn split_prefix(w: &str, max: u8) -> Option<(&str, u8)> {
    match w.split_once('/') {
        None => Some((w, max)),
        Some((a, p)) => {
            let p: u8 = p.parse().ok()?;
            (p <= max).then_some((a, p))
        }
    }
}

fn lex_colon(w: &str) -> Option<Tok> {
    let groups: Vec<&str> = w.split(':').collect();
    if !w.contains('/')
        && groups.len() >= 2
        && groups
            .iter()
            .all(|g| g.len() == 2 && g.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        let bytes = groups
            .iter()
            .map(|g| u8::from_str_radix(g, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        return Some(Tok::Bytes(bytes));
    }
    let (a, prefix) = split_prefix(w, 128)?;
    let addr: Ipv6Addr = a.parse().ok()?;
    Some(Tok::Ipv6 { addr, prefix })
}
