//! HTTP/1.x istek ve yanıt ayrıştırıcısı.

use super::util::{bytes_field, find, lossy, str_field, tcp_port};
use crate::dissect::{Ctx, DissectResult, Dissector, NextHint};
use crate::field::{Field, FieldDef, FieldType as T, FieldValue as V, Layer};

pub struct Http;

const PORTS: &[u16] = &[80, 8080, 8000];
const METHODS: &[&str] = &[
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

const FIELDS: &[FieldDef] = &[
    FieldDef::new("http", T::None, "Hypertext Transfer Protocol"),
    FieldDef::new("http.request", T::Bool, "Request"),
    FieldDef::new("http.response", T::Bool, "Response"),
    FieldDef::new("http.request.method", T::Str, "Request method"),
    FieldDef::new("http.request.uri", T::Str, "Request URI"),
    FieldDef::new("http.request.version", T::Str, "Request version"),
    FieldDef::new("http.response.version", T::Str, "Response version"),
    FieldDef::new("http.response.code", T::U16, "Status code"),
    FieldDef::new("http.response.phrase", T::Str, "Response phrase"),
    FieldDef::new("http.request.line", T::Str, "Request header line"),
    FieldDef::new("http.response.line", T::Str, "Response header line"),
    FieldDef::new("http.host", T::Str, "Host"),
    FieldDef::new("http.user_agent", T::Str, "User-Agent"),
    FieldDef::new("http.content_type", T::Str, "Content-Type"),
    FieldDef::new("http.content_length", T::U64, "Content-Length"),
    FieldDef::new("http.server", T::Str, "Server"),
    FieldDef::new("http.connection", T::Str, "Connection"),
    FieldDef::new("http.accept", T::Str, "Accept"),
    FieldDef::new("http.referer", T::Str, "Referer"),
    FieldDef::new("http.location", T::Str, "Location"),
    FieldDef::new("http.cookie", T::Str, "Cookie"),
    FieldDef::new("http.set_cookie", T::Str, "Set-Cookie"),
    FieldDef::new("http.transfer_encoding", T::Str, "Transfer-Encoding"),
    FieldDef::new("http.file_data", T::Bytes, "Body"),
    FieldDef::new("http.continuation", T::Bytes, "Continuation data"),
];

fn looks_like_http(data: &[u8]) -> bool {
    data.starts_with(b"HTTP/1.")
        || METHODS.iter().any(|m| {
            data.len() > m.len() && data.starts_with(m.as_bytes()) && data[m.len()] == b' '
        })
}

fn split_start_line(text: &[u8]) -> [Option<(usize, &[u8])>; 3] {
    let mut i = 0;
    let mut take_part = |rest: bool| -> Option<(usize, &[u8])> {
        while i < text.len() && text[i] == b' ' {
            i += 1;
        }
        if i >= text.len() {
            return None;
        }
        let start = i;
        if rest {
            i = text.len();
        } else {
            while i < text.len() && text[i] != b' ' {
                i += 1;
            }
        }
        Some((start, &text[start..i]))
    };
    [take_part(false), take_part(false), take_part(true)]
}

fn header_field(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "host" => "http.host",
        "user-agent" => "http.user_agent",
        "content-type" => "http.content_type",
        "content-length" => "http.content_length",
        "server" => "http.server",
        "connection" => "http.connection",
        "accept" => "http.accept",
        "referer" => "http.referer",
        "location" => "http.location",
        "cookie" => "http.cookie",
        "set-cookie" => "http.set_cookie",
        "transfer-encoding" => "http.transfer_encoding",
        _ => return None,
    })
}

impl Dissector for Http {
    fn name(&self) -> &'static str {
        "http"
    }
    fn display_name(&self) -> &'static str {
        "HTTP"
    }
    fn can_dissect(&self, _: &Ctx, hint: &NextHint, data: &[u8]) -> bool {
        matches!(hint, NextHint::TcpPort { .. }) && (tcp_port(hint, PORTS) || looks_like_http(data))
    }
    fn fields(&self) -> &'static [FieldDef] {
        FIELDS
    }

    fn dissect(&self, ctx: &mut Ctx, data: &[u8], base: usize) -> DissectResult {
        let mut l = Layer::new("http", "Hypertext Transfer Protocol", base, data.len());
        if !looks_like_http(data) {
            l.push(bytes_field(
                "http.continuation",
                "Continuation",
                Some(data),
                base,
                data.len(),
            ));
            ctx.info = Some("Continuation".to_owned());
            return DissectResult::last(l);
        }
        let hdr_end = find(data, b"\r\n\r\n").map(|i| i + 4);
        let head = &data[..hdr_end.unwrap_or(data.len())];
        let response = data.starts_with(b"HTTP/");
        let mut lines = Vec::new();
        let mut o = 0;
        while let Some(i) = find(&head[o..], b"\n") {
            lines.push((o, &head[o..=o + i]));
            o += i + 1;
        }
        if o < head.len() {
            lines.push((o, &head[o..]));
        }
        let mut info = None;
        let mut content_type = None;
        for (n, (off, raw)) in lines.into_iter().enumerate() {
            let text = raw.strip_suffix(b"\n").unwrap_or(raw);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            let s = lossy(text);
            let abs = base + off;
            if s.is_empty() {
                continue;
            }
            if n == 0 {
                let [a, b, c] = split_start_line(text);
                let a_str = a.map(|(_, bytes)| lossy(bytes));
                let b_str = b.map(|(_, bytes)| lossy(bytes));
                let c_str = c.map(|(_, bytes)| lossy(bytes));
                let (a_off, a_len) = a.map_or((abs, 0), |(p, bytes)| (abs + p, bytes.len()));
                let (b_off, b_len) =
                    b.map_or((abs + text.len(), 0), |(p, bytes)| (abs + p, bytes.len()));
                let (c_off, c_len) =
                    c.map_or((abs + text.len(), 0), |(p, bytes)| (abs + p, bytes.len()));
                let mut f = Field::new(
                    if response {
                        "http.response"
                    } else {
                        "http.request"
                    },
                    format!("{s}\\r\\n"),
                    V::Bool(true),
                    abs,
                    raw.len(),
                );
                if response {
                    let code = b_str.as_deref().and_then(|s| s.parse::<u16>().ok());
                    f.push(str_field(
                        "http.response.version",
                        "Response Version",
                        a_str,
                        a_off,
                        a_len,
                    ));
                    f.push(Field::opt(
                        "http.response.code",
                        "Status Code",
                        code.map(V::U16),
                        b_off,
                        b_len,
                    ));
                    f.push(str_field(
                        "http.response.phrase",
                        "Response Phrase",
                        Some(c_str.unwrap_or_default()),
                        c_off,
                        c_len,
                    ));
                    if code.is_none() {
                        f = f.malformed();
                    }
                } else {
                    let valid_ver = c_str.as_deref().is_some_and(|v| v.starts_with("HTTP/"));
                    f.push(str_field(
                        "http.request.method",
                        "Request Method",
                        a_str,
                        a_off,
                        a_len,
                    ));
                    f.push(str_field(
                        "http.request.uri",
                        "Request URI",
                        b_str,
                        b_off,
                        b_len,
                    ));
                    f.push(str_field(
                        "http.request.version",
                        "Request Version",
                        c_str,
                        c_off,
                        c_len,
                    ));
                    if !valid_ver {
                        f = f.malformed();
                    }
                }
                l.push(f);
                info = Some(s);
                continue;
            }
            let mut f = Field::new(
                if response {
                    "http.response.line"
                } else {
                    "http.request.line"
                },
                format!("{s}\\r\\n"),
                V::Str(s.clone().into()),
                abs,
                raw.len(),
            );
            if let Some((k, v)) = s.split_once(':') {
                let v = v.trim();
                if let Some(name) = header_field(k.trim()) {
                    let child = if name == "http.content_length" {
                        Field::opt(
                            name,
                            k.trim(),
                            v.parse::<u64>().ok().map(V::U64),
                            abs,
                            raw.len(),
                        )
                    } else {
                        str_field(name, k.trim(), Some(v.to_owned()), abs, raw.len())
                    };
                    if name == "http.content_type" {
                        content_type = Some(v.to_owned());
                    }
                    f.push(child);
                }
            }
            l.push(f);
        }
        if let Some(e) = hdr_end
            && e < data.len()
        {
            let n = data.len() - e;
            l.push(bytes_field(
                "http.file_data",
                "File Data",
                data.get(e..),
                base + e,
                n,
            ));
        }
        let mut info = info.unwrap_or_default();
        if response && let Some(ct) = content_type {
            info = format!("{info}  ({ct})");
        }
        ctx.info = Some(info);
        DissectResult::last(l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_line_offsets_handle_multiple_spaces() {
        let req = b"GET   /demo  HTTP/1.1\r\nHost: example\r\n\r\n";
        let mut ctx = Ctx::default();
        let res = Http.dissect(&mut ctx, req, 100);
        let method = res.layer.find("http.request.method");
        let uri = res.layer.find("http.request.uri");
        let ver = res.layer.find("http.request.version");
        assert_eq!(method.map(|f| (f.offset, f.len)), Some((100, 3)));
        assert_eq!(uri.map(|f| (f.offset, f.len)), Some((106, 5)));
        assert_eq!(ver.map(|f| (f.offset, f.len)), Some((113, 8)));

        let resp = b"HTTP/1.1  404   Not Found\r\n\r\n";
        let mut ctx = Ctx::default();
        let res = Http.dissect(&mut ctx, resp, 50);
        let rver = res.layer.find("http.response.version");
        let code = res.layer.find("http.response.code");
        let phrase = res.layer.find("http.response.phrase");
        assert_eq!(rver.map(|f| (f.offset, f.len)), Some((50, 8)));
        assert_eq!(code.map(|f| (f.offset, f.len)), Some((60, 3)));
        assert_eq!(code.map(|f| &f.value), Some(&V::U16(404)));
        assert_eq!(phrase.map(|f| (f.offset, f.len)), Some((66, 9)));
        assert_eq!(phrase.map(|f| &f.value), Some(&V::Str("Not Found".into())));
    }
}
