pub const UEL: &[u8] = b"\x1b%-12345X";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PjlMetadata {
    pub username: Option<String>,
    pub job_name: Option<String>,
    pub enter_language: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PjlEnvelope<'a> {
    /// Leading bytes up to the start of the inner document payload (includes opening UEL,
    /// all @PJL header lines, and any leading padding bytes before %PDF-).
    pub header_bytes: &'a [u8],
    /// Inner document bytes (starts cleanly at `%PDF-` if PDF was found).
    pub inner_payload: &'a [u8],
    /// Trailing bytes starting from trailing UEL (e.g. `\x1b%-12345X@PJL EOJ...\x1b%-12345X`),
    /// or empty `&[]` if trailing UEL was omitted by the client.
    pub trailer_bytes: &'a [u8],
    pub metadata: PjlMetadata,
}

/// Parses a PJL envelope if the stream begins with UEL (allowing up to 16 leading whitespace/NUL bytes).
/// Returns `None` if no PJL envelope is present.
pub fn parse_pjl_envelope(data: &[u8]) -> Option<PjlEnvelope<'_>> {
    let start_idx = data
        .iter()
        .take(16)
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00))?;
    if !data[start_idx..].starts_with(UEL) {
        return None;
    }

    let mut cursor = start_idx + UEL.len();
    let mut metadata = PjlMetadata::default();

    // Scan consecutive @PJL lines (supporting both \r\n and \n, lossy UTF-8 safe)
    while cursor < data.len() {
        if data[cursor] == b'\r' || data[cursor] == b'\n' {
            cursor += 1;
            continue;
        }
        if data.len() - cursor < 4 || !data[cursor..cursor + 4].eq_ignore_ascii_case(b"@PJL") {
            break;
        }
        let line_end = data[cursor..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| cursor + rel + 1)
            .unwrap_or(data.len());

        let raw_line = &data[cursor..line_end];
        let line_lossy = String::from_utf8_lossy(raw_line);
        let trimmed = line_lossy.trim_end_matches(['\r', '\n']).trim();
        let is_enter_language = parse_pjl_directive(trimmed, &mut metadata);
        cursor = line_end;

        if is_enter_language {
            break;
        }
    }

    // Optional whitespace/binary padding before `%PDF-` (up to 1024 bytes)
    let mut payload_start = cursor;
    let probe_end = (cursor + 1024).min(data.len());
    if let Some(rel_pdf) = find_subslice(&data[cursor..probe_end], b"%PDF-") {
        let prefix = &data[cursor..cursor + rel_pdf];
        if prefix
            .iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x04))
        {
            payload_start = cursor + rel_pdf;
        }
    }

    // Locate trailing UEL cleanly (for PDFs, only search AFTER the last `%%EOF` if present)
    let trailer_search_from = if data[payload_start..].starts_with(b"%PDF-") {
        rfind_subslice(&data[payload_start..], b"%%EOF")
            .map(|rel| payload_start + rel + 5)
            .unwrap_or(payload_start)
    } else {
        payload_start
    };

    let (payload_end, trailer_bytes) =
        if let Some(rel_uel) = find_subslice(&data[trailer_search_from..], UEL) {
            let cut = trailer_search_from + rel_uel;
            (cut, &data[cut..])
        } else {
            (data.len(), &data[data.len()..])
        };

    Some(PjlEnvelope {
        header_bytes: &data[..payload_start],
        inner_payload: &data[payload_start..payload_end],
        trailer_bytes,
        metadata,
    })
}

pub fn rewrap_pjl(header_bytes: &[u8], new_payload: &[u8], trailer_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_bytes.len() + new_payload.len() + trailer_bytes.len());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(new_payload);
    out.extend_from_slice(trailer_bytes);
    out
}

/// Parses one `@PJL ...` directive line; returns true if this line was `@PJL ENTER LANGUAGE=...`.
fn parse_pjl_directive(line: &str, meta: &mut PjlMetadata) -> bool {
    let rest = line.get(4..).unwrap_or("").trim_start();
    let Some((cmd, body)) = split_first_ascii_token(rest) else {
        return false;
    };

    if cmd.eq_ignore_ascii_case("SET") {
        if let Some(val) = extract_kv(body, "USERNAME") {
            meta.username = Some(val);
        }
        false
    } else if cmd.eq_ignore_ascii_case("JOB") {
        if let Some(val) = extract_kv(body, "NAME") {
            meta.job_name = Some(val);
        }
        false
    } else if cmd.eq_ignore_ascii_case("ENTER") {
        if let Some(val) = extract_kv(body, "LANGUAGE") {
            meta.enter_language = Some(val.to_ascii_uppercase());
            return true;
        }
        false
    } else {
        false
    }
}

/// Splits the first ASCII-whitespace-delimited command token (accepts spaces and tabs).
fn split_first_ascii_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => Some((&s[..idx], s[idx..].trim_start())),
        None => Some((s, "")),
    }
}

/// Extracts `KEY = "quoted value"` or `KEY=unquoted` (case-insensitive key) with strict
/// non-alphanumeric word-boundary enforcement before `key`, returning `None` for empty `""`.
fn extract_kv(body: &str, key: &str) -> Option<String> {
    let upper = body.to_ascii_uppercase();
    let key_upper = key.to_ascii_uppercase();
    let bytes = body.as_bytes();
    let mut search_from = 0usize;

    while search_from < upper.len() {
        let rel = upper[search_from..].find(&key_upper)?;
        let idx = search_from + rel;
        let boundary_ok = idx == 0
            || (!bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_');

        let after_key_pos = idx + key_upper.len();
        if boundary_ok && after_key_pos <= body.len() {
            let after_key = body[after_key_pos..].trim_start();
            if let Some(after_eq) = after_key.strip_prefix('=') {
                let after_eq = after_eq.trim_start();
                if let Some(quoted) = after_eq.strip_prefix('"') {
                    let end = quoted.find('"')?;
                    let val = quoted[..end].trim();
                    return if val.is_empty() {
                        None
                    } else {
                        Some(quoted[..end].to_string())
                    };
                } else {
                    let val = after_eq.split_whitespace().next()?;
                    return if val.is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
            }
        }
        search_from = idx + 1;
    }

    None
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_and_lf_pjl_with_padding_and_trailing_eoj() {
        let mut raw = Vec::new();
        raw.extend_from_slice(UEL);
        raw.extend_from_slice(b"@PJL\tSET\tMYUSERNAME=\"decoy\" USERNAME = \"Jane Doe\"\r\n");
        raw.extend_from_slice(b"@pjl\tjob name=\"Quarterly Report\"\n");
        raw.extend_from_slice(b"@PJL ENTER\tLANGUAGE = PDF\r\n");
        raw.extend_from_slice(b"  \0\x04\r\n");
        let pdf = b"%PDF-1.4\nbody\n%%EOF\n";
        raw.extend_from_slice(pdf);
        let trailer = b"\x1b%-12345X@PJL EOJ NAME=\"Quarterly Report\"\r\n\x1b%-12345X";
        raw.extend_from_slice(trailer);

        let env = parse_pjl_envelope(&raw).expect("PJL envelope expected");
        assert_eq!(env.metadata.username.as_deref(), Some("Jane Doe"));
        assert_eq!(env.metadata.job_name.as_deref(), Some("Quarterly Report"));
        assert_eq!(env.metadata.enter_language.as_deref(), Some("PDF"));
        assert_eq!(env.inner_payload, pdf);
        assert_eq!(env.trailer_bytes, trailer);

        let stamped = b"%PDF-1.4\nstamped\n%%EOF\n";
        let rewrapped = rewrap_pjl(env.header_bytes, stamped, env.trailer_bytes);
        let env2 = parse_pjl_envelope(&rewrapped).expect("rewrapped PJL");
        assert_eq!(env2.inner_payload, stamped);
        assert_eq!(env2.trailer_bytes, trailer);
    }

    #[test]
    fn handles_missing_trailing_uel_and_empty_quoted_strings_and_non_utf8() {
        let mut raw = Vec::new();
        raw.extend_from_slice(UEL);
        raw.extend_from_slice(b"@PJL COMMENT \xff\xfe binary driver garbage\n");
        raw.extend_from_slice(b"@PJL SET USERNAME=\"\"\n");
        raw.extend_from_slice(b"@PJL JOB NAME=\"\"\n");
        raw.extend_from_slice(b"@PJL ENTER LANGUAGE=PDF\n");
        raw.extend_from_slice(b"%PDF-1.7\nhello\n%%EOF");

        let env = parse_pjl_envelope(&raw).expect("PJL envelope");
        assert_eq!(env.metadata.username, None);
        assert_eq!(env.metadata.job_name, None);
        assert_eq!(env.metadata.enter_language.as_deref(), Some("PDF"));
        assert_eq!(env.inner_payload, b"%PDF-1.7\nhello\n%%EOF");
        assert!(env.trailer_bytes.is_empty());
    }
}
