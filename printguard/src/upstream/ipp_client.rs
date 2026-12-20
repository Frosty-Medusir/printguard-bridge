use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::PrintGuardError;
use crate::protocol::ipp::{
    IppAttribute, IppMessage, IppValue, decode_ipp_header, encode_ipp_message, ops, tags,
};
use crate::upstream::DeliveryRequest;

const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
struct ParsedIppUrl {
    host: String,
    port: u16,
    path: String,
    printer_uri: String,
}

fn parse_ipp_url(raw: &str) -> Result<ParsedIppUrl, String> {
    let (default_port, rest) = if let Some(r) = raw.strip_prefix("ipp://") {
        (631u16, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (80u16, r)
    } else {
        return Err(format!(
            "unsupported IPP URL scheme in '{raw}' (expected ipp:// or http://)"
        ));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/ipp/print"),
    };

    if authority.is_empty() {
        return Err(format!("missing host in URL '{raw}'"));
    }

    let (host, port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let close = bracket_rest
            .find(']')
            .ok_or_else(|| format!("unclosed IPv6 bracket in '{raw}'"))?;
        let h = bracket_rest[..close].to_string();
        let after = &bracket_rest[close + 1..];
        let p = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{port_str}' in '{raw}'"))?
        } else {
            default_port
        };
        (h, p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{port_str}' in '{raw}'"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    let printer_uri = if raw.starts_with("ipp://") {
        raw.to_string()
    } else {
        format!("ipp://{host}:{port}{path}")
    };

    Ok(ParsedIppUrl {
        host,
        port,
        path: path.to_string(),
        printer_uri,
    })
}

pub async fn send_ipp_print_job(
    printer_name: &str,
    url: &str,
    timeout_secs: u64,
    req: &DeliveryRequest<'_>,
) -> Result<(), PrintGuardError> {
    let parsed = parse_ipp_url(url).map_err(|reason| PrintGuardError::UpstreamDelivery {
        printer: printer_name.to_string(),
        reason,
    })?;

    let mut ipp_req = IppMessage::request(1, 1, ops::PRINT_JOB, 1);
    ipp_req.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, parsed.printer_uri),
    ));
    ipp_req.groups[0].push(IppAttribute::single(
        "requesting-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, req.user_name),
    ));
    ipp_req.groups[0].push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, req.doc_title),
    ));
    let mime = if req.file_ext.eq_ignore_ascii_case("pdf") {
        "application/pdf"
    } else {
        "application/octet-stream"
    };
    ipp_req.groups[0].push(IppAttribute::single(
        "document-format",
        IppValue::string(tags::MIME_MEDIA_TYPE, mime),
    ));

    let ipp_body = encode_ipp_message(&ipp_req, req.payload);
    let host_header = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let http_head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        parsed.path,
        host_header,
        ipp_body.len()
    );

    let timeout = Duration::from_secs(timeout_secs.max(1));
    let connect_target = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let raw_response = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(&connect_target).await?;
        stream.write_all(http_head.as_bytes()).await?;
        stream.write_all(&ipp_body).await?;
        stream.flush().await?;

        let mut resp = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if resp.len() + n > MAX_HTTP_RESPONSE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "upstream IPP response exceeded 1 MiB limit",
                ));
            }
            resp.extend_from_slice(&buf[..n]);
        }
        Ok::<Vec<u8>, std::io::Error>(resp)
    })
    .await
    .map_err(|_| PrintGuardError::UpstreamDelivery {
        printer: printer_name.to_string(),
        reason: format!("IPP request timed out to {connect_target}"),
    })?
    .map_err(|e| PrintGuardError::UpstreamDelivery {
        printer: printer_name.to_string(),
        reason: format!("IPP I/O error with {connect_target}: {e}"),
    })?;

    let (status_code, is_chunked, raw_body) =
        parse_http_response(&raw_response).map_err(|reason| PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason,
        })?;

    if status_code != 200 {
        return Err(PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason: format!("upstream IPP returned HTTP {status_code}"),
        });
    }

    // Per Builder Note #2: decode HTTP/1.1 Transfer-Encoding: chunked before decoding IPP frame
    let decoded_body = if is_chunked {
        decode_chunked_body(raw_body).map_err(|reason| PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason,
        })?
    } else {
        raw_body.to_vec()
    };

    let ipp_resp = decode_ipp_header(&decoded_body).map_err(|e| {
        PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason: format!("invalid upstream IPP response frame: {e}"),
        }
    })?;

    if ipp_resp.code > 0x00FF {
        let msg = ipp_resp
            .operation_attr_str("status-message")
            .unwrap_or("upstream printer rejected job");
        return Err(PrintGuardError::UpstreamDelivery {
            printer: printer_name.to_string(),
            reason: format!("upstream IPP error 0x{:04x}: {msg}", ipp_resp.code),
        });
    }

    Ok(())
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, bool, &[u8]), String> {
    let (head_bytes, body) = if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        return Err("malformed HTTP response: missing header terminator".to_string());
    };

    let head_str = String::from_utf8_lossy(head_bytes);
    let mut lines = head_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response status line".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line: '{status_line}'"))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    Ok((status_code, is_chunked, body))
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` message body safely with bounds checks.
pub fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());

    loop {
        let line_end = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked encoding: missing chunk-size CRLF".to_string())?;
        let size_line = std::str::from_utf8(&input[..line_end])
            .map_err(|_| "malformed chunked encoding: non-UTF8 chunk size".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("malformed chunked encoding: invalid hex size '{hex_part}'"))?;

        input = &input[line_end + 2..];
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_RESPONSE_BYTES {
            return Err("chunked body exceeds max response size".to_string());
        }
        if input.len() < chunk_size + 2 {
            return Err("malformed chunked encoding: truncated chunk payload".to_string());
        }
        out.extend_from_slice(&input[..chunk_size]);
        if &input[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err("malformed chunked encoding: missing chunk-data CRLF".to_string());
        }
        input = &input[chunk_size + 2..];
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_http_chunked_ipp_response() {
        let ipp_msg = IppMessage::response(1, 1, crate::protocol::ipp::status::SUCCESSFUL_OK, 5);
        let wire = encode_ipp_message(&ipp_msg, &[]);
        let split = wire.len() / 2;

        let mut chunked = Vec::new();
        chunked.extend_from_slice(format!("{:x};ext=1\r\n", split).as_bytes());
        chunked.extend_from_slice(&wire[..split]);
        chunked.extend_from_slice(b"\r\n");
        chunked.extend_from_slice(format!("{:x}\r\n", wire.len() - split).as_bytes());
        chunked.extend_from_slice(&wire[split..]);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut raw_http = b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nTransfer-Encoding: Chunked\r\n\r\n".to_vec();
        raw_http.extend_from_slice(&chunked);

        let (code, is_chunked, body) = parse_http_response(&raw_http).expect("parse http");
        assert_eq!(code, 200);
        assert!(is_chunked);
        let decoded = decode_chunked_body(body).expect("decode chunks");
        assert_eq!(decoded, wire);
        let parsed = decode_ipp_header(&decoded).expect("parse ipp");
        assert_eq!(parsed.request_id, 5);
    }
}
