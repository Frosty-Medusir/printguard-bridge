use crate::protocol::pjl::{PjlEnvelope, find_subslice, parse_pjl_envelope};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocFormat {
    Pdf,
    PjlPdf,
    PostScript,
    Pcl,
    PjlOther(String),
    PlainText,
    Unknown,
}

impl DocFormat {
    pub fn as_str(&self) -> String {
        match self {
            Self::Pdf => "pdf".to_string(),
            Self::PjlPdf => "pjl+pdf".to_string(),
            Self::PostScript => "postscript".to_string(),
            Self::Pcl => "pcl".to_string(),
            Self::PjlOther(lang) => format!("pjl+{}", lang.to_ascii_lowercase()),
            Self::PlainText => "plaintext".to_string(),
            Self::Unknown => "unknown".to_string(),
        }
    }

    pub fn is_pdf(&self) -> bool {
        matches!(self, Self::Pdf | Self::PjlPdf)
    }

    pub fn file_extension(&self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::PjlPdf => "prn",
            Self::PostScript => "ps",
            Self::Pcl => "pcl",
            Self::PlainText => "txt",
            _ => "bin",
        }
    }
}

pub struct SniffResult<'a> {
    pub format: DocFormat,
    pub pjl: Option<PjlEnvelope<'a>>,
    /// Slice starting cleanly at `%PDF-` when format is Pdf or PjlPdf.
    pub pdf_slice: Option<&'a [u8]>,
    /// Any leading whitespace/padding before raw `%PDF-`.
    pub raw_prefix: &'a [u8],
}

pub fn sniff_document(data: &[u8]) -> SniffResult<'_> {
    // 1. Check for HP PJL envelope first
    if let Some(pjl) = parse_pjl_envelope(data) {
        if pjl.inner_payload.starts_with(b"%PDF-") {
            let pdf_slice = pjl.inner_payload;
            return SniffResult {
                format: DocFormat::PjlPdf,
                pjl: Some(pjl),
                pdf_slice: Some(pdf_slice),
                raw_prefix: &[],
            };
        }
        let lang = pjl
            .metadata
            .enter_language
            .clone()
            .unwrap_or_else(|| "raw".to_string());
        let format = if lang.eq_ignore_ascii_case("POSTSCRIPT") {
            DocFormat::PostScript
        } else if lang.to_ascii_uppercase().starts_with("PCL") {
            DocFormat::Pcl
        } else {
            DocFormat::PjlOther(lang)
        };
        return SniffResult {
            format,
            pjl: Some(pjl),
            pdf_slice: None,
            raw_prefix: &[],
        };
    }

    // 2. Check for raw PDF (allowing up to 1024 bytes of leading whitespace/junk per PDF spec)
    let probe_end = data.len().min(1024);
    if let Some(idx) = find_subslice(&data[..probe_end], b"%PDF-")
        && data[..idx]
            .iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0xEF | 0xBB | 0xBF))
    {
        return SniffResult {
            format: DocFormat::Pdf,
            pjl: None,
            pdf_slice: Some(&data[idx..]),
            raw_prefix: &data[..idx],
        };
    }

    // 3. PostScript magic `%!PS`
    if data.starts_with(b"%!PS") || data.starts_with(b"\x04%!PS") {
        return SniffResult {
            format: DocFormat::PostScript,
            pjl: None,
            pdf_slice: None,
            raw_prefix: &[],
        };
    }

    // 4. HP PCL escape sequences (ESC E reset or ESC followed by PCL commands)
    if data.starts_with(b"\x1bE") || data.starts_with(b"\x1b&") || data.starts_with(b"\x1b*") {
        return SniffResult {
            format: DocFormat::Pcl,
            pjl: None,
            pdf_slice: None,
            raw_prefix: &[],
        };
    }

    // 5. Heuristic plain text check on first 512 bytes
    let sample = &data[..data.len().min(512)];
    if !sample.is_empty()
        && sample
            .iter()
            .all(|&b| b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7E).contains(&b))
    {
        return SniffResult {
            format: DocFormat::PlainText,
            pjl: None,
            pdf_slice: None,
            raw_prefix: &[],
        };
    }

    SniffResult {
        format: DocFormat::Unknown,
        pjl: None,
        pdf_slice: None,
        raw_prefix: &[],
    }
}
