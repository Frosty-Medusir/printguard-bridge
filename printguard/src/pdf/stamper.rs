use std::fmt::Write as _;

use lopdf::{Dictionary, Document, Object, ObjectId, Stream};
use qrcode::{Color, EcLevel, QrCode};

use crate::config::{QrEcLevel, QrStampConfig};
use crate::pdf::geometry::{VisualTransform, resolve_page_geometry, walk_page_ancestors};

#[derive(Debug, thiserror::Error)]
pub enum StampError {
    #[error("failed to parse PDF: {0}")]
    ParseFailed(String),
    #[error("PDF is encrypted and cannot be stamped without password")]
    EncryptedPdf,
    #[error("PDF contains zero pages")]
    EmptyDocument,
    #[error("QR code generation failed: {0}")]
    QrEncodeFailed(String),
    #[error("failed to serialize stamped PDF: {0}")]
    SaveFailed(String),
}

#[derive(Debug, Clone)]
pub struct StampRequest {
    pub qr_payload: String,
    pub caption_text: String,
    pub config: QrStampConfig,
}

#[derive(Debug, Clone)]
pub struct StampOutput {
    pub stamped_pdf: Vec<u8>,
    pub page_count: u32,
}

pub fn stamp_pdf(pdf_bytes: &[u8], req: &StampRequest) -> Result<StampOutput, StampError> {
    let mut doc =
        Document::load_mem(pdf_bytes).map_err(|e| StampError::ParseFailed(e.to_string()))?;

    if doc.is_encrypted() {
        return Err(StampError::EncryptedPdf);
    }

    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err(StampError::EmptyDocument);
    }

    let ec = match req.config.ec_level {
        QrEcLevel::L => EcLevel::L,
        QrEcLevel::M => EcLevel::M,
        QrEcLevel::Q => EcLevel::Q,
        QrEcLevel::H => EcLevel::H,
    };
    let qr = QrCode::with_error_correction_level(req.qr_payload.as_bytes(), ec)
        .map_err(|e| StampError::QrEncodeFailed(e.to_string()))?;
    let qr_dim = qr.width();
    let qr_colors = qr.to_colors();

    // Shared 2-byte `q\n` prefix stream and single standard Type1 Helvetica font object
    let q_stream_id = doc.add_object(Stream::new(Dictionary::new(), b"q\n".to_vec()));
    let helvetica_font_id = if req.config.include_caption {
        let mut font_dict = Dictionary::new();
        font_dict.set("Type", Object::Name(b"Font".to_vec()));
        font_dict.set("Subtype", Object::Name(b"Type1".to_vec()));
        font_dict.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
        font_dict.set("Encoding", Object::Name(b"WinAnsiEncoding".to_vec()));
        Some(doc.add_object(Object::Dictionary(font_dict)))
    } else {
        None
    };

    let page_ids: Vec<ObjectId> = pages.values().copied().collect();
    for page_id in &page_ids {
        let (page_box, rotate) = resolve_page_geometry(&doc, *page_id);
        let xf = VisualTransform::from_box_and_rotate(page_box, rotate);

        let font_key = if let Some(fid) = helvetica_font_id {
            Some(localize_resources_with_font(&mut doc, *page_id, fid)?)
        } else {
            None
        };

        let has_existing_contents = page_has_contents(&doc, *page_id);
        let overlay_bytes = build_overlay_stream(
            &xf,
            qr_dim,
            &qr_colors,
            &req.config,
            font_key.as_deref(),
            &req.caption_text,
            has_existing_contents,
        );

        let mut overlay_stream = Stream::new(Dictionary::new(), overlay_bytes);
        let _ = overlay_stream.compress();
        let overlay_id = doc.add_object(overlay_stream);

        wrap_page_contents(&mut doc, *page_id, q_stream_id, overlay_id)?;
    }

    let mut out = Vec::with_capacity(pdf_bytes.len() + page_ids.len() * 2048);
    doc.save_to(&mut out)
        .map_err(|e| StampError::SaveFailed(e.to_string()))?;

    Ok(StampOutput {
        stamped_pdf: out,
        page_count: page_ids.len() as u32,
    })
}

fn build_overlay_stream(
    xf: &VisualTransform,
    qr_dim: usize,
    qr_colors: &[Color],
    cfg: &QrStampConfig,
    font_key: Option<&str>,
    caption_text: &str,
    close_prior_q: bool,
) -> Vec<u8> {
    const QUIET_MODULES: usize = 4;
    let total_modules = qr_dim + QUIET_MODULES * 2;
    let caption_h: f32 = if font_key.is_some() { 8.5 } else { 0.0 };

    // Ensure badge fits even on tiny custom media (e.g. receipt/label PDFs)
    let max_qr_side = (xf.visual_width.min(xf.visual_height - caption_h) - 4.0).max(20.0);
    let qr_total_pt = cfg.size_pt.min(max_qr_side);
    let cell = qr_total_pt / (total_modules as f32);

    let badge_w = qr_total_pt;
    let badge_h = qr_total_pt + caption_h;
    let (u0, v0) = xf.place_badge(cfg.corner, badge_w, badge_h, cfg.margin_pt);

    let mut s = String::with_capacity(qr_dim * qr_dim * 16 + 256);
    if close_prior_q {
        s.push_str("\nQ\n");
    }
    let [a, b, c, d, e, f] = xf.cm;
    // Isolate overlay state + transform visual (u,v) -> PDF user space
    let _ = writeln!(s, "q");
    let _ = writeln!(s, "{a:.4} {b:.4} {c:.4} {d:.4} {e:.4} {f:.4} cm");

    // 1. Opaque white background covering full QR + 4-module quiet zone + caption strip
    let _ = writeln!(s, "1 g");
    let _ = writeln!(s, "{u0:.4} {v0:.4} {badge_w:.4} {badge_h:.4} re f");

    // 2. Crisp pure-black vector rectangles for all Dark QR modules
    let _ = writeln!(s, "0 g");
    let qr_origin_u = u0 + (QUIET_MODULES as f32) * cell;
    let qr_origin_v = v0 + caption_h + (QUIET_MODULES as f32) * cell;
    for row in 0..qr_dim {
        for col in 0..qr_dim {
            if qr_colors[row * qr_dim + col] == Color::Dark {
                let mx = qr_origin_u + (col as f32) * cell;
                // Flip Y: QR row 0 is top; PDF +v points upward
                let my = qr_origin_v + ((qr_dim - 1 - row) as f32) * cell;
                let _ = writeln!(s, "{mx:.4} {my:.4} {cell:.4} {cell:.4} re");
            }
        }
    }
    let _ = writeln!(s, "f");

    // 3. Optional compact Helvetica caption strictly clamped to fit inside (badge_w - 4.0)
    if let Some(fkey) = font_key {
        let (caption_fitted, font_size) = fit_caption_to_width(caption_text, badge_w - 4.0);
        let escaped = escape_pdf_literal_string(&caption_fitted, caption_fitted.chars().count());
        let text_u = u0 + 2.0;
        let text_v = v0 + 2.0;
        let _ = writeln!(
            s,
            "BT /{fkey} {font_size:.2} Tf {text_u:.4} {text_v:.4} Td ({escaped}) Tj ET"
        );
    }

    let _ = writeln!(s, "Q");
    s.into_bytes()
}

/// Scales and/or truncates the caption so `estimated_text_width <= max_width_pt`
/// using conservative Helvetica average glyph advance (0.60 * font_size per char).
pub fn fit_caption_to_width(caption_text: &str, max_width_pt: f32) -> (String, f32) {
    const CHAR_WIDTH_FACTOR: f32 = 0.60;
    const MAX_FONT_PT: f32 = 4.5;
    const MIN_FONT_PT: f32 = 2.5;
    const MAX_BASE_CHARS: usize = 28;

    let avail_w = max_width_pt.max(6.0);
    let mut candidate: String = caption_text.chars().take(MAX_BASE_CHARS).collect();
    let count = candidate.chars().count().max(1) as f32;
    let mut font_size = (avail_w / (count * CHAR_WIDTH_FACTOR)).clamp(MIN_FONT_PT, MAX_FONT_PT);

    if count * font_size * CHAR_WIDTH_FACTOR > avail_w {
        let max_fit = ((avail_w / (font_size * CHAR_WIDTH_FACTOR)).floor() as usize).max(1);
        candidate = candidate.chars().take(max_fit).collect();
        let new_count = candidate.chars().count().max(1) as f32;
        font_size = (avail_w / (new_count * CHAR_WIDTH_FACTOR)).min(font_size);
    }

    (candidate, font_size)
}

/// Escapes PDF literal string special characters and strips control/non-ASCII bytes
/// to prevent PDF content-stream injection from untrusted job titles or usernames.
pub fn escape_pdf_literal_string(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars + 8);
    for ch in input.chars().take(max_chars) {
        match ch {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

/// Resolves inherited or shared /Resources and /Font dictionaries, deep-clones them
/// into page-private objects, inserts a collision-free font key, and returns that key.
fn localize_resources_with_font(
    doc: &mut Document,
    page_id: ObjectId,
    font_id: ObjectId,
) -> Result<String, StampError> {
    let inherited_res: Dictionary = walk_page_ancestors(doc, page_id, |dict| {
        let obj = dict.get(b"Resources").ok()?;
        match obj {
            Object::Dictionary(d) => Some(d.clone()),
            Object::Reference(id) => doc.get_dictionary(*id).ok().cloned(),
            _ => None,
        }
    })
    .unwrap_or_default();

    let mut res_dict = inherited_res;
    let mut font_dict: Dictionary = match res_dict.get(b"Font").ok() {
        Some(Object::Dictionary(d)) => d.clone(),
        Some(Object::Reference(id)) => doc.get_dictionary(*id).ok().cloned().unwrap_or_default(),
        _ => Dictionary::new(),
    };

    let mut chosen = String::from("PGF1");
    for idx in 1..=999 {
        let candidate = format!("PGF{idx}");
        if !font_dict.has(candidate.as_bytes()) {
            chosen = candidate;
            break;
        }
    }

    font_dict.set(chosen.as_bytes().to_vec(), Object::Reference(font_id));
    res_dict.set("Font", Object::Dictionary(font_dict));

    let new_res_id = doc.add_object(Object::Dictionary(res_dict));
    let page_dict = doc
        .get_dictionary_mut(page_id)
        .map_err(|e| StampError::ParseFailed(e.to_string()))?;
    page_dict.set("Resources", Object::Reference(new_res_id));
    Ok(chosen)
}

/// Returns true only when `/Contents` holds at least one non-null, non-empty content stream.
/// Treats missing `/Contents`, `Object::Null`, empty `Object::Array([])`, and indirect
/// references to `Null` or empty array as having no prior contents (`close_prior_q = false`).
fn page_has_contents(doc: &Document, page_id: ObjectId) -> bool {
    let Ok(dict) = doc.get_dictionary(page_id) else {
        return false;
    };
    let Ok(contents) = dict.get(b"Contents") else {
        return false;
    };
    match contents {
        Object::Null => false,
        Object::Array(arr) => !arr.is_empty(),
        Object::Reference(ref_id) => match doc.get_object(*ref_id) {
            Ok(Object::Null) => false,
            Ok(Object::Array(arr)) => !arr.is_empty(),
            Ok(_) => true,
            Err(_) => false,
        },
        _ => true,
    }
}

fn wrap_page_contents(
    doc: &mut Document,
    page_id: ObjectId,
    q_stream_id: ObjectId,
    overlay_id: ObjectId,
) -> Result<(), StampError> {
    let existing = doc
        .get_dictionary(page_id)
        .map_err(|e| StampError::ParseFailed(e.to_string()))?
        .get(b"Contents")
        .ok()
        .cloned();

    let new_contents = match existing {
        None | Some(Object::Null) => Object::Array(vec![Object::Reference(overlay_id)]),
        Some(Object::Array(arr)) if arr.is_empty() => {
            Object::Array(vec![Object::Reference(overlay_id)])
        }
        Some(Object::Array(mut arr)) => {
            arr.insert(0, Object::Reference(q_stream_id));
            arr.push(Object::Reference(overlay_id));
            Object::Array(arr)
        }
        Some(Object::Reference(ref_id)) => match doc.get_object(ref_id) {
            Ok(Object::Null) | Err(_) => Object::Array(vec![Object::Reference(overlay_id)]),
            Ok(Object::Array(items)) if items.is_empty() => {
                Object::Array(vec![Object::Reference(overlay_id)])
            }
            Ok(Object::Array(items)) => {
                let mut cloned = Vec::with_capacity(items.len() + 2);
                cloned.push(Object::Reference(q_stream_id));
                cloned.extend(items.iter().cloned());
                cloned.push(Object::Reference(overlay_id));
                Object::Array(cloned)
            }
            Ok(_) => Object::Array(vec![
                Object::Reference(q_stream_id),
                Object::Reference(ref_id),
                Object::Reference(overlay_id),
            ]),
        },
        Some(other) => Object::Array(vec![
            Object::Reference(q_stream_id),
            other,
            Object::Reference(overlay_id),
        ]),
    };

    let page_dict = doc
        .get_dictionary_mut(page_id)
        .map_err(|e| StampError::ParseFailed(e.to_string()))?;
    page_dict.set("Contents", new_contents);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caption_never_overflows_badge_width() {
        let long_caption = "PG:12345678 2026-11-29 22:15 EXTRA";
        for badge_w in [72.0_f32, 54.0, 36.0, 24.0] {
            let (fitted, font_size) = fit_caption_to_width(long_caption, badge_w - 4.0);
            let est_width = (fitted.chars().count() as f32) * font_size * 0.60;
            assert!(
                est_width <= (badge_w - 4.0) + 1e-3,
                "badge_w={badge_w} est_width={est_width} fitted={fitted} font_size={font_size}"
            );
        }
    }

    #[test]
    fn escapes_pdf_literal_string_injection() {
        let escaped = escape_pdf_literal_string("Bad(Title)\\\n\x00OK)", 50);
        assert_eq!(escaped, "Bad\\(Title\\)\\\\??OK\\)");
    }
}
