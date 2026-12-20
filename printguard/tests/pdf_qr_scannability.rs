mod common;

use common::{ContentsMode, PageSpec, build_custom_pdf, decode_qr_from_stamped_pdf_page};
use printguard::config::{QrCorner, QrStampConfig};
use printguard::pdf::stamper::{StampError, StampRequest, stamp_pdf};

const TEST_URL: &str =
    "https://printguard.campus.local/verify/550e8400-e29b-41d4-a716-446655440000?sig=0123456789abcdef0123456789abcdef";

fn stamp_req(corner: QrCorner, caption: &str) -> StampRequest {
    let mut config = QrStampConfig::default();
    config.corner = corner;
    StampRequest {
        qr_payload: TEST_URL.to_string(),
        caption_text: caption.to_string(),
        config,
    }
}

#[test]
fn qr_scannable_across_all_four_corners() {
    let pdf = build_custom_pdf(&[PageSpec::default()], None, false, false);
    for corner in [
        QrCorner::BottomRight,
        QrCorner::BottomLeft,
        QrCorner::TopRight,
        QrCorner::TopLeft,
    ] {
        let out = stamp_pdf(&pdf, &stamp_req(corner, "PG:550e8400 2026-11-29 22:15"))
            .expect("stamp_pdf succeeds");
        assert_eq!(out.page_count, 1);
        let decoded = decode_qr_from_stamped_pdf_page(&out.stamped_pdf, 1);
        assert_eq!(decoded, TEST_URL, "corner={corner:?}");
    }
}

#[test]
fn qr_scannable_across_all_four_rotations_and_nonzero_cropbox() {
    for rot in [0i64, 90, 180, 270] {
        let spec = PageSpec {
            media_box: Some([0.0, 0.0, 700.0, 900.0]),
            crop_box: Some([36.0, 50.0, 648.0, 842.0]),
            rotate: Some(rot),
            contents_mode: ContentsMode::Normal(b"q 0.5 g 100 100 200 200 re f Q\n".to_vec()),
            own_resources: true,
        };
        let pdf = build_custom_pdf(&[spec], None, false, false);
        let out = stamp_pdf(
            &pdf,
            &stamp_req(QrCorner::BottomRight, "PG:550e8400 2026-11-29 22:15"),
        )
        .expect("stamp rotated non-zero CropBox PDF");
        let decoded = decode_qr_from_stamped_pdf_page(&out.stamped_pdf, 1);
        assert_eq!(decoded, TEST_URL, "failed for /Rotate {rot}");
    }
}

#[test]
fn qr_scannable_with_inherited_mediabox_and_shared_resources_multipage() {
    let p1 = PageSpec {
        media_box: None, // inherited from parent /Pages
        crop_box: None,
        rotate: Some(0),
        contents_mode: ContentsMode::Normal(b"BT /F1 12 Tf 72 700 Td (Page 1) Tj ET\n".to_vec()),
        own_resources: false,
    };
    let p2 = PageSpec {
        media_box: None,
        crop_box: Some([72.0, 100.0, 684.0, 892.0]),
        rotate: Some(90),
        contents_mode: ContentsMode::Normal(b"BT /F1 12 Tf 72 700 Td (Page 2) Tj ET\n".to_vec()),
        own_resources: false,
    };
    let pdf = build_custom_pdf(&[p1, p2], Some([0.0, 0.0, 684.0, 892.0]), true, false);
    let out = stamp_pdf(
        &pdf,
        &stamp_req(QrCorner::TopLeft, "PG:multi123 2026-11-29 22:15"),
    )
    .expect("stamp multipage inherited PDF");
    assert_eq!(out.page_count, 2);

    assert_eq!(decode_qr_from_stamped_pdf_page(&out.stamped_pdf, 1), TEST_URL);
    assert_eq!(decode_qr_from_stamped_pdf_page(&out.stamped_pdf, 2), TEST_URL);
}

#[test]
fn qr_scannable_with_unbalanced_client_ctm_and_injection_caption() {
    // Client leaves an unclosed scaling/flipping CTM on the graphics stack!
    let spec = PageSpec {
        contents_mode: ContentsMode::Normal(b"2 0 0 -2 100 500 cm 0 0 50 50 re f\n".to_vec()),
        ..PageSpec::default()
    };
    let pdf = build_custom_pdf(&[spec], None, false, false);
    let malicious_caption = "Bad(Title)\\\n\x00) Tj (INJECT";
    let out = stamp_pdf(&pdf, &stamp_req(QrCorner::BottomLeft, malicious_caption))
        .expect("stamp unbalanced CTM PDF");

    // Verify stream-array q/Q isolation: [q_stream, orig_stream, overlay_stream]
    let doc = lopdf::Document::load_mem(&out.stamped_pdf).expect("reload");
    let page_id = *doc.get_pages().get(&1).expect("page 1");
    let arr = doc
        .get_dictionary(page_id)
        .expect("page dict")
        .get(b"Contents")
        .expect("Contents")
        .as_array()
        .expect("Contents array");
    assert_eq!(arr.len(), 3, "existing stream must be wrapped as [q, orig, overlay]");
    let first_stream = doc
        .get_object(arr[0].as_reference().expect("q ref"))
        .expect("q stream")
        .as_stream()
        .expect("Stream");
    assert_eq!(first_stream.content, b"q\n");
    let overlay_stream = doc
        .get_object(arr[2].as_reference().expect("overlay ref"))
        .expect("overlay stream")
        .as_stream()
        .expect("Stream");
    let overlay_bytes = overlay_stream
        .decompressed_content()
        .unwrap_or_else(|_| overlay_stream.content.clone());
    assert!(
        overlay_bytes.starts_with(b"\nQ\n"),
        "overlay must close prior q before starting isolated overlay"
    );

    let decoded = decode_qr_from_stamped_pdf_page(&out.stamped_pdf, 1);
    assert_eq!(decoded, TEST_URL);
}

#[test]
fn handles_missing_null_and_empty_array_contents_cleanly() {
    let modes = [
        ContentsMode::Missing,
        ContentsMode::Null,
        ContentsMode::EmptyArray,
        ContentsMode::IndirectNull,
        ContentsMode::IndirectEmptyArray,
    ];
    for mode in modes {
        let spec = PageSpec {
            contents_mode: mode,
            ..PageSpec::default()
        };
        let pdf = build_custom_pdf(&[spec], None, false, false);
        let out = stamp_pdf(
            &pdf,
            &stamp_req(QrCorner::BottomRight, "PG:empty123 2026-11-29 22:15"),
        )
        .expect("stamp PDF with null/empty/missing /Contents");

        // Verify /Contents has only [overlay_id] (no unbalanced Q and no Null wrapped in array)
        let doc = lopdf::Document::load_mem(&out.stamped_pdf).expect("reload");
        let page_id = *doc.get_pages().get(&1).expect("page 1");
        let arr = doc
            .get_dictionary(page_id)
            .expect("page dict")
            .get(b"Contents")
            .expect("Contents")
            .as_array()
            .expect("Contents array");
        assert_eq!(arr.len(), 1, "must not prepend q_stream for empty/null contents");

        let decoded = decode_qr_from_stamped_pdf_page(&out.stamped_pdf, 1);
        assert_eq!(decoded, TEST_URL);
    }
}

#[test]
fn rejects_encrypted_pdf_cleanly() {
    let pdf = build_custom_pdf(&[PageSpec::default()], None, false, true);
    let err = stamp_pdf(
        &pdf,
        &stamp_req(QrCorner::BottomRight, "PG:enc12345 2026-11-29 22:15"),
    )
    .expect_err("encrypted PDF must return EncryptedPdf error");
    assert!(matches!(err, StampError::EncryptedPdf));
}
