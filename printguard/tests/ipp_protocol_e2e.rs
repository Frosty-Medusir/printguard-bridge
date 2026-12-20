mod common;

use common::{
    build_simple_pdf, decode_qr_from_stamped_pdf_page, make_test_config, send_http_request,
    spawn_test_server,
};
use printguard::config::UpstreamPrinterConfig;
use printguard::protocol::ipp::{
    IppAttribute, IppMessage, IppValue, decode_ipp_header, encode_ipp_message, ops, status, tags,
};
use tempfile::TempDir;

async fn post_ipp(
    addr: std::net::SocketAddr,
    queue: &str,
    msg: &IppMessage,
    payload: &[u8],
    chunked: bool,
) -> IppMessage {
    let wire = encode_ipp_message(msg, payload);
    let resp = send_http_request(
        addr,
        "POST",
        &format!("/ipp/print/{queue}"),
        &[("Content-Type", "application/ipp")],
        &wire,
        chunked,
    )
    .await;
    assert_eq!(resp.status, 200, "IPP responses use HTTP 200");
    decode_ipp_header(&resp.body).expect("valid IPP response")
}

#[tokio::test]
async fn full_ipp_operations_and_qr_verify_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let sink_dir = tmp.path().join("sink_main");
    let cfg = make_test_config(tmp.path());
    let server = spawn_test_server(cfg).await;
    let printer_uri = format!("ipp://127.0.0.1:{}/ipp/print/main", server.addr.port());

    // 1. Get-Printer-Attributes
    let mut gpa = IppMessage::request(2, 0, ops::GET_PRINTER_ATTRIBUTES, 101);
    gpa.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    let gpa_resp = post_ipp(server.addr, "main", &gpa, &[], false).await;
    assert_eq!(gpa_resp.code, status::SUCCESSFUL_OK);
    for required in [
        "printer-uri-supported",
        "uri-security-supported",
        "uri-authentication-supported",
        "printer-name",
        "printer-make-and-model",
        "printer-state",
        "printer-state-reasons",
        "printer-is-accepting-jobs",
        "queued-job-count",
        "ipp-versions-supported",
        "operations-supported",
        "charset-configured",
        "charset-supported",
        "natural-language-configured",
        "generated-natural-language-supported",
        "document-format-default",
        "document-format-supported",
        "compression-supported",
        "pdl-override-supported",
        "color-supported",
        "sides-default",
        "sides-supported",
        "media-default",
        "media-supported",
        "copies-default",
        "copies-supported",
        "printer-up-time",
        "printer-uuid",
    ] {
        assert!(
            gpa_resp.printer_attr(required).is_some(),
            "missing mandatory IPP attribute: {required}"
        );
    }

    // 2. Validate-Job
    let mut val = IppMessage::request(2, 0, ops::VALIDATE_JOB, 102);
    val.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    val.groups[0].push(IppAttribute::single(
        "document-format",
        IppValue::string(tags::MIME_MEDIA_TYPE, "application/pdf"),
    ));
    let val_resp = post_ipp(server.addr, "main", &val, &[], false).await;
    assert_eq!(val_resp.code, status::SUCCESSFUL_OK);

    // 3. Print-Job with Transfer-Encoding: chunked
    let pdf = build_simple_pdf();
    let mut pj = IppMessage::request(2, 0, ops::PRINT_JOB, 103);
    pj.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    pj.groups[0].push(IppAttribute::single(
        "requesting-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "alice"),
    ));
    pj.groups[0].push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "Budget2026.pdf"),
    ));
    pj.groups[0].push(IppAttribute::single(
        "document-format",
        IppValue::string(tags::MIME_MEDIA_TYPE, "application/pdf"),
    ));
    let pj_resp = post_ipp(server.addr, "main", &pj, &pdf, true).await;
    assert_eq!(pj_resp.code, status::SUCCESSFUL_OK);
    let ipp_job_id = pj_resp.job_attr_i32("job-id").expect("job-id returned");
    assert_eq!(pj_resp.job_attr_i32("job-state"), Some(9)); // completed

    // Verify delivered PDF in FileSink has scannable QR pointing to /verify/{id}?sig=...
    let job = server
        .state
        .audit
        .get_job_by_ipp_id(ipp_job_id)
        .await
        .expect("db")
        .expect("job exists");
    let delivered_pdf =
        std::fs::read(sink_dir.join(format!("{}.pdf", job.id))).expect("delivered PDF in FileSink");
    let decoded_url = decode_qr_from_stamped_pdf_page(&delivered_pdf, 1);
    assert_eq!(Some(decoded_url.as_str()), job.qr_payload.as_deref());

    // Call GET <decoded_qr_url> against the running server and assert 200 {"verified": true}
    let verify_path = decoded_url
        .strip_prefix(&server.base_url)
        .expect("QR URL starts with server base_url");
    let ver_resp = send_http_request(server.addr, "GET", verify_path, &[], &[], false).await;
    assert_eq!(ver_resp.status, 200);
    let ver_json: serde_json::Value =
        serde_json::from_slice(&ver_resp.body).expect("verify json");
    assert_eq!(ver_json["verified"], true);
    assert_eq!(ver_json["job_id"], job.id);

    // 4. Create-Job + 2-step Send-Document
    let mut cj = IppMessage::request(2, 0, ops::CREATE_JOB, 104);
    cj.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    cj.groups[0].push(IppAttribute::single(
        "requesting-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "bob"),
    ));
    cj.groups[0].push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "TwoStep.pdf"),
    ));
    let cj_resp = post_ipp(server.addr, "main", &cj, &[], false).await;
    assert_eq!(cj_resp.code, status::SUCCESSFUL_OK);
    let cj_id = cj_resp.job_attr_i32("job-id").expect("created job-id");
    assert_eq!(cj_resp.job_attr_i32("job-state"), Some(4)); // pending-held

    let split = pdf.len() / 2;
    let mut sd1 = IppMessage::request(2, 0, ops::SEND_DOCUMENT, 105);
    sd1.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    sd1.groups[0].push(IppAttribute::single("job-id", IppValue::Integer(cj_id)));
    sd1.groups[0].push(IppAttribute::single("last-document", IppValue::Boolean(false)));
    let sd1_resp = post_ipp(server.addr, "main", &sd1, &pdf[..split], false).await;
    assert_eq!(sd1_resp.code, status::SUCCESSFUL_OK);

    let mut sd2 = IppMessage::request(2, 0, ops::SEND_DOCUMENT, 106);
    sd2.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    sd2.groups[0].push(IppAttribute::single("job-id", IppValue::Integer(cj_id)));
    sd2.groups[0].push(IppAttribute::single("last-document", IppValue::Boolean(true)));
    let sd2_resp = post_ipp(server.addr, "main", &sd2, &pdf[split..], false).await;
    assert_eq!(sd2_resp.code, status::SUCCESSFUL_OK);
    assert_eq!(sd2_resp.job_attr_i32("job-state"), Some(9));

    // 5. Get-Job-Attributes & Get-Jobs (completed)
    let mut gja = IppMessage::request(2, 0, ops::GET_JOB_ATTRIBUTES, 107);
    gja.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    gja.groups[0].push(IppAttribute::single("job-id", IppValue::Integer(cj_id)));
    let gja_resp = post_ipp(server.addr, "main", &gja, &[], false).await;
    assert_eq!(gja_resp.code, status::SUCCESSFUL_OK);
    assert_eq!(gja_resp.job_attr_str("job-name"), Some("TwoStep.pdf"));

    let mut gj = IppMessage::request(2, 0, ops::GET_JOBS, 108);
    gj.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    gj.groups[0].push(IppAttribute::single(
        "which-jobs",
        IppValue::string(tags::KEYWORD, "completed"),
    ));
    let gj_resp = post_ipp(server.addr, "main", &gj, &[], false).await;
    assert_eq!(gj_resp.code, status::SUCCESSFUL_OK);
    let job_groups = gj_resp
        .groups
        .iter()
        .filter(|g| g.tag == tags::JOB_ATTRIBUTES)
        .count();
    assert_eq!(job_groups, 2);

    // 6. Cancel-Job on a pending Create-Job session
    let mut cj_cancel = IppMessage::request(2, 0, ops::CREATE_JOB, 109);
    cj_cancel.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    let cj_cancel_resp = post_ipp(server.addr, "main", &cj_cancel, &[], false).await;
    let cancel_id = cj_cancel_resp.job_attr_i32("job-id").expect("cancel id");

    let mut cancel_req = IppMessage::request(2, 0, ops::CANCEL_JOB, 110);
    cancel_req.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    cancel_req.groups[0].push(IppAttribute::single("job-id", IppValue::Integer(cancel_id)));
    let cancel_resp = post_ipp(server.addr, "main", &cancel_req, &[], false).await;
    assert_eq!(cancel_resp.code, status::SUCCESSFUL_OK);

    let _ = server.shutdown_tx.send(true);
}

#[tokio::test]
async fn chained_ipp_upstream_delivery_succeeds() {
    // Upstream PrintGuard B -> FileSink
    let tmp_b = TempDir::new().expect("tempdir b");
    let sink_b = tmp_b.path().join("sink_main");
    let mut cfg_b = make_test_config(tmp_b.path());
    cfg_b.qr.enabled = false; // upstream printer B simulates a physical IPP printer
    let server_b = spawn_test_server(cfg_b).await;

    // Front PrintGuard A -> UpstreamPrinterConfig::Ipp pointing to server B
    let tmp_a = TempDir::new().expect("tempdir a");
    let mut cfg_a = make_test_config(tmp_a.path());
    cfg_a.printers.insert(
        "upstream-ipp".to_string(),
        UpstreamPrinterConfig::Ipp {
            url: format!("ipp://127.0.0.1:{}/ipp/print/main", server_b.addr.port()),
            timeout_secs: 15,
        },
    );
    cfg_a
        .queues
        .get_mut("main")
        .expect("main queue")
        .default_target_printer = "upstream-ipp".to_string();
    let server_a = spawn_test_server(cfg_a).await;

    let pdf = build_simple_pdf();
    let mut pj = IppMessage::request(1, 1, ops::PRINT_JOB, 1);
    pj.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(
            tags::URI,
            format!("ipp://127.0.0.1:{}/ipp/print/main", server_a.addr.port()),
        ),
    ));
    pj.groups[0].push(IppAttribute::single(
        "requesting-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "carol"),
    ));
    let resp = post_ipp(server_a.addr, "main", &pj, &pdf, false).await;
    assert_eq!(resp.code, status::SUCCESSFUL_OK);
    assert_eq!(resp.job_attr_i32("job-state"), Some(9));

    // Confirm server B received the QR-stamped PDF from server A
    let jobs_b = server_b
        .state
        .audit
        .list_jobs(Default::default())
        .await
        .expect("list jobs b");
    assert_eq!(jobs_b.len(), 1);
    let delivered =
        std::fs::read(sink_b.join(format!("{}.pdf", jobs_b[0].id))).expect("delivered at B");
    let decoded = decode_qr_from_stamped_pdf_page(&delivered, 1);
    assert!(decoded.starts_with(&server_a.base_url));

    let _ = server_a.shutdown_tx.send(true);
    let _ = server_b.shutdown_tx.send(true);
}

#[tokio::test]
async fn pending_ipp_sessions_cap_returns_server_error_busy() {
    use printguard::ingress::ipp_handler::MAX_PENDING_IPP_SESSIONS;

    let tmp = TempDir::new().expect("tempdir");
    let cfg = make_test_config(tmp.path());
    let server = spawn_test_server(cfg).await;
    let printer_uri = format!("ipp://127.0.0.1:{}/ipp/print/main", server.addr.port());

    let mut created_ids = Vec::with_capacity(MAX_PENDING_IPP_SESSIONS);
    for i in 0..MAX_PENDING_IPP_SESSIONS {
        let mut cj = IppMessage::request(2, 0, ops::CREATE_JOB, (i + 1) as i32);
        cj.groups[0].push(IppAttribute::single(
            "printer-uri",
            IppValue::string(tags::URI, &printer_uri),
        ));
        let resp = post_ipp(server.addr, "main", &cj, &[], false).await;
        assert_eq!(resp.code, status::SUCCESSFUL_OK, "session {i} should succeed");
        created_ids.push(resp.job_attr_i32("job-id").expect("job-id"));
    }

    // 65th Create-Job MUST return IPP server-error-busy (0x0507) without leaking memory
    let mut cj_over = IppMessage::request(2, 0, ops::CREATE_JOB, 999);
    cj_over.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    let over_resp = post_ipp(server.addr, "main", &cj_over, &[], false).await;
    assert_eq!(over_resp.code, status::SERVER_ERROR_BUSY);

    // Cancelling one pending session frees a slot so Create-Job succeeds again
    let mut cancel_req = IppMessage::request(2, 0, ops::CANCEL_JOB, 1000);
    cancel_req.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    cancel_req.groups[0].push(IppAttribute::single(
        "job-id",
        IppValue::Integer(created_ids[0]),
    ));
    let cancel_resp = post_ipp(server.addr, "main", &cancel_req, &[], false).await;
    assert_eq!(cancel_resp.code, status::SUCCESSFUL_OK);

    let mut cj_after = IppMessage::request(2, 0, ops::CREATE_JOB, 1001);
    cj_after.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(tags::URI, &printer_uri),
    ));
    let after_resp = post_ipp(server.addr, "main", &cj_after, &[], false).await;
    assert_eq!(after_resp.code, status::SUCCESSFUL_OK);

    let _ = server.shutdown_tx.send(true);
}
