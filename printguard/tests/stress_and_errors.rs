mod common;

use common::{
    PageSpec, build_custom_pdf, build_simple_pdf, decode_qr_from_stamped_pdf_page,
    make_test_config, send_http_request, spawn_test_server,
};
use printguard::protocol::ipp::{
    IppAttribute, IppMessage, IppValue, decode_ipp_header, encode_ipp_message, ops, status, tags,
};
use tempfile::TempDir;

async fn send_ipp_payload(addr: std::net::SocketAddr, title: &str, payload: &[u8]) -> (u16, Vec<u8>) {
    let mut pj = IppMessage::request(2, 0, ops::PRINT_JOB, 1);
    pj.groups[0].push(IppAttribute::single(
        "printer-uri",
        IppValue::string(
            tags::URI,
            format!("ipp://127.0.0.1:{}/ipp/print/main", addr.port()),
        ),
    ));
    pj.groups[0].push(IppAttribute::single(
        "requesting-user-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "tester"),
    ));
    pj.groups[0].push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, title),
    ));
    let wire = encode_ipp_message(&pj, payload);
    let resp = send_http_request(
        addr,
        "POST",
        "/ipp/print/main",
        &[("Content-Type", "application/ipp")],
        &wire,
        false,
    )
    .await;
    (resp.status, resp.body)
}

#[tokio::test]
async fn corrupt_and_encrypted_pdf_fallback_vs_strict_mode() {
    // 1. Non-strict mode: corrupt PDF and encrypted PDF pass through with stamp_error recorded
    let tmp = TempDir::new().expect("tempdir");
    let cfg = make_test_config(tmp.path());
    let server = spawn_test_server(cfg).await;

    let corrupt_pdf = b"%PDF-1.4\nthis is completely broken pdf garbage %%EOF";
    let (http_s, body) = send_ipp_payload(server.addr, "Corrupt.pdf", corrupt_pdf).await;
    assert_eq!(http_s, 200);
    let resp = decode_ipp_header(&body).expect("ipp");
    assert_eq!(resp.code, status::SUCCESSFUL_OK);
    let job = server
        .state
        .audit
        .get_job_by_ipp_id(resp.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(job.stamp_status, "failed_passthrough");
    assert!(job.stamp_error.is_some());
    assert_eq!(job.delivery_status, "delivered");

    let enc_pdf = build_custom_pdf(&[PageSpec::default()], None, false, true);
    let (http_s2, body2) = send_ipp_payload(server.addr, "Encrypted.pdf", &enc_pdf).await;
    assert_eq!(http_s2, 200);
    let resp2 = decode_ipp_header(&body2).expect("ipp");
    let job2 = server
        .state
        .audit
        .get_job_by_ipp_id(resp2.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(job2.stamp_status, "failed_passthrough");
    assert!(job2.stamp_error.as_deref().unwrap_or("").contains("encrypted"));

    let _ = server.shutdown_tx.send(true);

    // 2. Strict mode: corrupt PDF is quarantined (held), while qr.enabled=false still lets valid PDF through
    let tmp_strict = TempDir::new().expect("tempdir strict");
    let mut cfg_strict = make_test_config(tmp_strict.path());
    cfg_strict.queues.get_mut("main").expect("main").strict_pdf_only = true;
    let server_strict = spawn_test_server(cfg_strict).await;

    let (_, body3) = send_ipp_payload(server_strict.addr, "StrictCorrupt.pdf", corrupt_pdf).await;
    let resp3 = decode_ipp_header(&body3).expect("ipp");
    let job3 = server_strict
        .state
        .audit
        .get_job_by_ipp_id(resp3.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(job3.stamp_status, "failed_held");
    assert_eq!(job3.delivery_status, "held");
    let _ = server_strict.shutdown_tx.send(true);

    // 3. qr.enabled = false + strict_pdf_only = true MUST still deliver valid PDF cleanly
    let tmp_noqr = TempDir::new().expect("tempdir noqr");
    let mut cfg_noqr = make_test_config(tmp_noqr.path());
    cfg_noqr.qr.enabled = false;
    cfg_noqr.queues.get_mut("main").expect("main").strict_pdf_only = true;
    let server_noqr = spawn_test_server(cfg_noqr).await;

    let valid_pdf = build_simple_pdf();
    let (_, body4) = send_ipp_payload(server_noqr.addr, "NoQrStrict.pdf", &valid_pdf).await;
    let resp4 = decode_ipp_header(&body4).expect("ipp");
    let job4 = server_noqr
        .state
        .audit
        .get_job_by_ipp_id(resp4.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(job4.stamp_status, "disabled");
    assert_eq!(job4.delivery_status, "delivered");
    let _ = server_noqr.shutdown_tx.send(true);
}

#[tokio::test]
async fn oversized_payload_returns_413_and_concurrent_jobs_succeed() {
    let tmp = TempDir::new().expect("tempdir");
    let sink_dir = tmp.path().join("sink_main");
    let mut cfg = make_test_config(tmp.path());
    cfg.limits.max_job_bytes = 64 * 1024; // 64 KiB cap for test
    cfg.limits.max_concurrent_stamps = 2;
    let server = spawn_test_server(cfg).await;

    // 1. Oversized payload -> HTTP 413 Payload Too Large
    let huge = vec![b'A'; 80 * 1024];
    let (status_413, _) = send_ipp_payload(server.addr, "Huge.pdf", &huge).await;
    assert_eq!(status_413, 413);

    // 2. 8 concurrent PDF print jobs through semaphore(2)
    let pdf = build_simple_pdf();
    let mut handles = Vec::new();
    for i in 0..8 {
        let addr = server.addr;
        let p = pdf.clone();
        handles.push(tokio::spawn(async move {
            let (st, body) = send_ipp_payload(addr, &format!("Concurrent-{i}.pdf"), &p).await;
            assert_eq!(st, 200);
            let ipp = decode_ipp_header(&body).expect("ipp");
            assert_eq!(ipp.code, status::SUCCESSFUL_OK);
            ipp.job_attr_i32("job-id").expect("job id")
        }));
    }

    let mut ipp_ids = Vec::new();
    for h in handles {
        ipp_ids.push(h.await.expect("task join"));
    }
    assert_eq!(ipp_ids.len(), 8);

    // Verify all 8 delivered PDFs have distinct, valid, rqrr-scannable QR codes
    for id in ipp_ids {
        let job = server
            .state
            .audit
            .get_job_by_ipp_id(id)
            .await
            .expect("db")
            .expect("job");
        assert_eq!(job.delivery_status, "delivered");
        let delivered =
            std::fs::read(sink_dir.join(format!("{}.pdf", job.id))).expect("delivered file");
        let decoded = decode_qr_from_stamped_pdf_page(&delivered, 1);
        assert_eq!(Some(decoded.as_str()), job.qr_payload.as_deref());
    }

    let _ = server.shutdown_tx.send(true);
}
