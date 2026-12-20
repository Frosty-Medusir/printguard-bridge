mod common;

use base64::Engine;
use common::{
    build_simple_pdf, decode_qr_from_stamped_pdf_page, make_test_config, send_http_request,
    spawn_test_server,
};
use printguard::config::StaticRuleConfig;
use printguard::protocol::ipp::{
    IppAttribute, IppMessage, IppValue, decode_ipp_header, encode_ipp_message, ops, status, tags,
};
use serde_json::json;
use tempfile::TempDir;

async fn send_ipp_print(addr: std::net::SocketAddr, user: &str, title: &str, pdf: &[u8]) -> IppMessage {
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
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, user),
    ));
    pj.groups[0].push(IppAttribute::single(
        "job-name",
        IppValue::string(tags::NAME_WITHOUT_LANGUAGE, title),
    ));
    let wire = encode_ipp_message(&pj, pdf);
    let resp = send_http_request(
        addr,
        "POST",
        "/ipp/print/main",
        &[("Content-Type", "application/ipp")],
        &wire,
        false,
    )
    .await;
    assert_eq!(resp.status, 200);
    decode_ipp_header(&resp.body).expect("ipp resp")
}

#[tokio::test]
async fn auth_enforcement_and_hmac_verify_privacy() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = make_test_config(tmp.path());
    let bearer = format!("Bearer {}", cfg.admin.api_token);
    let basic_val = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        cfg.admin.basic_user,
        cfg.admin.basic_password.as_deref().unwrap_or("")
    ));
    let basic = format!("Basic {basic_val}");

    let server = spawn_test_server(cfg).await;

    // 1. Unauthenticated access to /admin and /api/* MUST return 401 + WWW-Authenticate: Basic
    for (method, path) in [
        ("GET", "/admin"),
        ("GET", "/api/health"),
        ("GET", "/api/jobs"),
        ("GET", "/api/rules"),
        ("GET", "/api/printers"),
        ("PUT", "/api/printers/main/route"),
    ] {
        let resp = send_http_request(server.addr, method, path, &[], &[], false).await;
        assert_eq!(resp.status, 401, "expected 401 for {method} {path}");
        assert!(
            resp.headers
                .get("www-authenticate")
                .is_some_and(|v| v.starts_with("Basic ")),
            "missing WWW-Authenticate header for {path}"
        );
    }

    // Wrong credentials must return 401
    let bad_resp = send_http_request(
        server.addr,
        "GET",
        "/api/jobs",
        &[("Authorization", "Bearer wrong-token")],
        &[],
        false,
    )
    .await;
    assert_eq!(bad_resp.status, 401);

    // Valid Bearer and Basic pass
    let ok_bearer = send_http_request(
        server.addr,
        "GET",
        "/api/health",
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(ok_bearer.status, 200);

    let ok_basic = send_http_request(
        server.addr,
        "GET",
        "/admin",
        &[("Authorization", &basic)],
        &[],
        false,
    )
    .await;
    assert_eq!(ok_basic.status, 200);
    assert_eq!(
        ok_basic.headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        ok_basic.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert!(ok_basic.headers.contains_key("content-security-policy"));
    let html_body = String::from_utf8_lossy(&ok_basic.body);
    assert!(html_body.contains("PrintGuard Institutional Print Gateway"));
    assert!(
        !html_body.contains("onclick="),
        "dashboard.html must not contain inline onclick handlers"
    );

    // Print a job and check public vs admin /verify/{id}?sig=...
    let pdf = build_simple_pdf();
    let _ = send_ipp_print(server.addr, "secret-user", "Payroll.pdf", &pdf).await;
    let jobs = server.state.audit.list_jobs(Default::default()).await.expect("jobs");
    let job = &jobs[0];
    let verify_url = job.qr_payload.as_deref().expect("qr payload");
    let verify_path = verify_url
        .strip_prefix(&server.base_url)
        .expect("relative verify path");

    // Missing sig -> 403
    let missing_sig = send_http_request(
        server.addr,
        "GET",
        &format!("/verify/{}", job.id),
        &[],
        &[],
        false,
    )
    .await;
    assert_eq!(missing_sig.status, 403);

    // Forged sig -> 403
    let forged_sig = send_http_request(
        server.addr,
        "GET",
        &format!("/verify/{}?sig=00000000000000000000000000000000", job.id),
        &[],
        &[],
        false,
    )
    .await;
    assert_eq!(forged_sig.status, 403);

    // Valid sig (unauthenticated) -> 200 verified:true, NO node_ip/user_name/doc_title leak
    let pub_ver = send_http_request(server.addr, "GET", verify_path, &[], &[], false).await;
    assert_eq!(pub_ver.status, 200);
    let pub_json: serde_json::Value = serde_json::from_slice(&pub_ver.body).expect("json");
    assert_eq!(pub_json["verified"], true);
    assert!(pub_json.get("node_ip").is_none());
    assert!(pub_json.get("user_name").is_none());
    assert!(pub_json.get("doc_title").is_none());

    // Valid sig + Admin auth -> includes full audit details
    let adm_ver = send_http_request(
        server.addr,
        "GET",
        verify_path,
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(adm_ver.status, 200);
    let adm_json: serde_json::Value = serde_json::from_slice(&adm_ver.body).expect("json");
    assert_eq!(adm_json["verified"], true);
    assert_eq!(adm_json["user_name"], "secret-user");
    assert_eq!(adm_json["doc_title"], "Payroll.pdf");

    let _ = server.shutdown_tx.send(true);
}

#[tokio::test]
async fn policy_hold_redirect_cancel_block_and_live_queue_override() {
    let tmp = TempDir::new().expect("tempdir");
    let sink_main = tmp.path().join("sink_main");
    let sink_alt = tmp.path().join("sink_alt");

    let mut cfg = make_test_config(tmp.path());
    cfg.rules = vec![
        StaticRuleConfig {
            id: "hold-intern".to_string(),
            priority: 10,
            enabled: true,
            match_queue: Some("main".to_string()),
            match_node_cidr: None,
            match_user: Some("intern".to_string()),
            match_format: None,
            action: "hold".to_string(),
            target_printer: None,
            reason: Some("Intern jobs require review".to_string()),
        },
        StaticRuleConfig {
            id: "block-banned".to_string(),
            priority: 5,
            enabled: true,
            match_queue: None,
            match_node_cidr: None,
            match_user: Some("banned".to_string()),
            match_format: None,
            action: "block".to_string(),
            target_printer: None,
            reason: Some("Account suspended".to_string()),
        },
    ];
    let bearer = format!("Bearer {}", cfg.admin.api_token);
    let server = spawn_test_server(cfg).await;
    let pdf = build_simple_pdf();

    // 1. Blocked user gets IPP 0x0403 and nothing written to sink
    let blk_resp = send_ipp_print(server.addr, "banned", "Blocked.pdf", &pdf).await;
    assert_eq!(blk_resp.code, status::CLIENT_ERROR_NOT_AUTHORIZED);

    // 2. Held user is quarantined (not written to sink_main)
    let hold_resp = send_ipp_print(server.addr, "intern", "Draft.pdf", &pdf).await;
    assert_eq!(hold_resp.code, status::SUCCESSFUL_OK);
    assert_eq!(hold_resp.job_attr_i32("job-state"), Some(4)); // pending-held
    let held_id = hold_resp.job_attr_i32("job-id").expect("held id");
    let held_job = server
        .state
        .audit
        .get_job_by_ipp_id(held_id)
        .await
        .expect("db")
        .expect("held job");
    assert_eq!(held_job.delivery_status, "held");
    assert!(!sink_main.join(format!("{}.pdf", held_job.id)).exists());

    // Redirecting to unknown printer MUST return 400 Bad Request
    let bad_redir = send_http_request(
        server.addr,
        "POST",
        &format!("/api/jobs/{}/redirect", held_job.id),
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "target_printer": "nonexistent" })).expect("json"),
        false,
    )
    .await;
    assert_eq!(bad_redir.status, 400);

    // Redirect held job to sink-alt -> delivers stamped PDF & records full event chain
    let ok_redir = send_http_request(
        server.addr,
        "POST",
        &format!("/api/jobs/{}/redirect", held_job.id),
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "target_printer": "sink-alt",
            "reason": "Approved to alternate printer"
        }))
        .expect("json"),
        false,
    )
    .await;
    assert_eq!(ok_redir.status, 200);
    assert!(sink_alt.join(format!("{}.pdf", held_job.id)).exists());

    let detail_resp = send_http_request(
        server.addr,
        "GET",
        &format!("/api/jobs/{}", held_job.id),
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(detail_resp.status, 200);
    let detail_json: serde_json::Value = serde_json::from_slice(&detail_resp.body).expect("json");
    let event_types: Vec<&str> = detail_json["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter_map(|e| e["event_type"].as_str())
        .collect();
    assert_eq!(
        event_types,
        vec!["received", "stamped", "held", "redirected", "delivered"]
    );

    // 3. Another held job -> Admin Cancel
    let hold2 = send_ipp_print(server.addr, "intern", "CancelMe.pdf", &pdf).await;
    let held2_job = server
        .state
        .audit
        .get_job_by_ipp_id(hold2.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    let cancel_resp = send_http_request(
        server.addr,
        "POST",
        &format!("/api/jobs/{}/cancel", held2_job.id),
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(cancel_resp.status, 200);

    // 4. Live queue route override via PUT /api/printers/main/route -> next job goes to sink-alt
    let ov_resp = send_http_request(
        server.addr,
        "PUT",
        "/api/printers/main/route",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "override_target_printer": "sink-alt" })).expect("json"),
        false,
    )
    .await;
    assert_eq!(ov_resp.status, 200);

    let ov_job_resp = send_ipp_print(server.addr, "alice", "Rerouted.pdf", &pdf).await;
    let ov_job = server
        .state
        .audit
        .get_job_by_ipp_id(ov_job_resp.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(ov_job.routed_target_printer.as_deref(), Some("sink-alt"));
    assert_eq!(ov_job.policy_applied, "queue_override:redirect");
    assert!(sink_alt.join(format!("{}.pdf", ov_job.id)).exists());

    // 5. Dynamic POST /api/rules takes effect immediately
    let rule_resp = send_http_request(
        server.addr,
        "POST",
        "/api/rules",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "id": "live-redirect-alice",
            "priority": 1,
            "enabled": true,
            "match_user": "alice",
            "action_type": "redirect",
            "action_target": "sink-main",
            "action_reason": "Override back to main"
        }))
        .expect("json"),
        false,
    )
    .await;
    assert_eq!(rule_resp.status, 200);

    let rule_job_resp = send_ipp_print(server.addr, "alice", "BackToMain.pdf", &pdf).await;
    let rule_job = server
        .state
        .audit
        .get_job_by_ipp_id(rule_job_resp.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(rule_job.routed_target_printer.as_deref(), Some("sink-main"));
    assert_eq!(rule_job.policy_applied, "rule:live-redirect-alice:redirect");
    assert!(sink_main.join(format!("{}.pdf", rule_job.id)).exists());

    // 6. Malicious XSS rule ID rejected with 400 Bad Request; valid DELETE /api/rules/{id} works
    let bad_rule = send_http_request(
        server.addr,
        "POST",
        "/api/rules",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "id": "x');alert(1);//",
            "priority": 1,
            "enabled": true,
            "action_type": "hold"
        }))
        .expect("json"),
        false,
    )
    .await;
    assert_eq!(bad_rule.status, 400);

    let del_ok = send_http_request(
        server.addr,
        "DELETE",
        "/api/rules/live-redirect-alice",
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(del_ok.status, 200);

    let del_again = send_http_request(
        server.addr,
        "DELETE",
        "/api/rules/live-redirect-alice",
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(del_again.status, 404);

    // 7. GET /api/jobs/{id}/original and /api/jobs/{id}/stamped return exact original and QR-stamped PDF
    let orig_dl = send_http_request(
        server.addr,
        "GET",
        &format!("/api/jobs/{}/original", rule_job.id),
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(orig_dl.status, 200);
    assert_eq!(orig_dl.body, pdf);

    let stamped_dl = send_http_request(
        server.addr,
        "GET",
        &format!("/api/jobs/{}/stamped", rule_job.id),
        &[("Authorization", &bearer)],
        &[],
        false,
    )
    .await;
    assert_eq!(stamped_dl.status, 200);
    assert_eq!(
        stamped_dl.headers.get("content-type").map(String::as_str),
        Some("application/pdf")
    );
    let decoded_url = decode_qr_from_stamped_pdf_page(&stamped_dl.body, 1);
    assert_eq!(Some(decoded_url.as_str()), rule_job.qr_payload.as_deref());

    // 8. POST /api/jobs/{id}/release: 400 on unknown target, 200 on valid release, 409 on double release
    let hold3 = send_ipp_print(server.addr, "intern", "ReleaseMe.pdf", &pdf).await;
    let held3_job = server
        .state
        .audit
        .get_job_by_ipp_id(hold3.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(held3_job.delivery_status, "held");

    let rel_bad = send_http_request(
        server.addr,
        "POST",
        &format!("/api/jobs/{}/release", held3_job.id),
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "target_printer": "does-not-exist" })).expect("json"),
        false,
    )
    .await;
    assert_eq!(rel_bad.status, 400);

    let rel_ok = send_http_request(
        server.addr,
        "POST",
        &format!("/api/jobs/{}/release", held3_job.id),
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "target_printer": "sink-main" })).expect("json"),
        false,
    )
    .await;
    assert_eq!(rel_ok.status, 200);
    let delivered_rel =
        std::fs::read(sink_main.join(format!("{}.pdf", held3_job.id))).expect("released pdf");
    let decoded_rel = decode_qr_from_stamped_pdf_page(&delivered_rel, 1);
    assert_eq!(Some(decoded_rel.as_str()), held3_job.qr_payload.as_deref());

    // Second release attempt MUST return 409 Conflict (prevents double-dispatch)
    let rel_dup = send_http_request(
        server.addr,
        "POST",
        &format!("/api/jobs/{}/release", held3_job.id),
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        &serde_json::to_vec(&json!({ "target_printer": "sink-main" })).expect("json"),
        false,
    )
    .await;
    assert_eq!(rel_dup.status, 409);

    let _ = server.shutdown_tx.send(true);

    // 9. Release of an unstamped non-PDF held job falls back to original_archive_path cleanly
    let tmp_ps = TempDir::new().expect("tempdir ps");
    let sink_ps = tmp_ps.path().join("sink_main");
    let mut cfg_ps = make_test_config(tmp_ps.path());
    cfg_ps.queues.get_mut("main").expect("main").strict_pdf_only = true;
    let bearer_ps = format!("Bearer {}", cfg_ps.admin.api_token);
    let server_ps = spawn_test_server(cfg_ps).await;

    let ps_bytes = b"%!PS-Adobe-3.0\nshowpage\n%%EOF\n";
    let ps_ipp = send_ipp_print(server_ps.addr, "alice", "Legacy.ps", ps_bytes).await;
    let ps_job = server_ps
        .state
        .audit
        .get_job_by_ipp_id(ps_ipp.job_attr_i32("job-id").expect("id"))
        .await
        .expect("db")
        .expect("job");
    assert_eq!(ps_job.delivery_status, "held");
    assert!(ps_job.stamped_archive_path.is_none());

    let rel_ps = send_http_request(
        server_ps.addr,
        "POST",
        &format!("/api/jobs/{}/release", ps_job.id),
        &[("Authorization", &bearer_ps)],
        &[],
        false,
    )
    .await;
    assert_eq!(rel_ps.status, 200);
    let delivered_ps =
        std::fs::read(sink_ps.join(format!("{}.ps", ps_job.id))).expect("delivered ps");
    assert_eq!(delivered_ps, ps_bytes);

    let _ = server_ps.shutdown_tx.send(true);
}
