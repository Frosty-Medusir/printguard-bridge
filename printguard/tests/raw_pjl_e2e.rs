mod common;

use std::time::Duration;

use common::{
    build_simple_pdf, decode_qr_from_stamped_pdf_page, make_test_config, spawn_mock_tcp_printer,
};
use printguard::config::UpstreamPrinterConfig;
use printguard::ingress::raw_tcp::spawn_raw_tcp_listener;
use printguard::protocol::pjl::{UEL, parse_pjl_envelope};
use printguard::state::AppState;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

async fn send_raw_bytes(addr: std::net::SocketAddr, bytes: &[u8]) {
    let mut stream = TcpStream::connect(addr).await.expect("connect raw listener");
    stream.write_all(bytes).await.expect("write raw payload");
    stream.shutdown().await.expect("send FIN");
}

#[tokio::test]
async fn raw_tcp_plain_pdf_stamps_and_forwards_to_mock_printer() {
    let tmp = TempDir::new().expect("tempdir");
    let (mock_addr, rx) = spawn_mock_tcp_printer().await;

    let mut cfg = make_test_config(tmp.path());
    cfg.printers.insert(
        "mock-9100".to_string(),
        UpstreamPrinterConfig::RawTcp {
            host: "127.0.0.1".to_string(),
            port: mock_addr.port(),
            timeout_secs: 10,
        },
    );
    cfg.queues
        .get_mut("main")
        .expect("main")
        .default_target_printer = "mock-9100".to_string();

    let state = AppState::initialize(cfg).await.expect("state");
    let (tx, rx_shut) = watch::channel(false);
    let (raw_addr, _handle) =
        spawn_raw_tcp_listener(state.clone(), "main".to_string(), "127.0.0.1:0".parse().expect("addr"), rx_shut)
            .await
            .expect("spawn raw");

    let pdf = build_simple_pdf();
    send_raw_bytes(raw_addr, &pdf).await;

    let received = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("mock printer timeout")
        .expect("mock printer bytes");
    let decoded = decode_qr_from_stamped_pdf_page(&received, 1);
    assert!(decoded.contains("/verify/") && decoded.contains("?sig="));

    let jobs = state.audit.list_jobs(Default::default()).await.expect("jobs");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].source_protocol, "raw_tcp");
    assert_eq!(jobs[0].stamp_status, "stamped");
    assert_eq!(jobs[0].delivery_status, "delivered");

    let _ = tx.send(true);
}

#[tokio::test]
async fn raw_tcp_pjl_wrapped_pdf_extracts_metadata_and_preserves_envelope() {
    let tmp = TempDir::new().expect("tempdir");
    let (mock_addr, rx) = spawn_mock_tcp_printer().await;

    let mut cfg = make_test_config(tmp.path());
    cfg.printers.insert(
        "mock-9100".to_string(),
        UpstreamPrinterConfig::RawTcp {
            host: "127.0.0.1".to_string(),
            port: mock_addr.port(),
            timeout_secs: 10,
        },
    );
    cfg.queues
        .get_mut("main")
        .expect("main")
        .default_target_printer = "mock-9100".to_string();

    let state = AppState::initialize(cfg).await.expect("state");
    let (tx, rx_shut) = watch::channel(false);
    let (raw_addr, _handle) =
        spawn_raw_tcp_listener(state.clone(), "main".to_string(), "127.0.0.1:0".parse().expect("addr"), rx_shut)
            .await
            .expect("spawn raw");

    let pdf = build_simple_pdf();
    let mut pjl_job = Vec::new();
    pjl_job.extend_from_slice(UEL);
    pjl_job.extend_from_slice(b"@PJL SET USERNAME=\"dr.smith\"\r\n");
    pjl_job.extend_from_slice(b"@PJL JOB NAME=\"ExamPaper_Final\"\n");
    pjl_job.extend_from_slice(b"@PJL ENTER LANGUAGE = PDF\r\n");
    pjl_job.extend_from_slice(b"  \0\r\n");
    pjl_job.extend_from_slice(&pdf);
    let trailer = b"\x1b%-12345X@PJL EOJ NAME=\"ExamPaper_Final\"\r\n\x1b%-12345X";
    pjl_job.extend_from_slice(trailer);

    send_raw_bytes(raw_addr, &pjl_job).await;

    let received = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("mock printer timeout")
        .expect("received bytes");

    let env = parse_pjl_envelope(&received).expect("PJL envelope intact after stamping");
    assert_eq!(env.metadata.username.as_deref(), Some("dr.smith"));
    assert_eq!(env.metadata.job_name.as_deref(), Some("ExamPaper_Final"));
    assert_eq!(env.trailer_bytes, trailer);

    let decoded = decode_qr_from_stamped_pdf_page(env.inner_payload, 1);
    assert!(decoded.contains("/verify/"));

    let jobs = state.audit.list_jobs(Default::default()).await.expect("jobs");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].user_name, "dr.smith");
    assert_eq!(jobs[0].doc_title, "ExamPaper_Final");
    assert_eq!(jobs[0].doc_format, "pjl+pdf");
    assert_eq!(jobs[0].stamp_status, "stamped");

    let _ = tx.send(true);
}

#[tokio::test]
async fn raw_tcp_non_pdf_postscript_passthrough() {
    let tmp = TempDir::new().expect("tempdir");
    let (mock_addr, rx) = spawn_mock_tcp_printer().await;

    let mut cfg = make_test_config(tmp.path());
    cfg.printers.insert(
        "mock-9100".to_string(),
        UpstreamPrinterConfig::RawTcp {
            host: "127.0.0.1".to_string(),
            port: mock_addr.port(),
            timeout_secs: 10,
        },
    );
    cfg.queues
        .get_mut("main")
        .expect("main")
        .default_target_printer = "mock-9100".to_string();

    let state = AppState::initialize(cfg).await.expect("state");
    let (tx, rx_shut) = watch::channel(false);
    let (raw_addr, _handle) =
        spawn_raw_tcp_listener(state.clone(), "main".to_string(), "127.0.0.1:0".parse().expect("addr"), rx_shut)
            .await
            .expect("spawn raw");

    let ps = b"%!PS-Adobe-3.0\n/Courier findfont 12 scalefont setfont 72 720 moveto (Hi) show showpage\n%%EOF\n";
    send_raw_bytes(raw_addr, ps).await;

    let received = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("mock printer timeout")
        .expect("received ps");
    assert_eq!(received, ps);

    let jobs = state.audit.list_jobs(Default::default()).await.expect("jobs");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].doc_format, "postscript");
    assert_eq!(jobs[0].stamp_status, "skipped_non_pdf");
    assert_eq!(jobs[0].delivery_status, "delivered");

    let _ = tx.send(true);
}
