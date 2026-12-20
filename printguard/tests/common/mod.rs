#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use lopdf::{Dictionary, Document, Object, ObjectId, Stream};
use printguard::api::build_public_router;
use printguard::config::{
    AdminAuthConfig, AppConfig, CryptoConfig, LimitsConfig, NonPdfPolicy, QrStampConfig,
    QueueConfig, ServerConfig, StorageConfig, UpstreamPrinterConfig,
};
use printguard::pdf::geometry::resolve_page_geometry;
use printguard::state::AppState;
use printguard::upstream::ipp_client::decode_chunked_body;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

pub struct PageSpec {
    pub media_box: Option<[f32; 4]>,
    pub crop_box: Option<[f32; 4]>,
    pub rotate: Option<i64>,
    pub contents_mode: ContentsMode,
    pub own_resources: bool,
}

pub enum ContentsMode {
    Normal(Vec<u8>),
    Missing,
    Null,
    EmptyArray,
    IndirectNull,
    IndirectEmptyArray,
}

impl Default for PageSpec {
    fn default() -> Self {
        Self {
            media_box: Some([0.0, 0.0, 612.0, 792.0]),
            crop_box: None,
            rotate: None,
            contents_mode: ContentsMode::Normal(b"BT /F1 12 Tf 72 720 Td (Hello PrintGuard) Tj ET\n".to_vec()),
            own_resources: true,
        }
    }
}

pub fn build_simple_pdf() -> Vec<u8> {
    build_custom_pdf(&[PageSpec::default()], None, false, false)
}

/// Builds a valid minimal PDF tailored for geometry/rotation/inheritance/encryption tests.
pub fn build_custom_pdf(
    specs: &[PageSpec],
    inherited_media_box: Option<[f32; 4]>,
    shared_resources_on_parent: bool,
    mark_encrypted: bool,
) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();

    let mut base_font = Dictionary::new();
    base_font.set("Type", Object::Name(b"Font".to_vec()));
    base_font.set("Subtype", Object::Name(b"Type1".to_vec()));
    base_font.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let base_font_id = doc.add_object(Object::Dictionary(base_font));

    let mut shared_font_dict = Dictionary::new();
    shared_font_dict.set("F1", Object::Reference(base_font_id));
    let mut shared_res_dict = Dictionary::new();
    shared_res_dict.set("Font", Object::Dictionary(shared_font_dict));
    let shared_res_id = doc.add_object(Object::Dictionary(shared_res_dict));

    let mut kids: Vec<Object> = Vec::new();
    for spec in specs {
        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", Object::Reference(pages_id));

        if let Some(mb) = spec.media_box {
            page.set(
                "MediaBox",
                Object::Array(mb.iter().map(|&v| Object::Real(v)).collect()),
            );
        }
        if let Some(cb) = spec.crop_box {
            page.set(
                "CropBox",
                Object::Array(cb.iter().map(|&v| Object::Real(v)).collect()),
            );
        }
        if let Some(rot) = spec.rotate {
            page.set("Rotate", Object::Integer(rot));
        }

        if spec.own_resources && !shared_resources_on_parent {
            page.set("Resources", Object::Reference(shared_res_id));
        }

        match &spec.contents_mode {
            ContentsMode::Normal(bytes) => {
                let sid = doc.add_object(Stream::new(Dictionary::new(), bytes.clone()));
                page.set("Contents", Object::Reference(sid));
            }
            ContentsMode::Missing => {}
            ContentsMode::Null => {
                page.set("Contents", Object::Null);
            }
            ContentsMode::EmptyArray => {
                page.set("Contents", Object::Array(vec![]));
            }
            ContentsMode::IndirectNull => {
                let nid = doc.add_object(Object::Null);
                page.set("Contents", Object::Reference(nid));
            }
            ContentsMode::IndirectEmptyArray => {
                let aid = doc.add_object(Object::Array(vec![]));
                page.set("Contents", Object::Reference(aid));
            }
        }

        let pid = doc.add_object(Object::Dictionary(page));
        kids.push(Object::Reference(pid));
    }

    let mut pages_dict = Dictionary::new();
    pages_dict.set("Type", Object::Name(b"Pages".to_vec()));
    pages_dict.set("Count", Object::Integer(kids.len() as i64));
    pages_dict.set("Kids", Object::Array(kids));
    if let Some(mb) = inherited_media_box {
        pages_dict.set(
            "MediaBox",
            Object::Array(mb.iter().map(|&v| Object::Real(v)).collect()),
        );
    }
    if shared_resources_on_parent {
        pages_dict.set("Resources", Object::Reference(shared_res_id));
    }
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    doc.trailer.set("Root", Object::Reference(catalog_id));

    if mark_encrypted {
        let mut enc = Dictionary::new();
        enc.set("Filter", Object::Name(b"Standard".to_vec()));
        enc.set("V", Object::Integer(2));
        enc.set("R", Object::Integer(3));
        enc.set("Length", Object::Integer(128));
        enc.set("P", Object::Integer(-4));
        enc.set("O", Object::String(vec![0u8; 32], lopdf::StringFormat::Literal));
        enc.set("U", Object::String(vec![0u8; 32], lopdf::StringFormat::Literal));
        let enc_id = doc.add_object(Object::Dictionary(enc));
        doc.trailer.set("Encrypt", Object::Reference(enc_id));
    }

    let mut out = Vec::new();
    doc.save_to(&mut out).expect("serialize test PDF");
    out
}

/// Reloads a stamped PDF via `lopdf`, parses the overlay stream's vector rectangles and `cm` matrix,
/// verifies all corners stay inside the visible page box, applies the viewer's clockwise `/Rotate`
/// transform to rasterize into an upright greyscale image, and decodes the QR payload via `rqrr`.
pub fn decode_qr_from_stamped_pdf_page(pdf_bytes: &[u8], page_num_1based: u32) -> String {
    let doc = Document::load_mem(pdf_bytes).expect("reload stamped PDF");
    let pages = doc.get_pages();
    let page_id: ObjectId = *pages
        .get(&page_num_1based)
        .expect("requested page number exists");

    let (page_box, rotate_raw) = resolve_page_geometry(&doc, page_id);
    let rot = ((rotate_raw % 360) + 360) % 360;

    let page_dict = doc.get_dictionary(page_id).expect("page dict");
    let contents = page_dict.get(b"Contents").expect("page /Contents");
    let arr = match contents {
        Object::Array(a) => a.clone(),
        Object::Reference(id) => match doc.get_object(*id).expect("contents ref") {
            Object::Array(a) => a.clone(),
            _ => vec![Object::Reference(*id)],
        },
        other => panic!("unexpected /Contents type: {other:?}"),
    };
    let last_ref = arr
        .last()
        .and_then(|o| o.as_reference().ok())
        .expect("last /Contents entry must be overlay stream ref");
    let stream = doc
        .get_object(last_ref)
        .expect("overlay stream object")
        .as_stream()
        .expect("overlay is Stream");
    let overlay_bytes = stream
        .decompressed_content()
        .unwrap_or_else(|_| stream.content.clone());
    let overlay_str = String::from_utf8(overlay_bytes).expect("overlay stream is UTF-8");

    let mut cm = [1.0f32, 0.0, 0.0, 1.0, 0.0, 0.0];
    let mut fill_gray: u8 = 0;
    let mut rects: Vec<(f32, f32, f32, f32, u8)> = Vec::new();
    let mut white_badge_w: Option<f32> = None;

    for line in overlay_str.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() == 7 && parts[6] == "cm" {
            for i in 0..6 {
                cm[i] = parts[i].parse::<f32>().expect("cm float");
            }
        } else if trimmed == "1 g" {
            fill_gray = 255;
        } else if trimmed == "0 g" {
            fill_gray = 0;
        } else if (parts.len() == 5 && parts[4] == "re")
            || (parts.len() == 6 && parts[4] == "re" && parts[5] == "f")
        {
            let x: f32 = parts[0].parse().expect("rect x");
            let y: f32 = parts[1].parse().expect("rect y");
            let w: f32 = parts[2].parse().expect("rect w");
            let h: f32 = parts[3].parse().expect("rect h");
            if fill_gray == 255 && white_badge_w.is_none() {
                white_badge_w = Some(w);
            }
            rects.push((x, y, w, h, fill_gray));
        } else if trimmed.starts_with("BT /") && trimmed.contains(" Tf ") {
            // Verify caption fits inside white badge width
            if let Some(bw) = white_badge_w {
                let font_size: f32 = parts[2].parse().expect("caption Tf size");
                if let (Some(l), Some(r)) = (trimmed.find('('), trimmed.rfind(')')) {
                    let literal = &trimmed[l + 1..r];
                    let unescaped = literal
                        .replace("\\(", "(")
                        .replace("\\)", ")")
                        .replace("\\\\", "\\");
                    let est_w = (unescaped.chars().count() as f32) * font_size * 0.60;
                    assert!(
                        est_w <= (bw - 4.0) + 0.5,
                        "caption overflowed badge: est_w={est_w} > bw-4={}",
                        bw - 4.0
                    );
                }
            }
        }
    }

    assert!(!rects.is_empty(), "overlay must contain vector rectangles");

    let bw = page_box.urx - page_box.llx;
    let bh = page_box.ury - page_box.lly;
    let (disp_w, disp_h) = match rot {
        90 | 270 => (bh, bw),
        _ => (bw, bh),
    };

    let scale: f32 = 4.0;
    let img_w = (disp_w * scale).ceil() as usize + 16;
    let img_h = (disp_h * scale).ceil() as usize + 16;
    let mut buf = vec![200u8; img_w * img_h];

    let [a, b_m, c, d, e, f] = cm;
    let map_to_viewer = |u: f32, v: f32| -> (f32, f32) {
        let px = a * u + c * v + e;
        let py = b_m * u + d * v + f;
        assert!(
            px >= page_box.llx - 0.5 && px <= page_box.urx + 0.5,
            "rect X={px} outside page [{}, {}] (rot={rot})",
            page_box.llx,
            page_box.urx
        );
        assert!(
            py >= page_box.lly - 0.5 && py <= page_box.ury + 0.5,
            "rect Y={py} outside page [{}, {}] (rot={rot})",
            page_box.lly,
            page_box.ury
        );
        let dx = px - page_box.llx;
        let dy = py - page_box.lly;
        match rot {
            90 => (dy, dx),
            180 => (bw - dx, dy),
            270 => (bh - dy, bw - dx),
            _ => (dx, bh - dy),
        }
    };

    for (u, v, rw, rh, gray) in rects {
        let corners = [
            map_to_viewer(u, v),
            map_to_viewer(u + rw, v),
            map_to_viewer(u, v + rh),
            map_to_viewer(u + rw, v + rh),
        ];
        let min_x = corners.iter().map(|p| p.0).fold(f32::INFINITY, f32::min);
        let max_x = corners.iter().map(|p| p.0).fold(f32::NEG_INFINITY, f32::max);
        let min_y = corners.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
        let max_y = corners.iter().map(|p| p.1).fold(f32::NEG_INFINITY, f32::max);

        let x0 = ((min_x * scale).round() as isize + 8).clamp(0, img_w as isize - 1) as usize;
        let x1 = ((max_x * scale).round() as isize + 8).clamp(0, img_w as isize) as usize;
        let y0 = ((min_y * scale).round() as isize + 8).clamp(0, img_h as isize - 1) as usize;
        let y1 = ((max_y * scale).round() as isize + 8).clamp(0, img_h as isize) as usize;

        for y in y0..y1 {
            for x in x0..x1 {
                buf[y * img_w + x] = gray;
            }
        }
    }

    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(img_w, img_h, |x, y| buf[y * img_w + x]);
    let grids = prepared.detect_grids();
    assert_eq!(
        grids.len(),
        1,
        "expected exactly 1 scannable QR grid on page {page_num_1based} (rot={rot}), found {}",
        grids.len()
    );
    let (_meta, decoded) = grids[0].decode().expect("rqrr QR decode must succeed");
    decoded
}

pub fn make_test_config(tmp_dir: &Path) -> AppConfig {
    let sink_main = tmp_dir.join("sink_main");
    let sink_alt = tmp_dir.join("sink_alt");

    let mut printers = HashMap::new();
    printers.insert(
        "sink-main".to_string(),
        UpstreamPrinterConfig::FileSink { dir: sink_main },
    );
    printers.insert(
        "sink-alt".to_string(),
        UpstreamPrinterConfig::FileSink { dir: sink_alt },
    );

    let mut queues = HashMap::new();
    queues.insert(
        "main".to_string(),
        QueueConfig {
            display_name: "Test Main Queue".to_string(),
            location: "Lab 1".to_string(),
            info: "Test Queue".to_string(),
            default_target_printer: "sink-main".to_string(),
            raw_tcp_bind: None,
            strict_pdf_only: false,
            non_pdf_policy: NonPdfPolicy::PassThrough,
            default_action: "forward".to_string(),
            default_media: "iso_a4_210x297mm".to_string(),
        },
    );

    AppConfig {
        server: ServerConfig {
            http_bind: "127.0.0.1:0".parse().expect("addr"),
            admin_bind: None,
            public_base_url: "http://127.0.0.1:8631".to_string(),
            trust_proxy_headers: false,
            enable_mdns: false,
        },
        admin: AdminAuthConfig {
            api_token: "test-admin-secret-token-123456".to_string(),
            basic_user: "admin".to_string(),
            basic_password: Some("test-basic-pass-123456".to_string()),
        },
        crypto: CryptoConfig {
            hmac_secret: "test-hmac-secret-key-abcdef123456".to_string(),
        },
        storage: StorageConfig {
            sqlite_path: tmp_dir.join("printguard.db"),
            archive_dir: tmp_dir.join("archive"),
        },
        limits: LimitsConfig::default(),
        qr: QrStampConfig::default(),
        printers,
        queues,
        rules: vec![],
    }
}

pub struct RunningServer {
    pub addr: SocketAddr,
    pub base_url: String,
    pub state: AppState,
    pub shutdown_tx: watch::Sender<bool>,
}

pub async fn spawn_test_server(mut cfg: AppConfig) -> RunningServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral HTTP port");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    cfg.server.public_base_url = base_url.clone();

    let state = AppState::initialize(cfg).await.expect("init state");
    let router = build_public_router(state.clone(), true);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        })
        .await;
    });

    RunningServer {
        addr,
        base_url,
        state,
        shutdown_tx,
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub async fn send_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    send_chunked: bool,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect test server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", addr.port());
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if send_chunked {
        req.push_str("Transfer-Encoding: chunked\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write head");
        let chunk_size = (body.len() / 3).max(1);
        for chunk in body.chunks(chunk_size) {
            let line = format!("{:x}\r\n", chunk.len());
            stream.write_all(line.as_bytes()).await.expect("write chunk len");
            stream.write_all(chunk).await.expect("write chunk data");
            stream.write_all(b"\r\n").await.expect("write chunk crlf");
        }
        stream.write_all(b"0\r\n\r\n").await.expect("write end chunk");
    } else {
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        stream.write_all(req.as_bytes()).await.expect("write head");
        stream.write_all(body).await.expect("write body");
    }
    stream.flush().await.expect("flush req");

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.expect("read resp");

    let split = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response terminator");
    let head = String::from_utf8_lossy(&resp_bytes[..split]);
    let raw_body = &resp_bytes[split + 4..];

    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse()
        .expect("status u16");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked_body(raw_body).expect("decode chunked HTTP response")
    } else {
        raw_body.to_vec()
    };

    HttpResponse {
        status,
        headers,
        body,
    }
}

pub async fn spawn_mock_tcp_printer() -> (SocketAddr, oneshot::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock printer");
    let addr = listener.local_addr().expect("mock printer addr");
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf).await;
            let _ = tx.send(buf);
        }
    });
    (addr, rx)
}
