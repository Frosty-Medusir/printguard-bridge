# PrintGuard and Thermal Bridge

End-to-end print management and receipt verification pipeline combining:
- **PrintGuard (`printguard/`):** Standalone pure-Rust network print-management gateway (IPP RFC 8010/8011, RAW TCP 9100+ with HP PJL, vector PDF QR stamping via `lopdf` and `qrcode`, policy/quarantine engine, Admin Dashboard on `:8631`, and `#![forbid(unsafe_code)]`).
- **Thermal Bridge (`demo_bridge.py`):** Zero-dependency Python 3 + SQLite companion service (`/pos`, `/customer`, `/approvals`, external POS import, wrapped PDF export, and ESC/POS + `GS ( k` QR driver for 58mm USB-serial thermal printers).

## System Pipeline

```mermaid
graph LR
    CUST[Customer Phone] -->|Pays order| BRIDGE[Python Bridge 8765]
    POS[Cashier Screen] -->|Prompt or Approve| BRIDGE
    EXT[External POS] -->|Webhook or Import| BRIDGE
    WS[Workstations] -->|IPP 631 or TCP 9100| PG[PrintGuard Rust 9100]
    ADM[Admin Dashboard 8631] -->|Policies and release| PG
    BRIDGE -->|Save and HMAC sign| BDB[(Bridge SQLite)]
    BRIDGE -->|Export| DOC[PDF and Verify Link]
    BRIDGE -->|HP PJL TCP 9100| PG
    PG -->|Audit and archive| PGDB[(PrintGuard SQLite)]
    PG -->|Forward TCP 9102| UP[Bridge Listener 9102]
    UP -->|ESC POS and QR| PR[Thermal Printer]
```

## Payment, Approval and Policy Flow

```mermaid
graph LR
    A[Awaiting Payment] -->|Customer pays| B[Paid]
    A -->|Cancel| C[Cancelled]
    B -->|Queue popup| D[Pending Approval]
    D -->|Accept and Print| E[Processing]
    D -->|Reject no print| F[Rejected]
    E -->|Send to PrintGuard 9100| G[PrintGuard Policy]
    G -->|Hold| H[Quarantine Review]
    G -->|Block| I[Blocked]
    H -->|Release| J[Forward to 9102]
    G -->|Forward| J
    J -->|Dry run or USB| K[Printed and Archived]
    E -->|Port 9100 unreachable| L[Print Failed]
    L -->|Retry| E
```

## Repository Structure

| Path | Role |
| :--- | :--- |
| `printguard/` | Pure-Rust PrintGuard gateway (`Cargo.toml`, `Cargo.lock`, `config.example.toml`, `src/`, `tests/`) |
| `demo_bridge.py` | Python 3 stdlib + SQLite bridge (`:8765` web/API, `:9102` upstream listener) |
| `pos.html` | Cashier UI (`/pos`): menu, cart, payment prompts, approval popup, PDF/TXT downloads, history |
| `customer.html` | Simulated customer M-Pesa wallet (`/customer`) |
| `approvals.html` | Dedicated approval queue (`/approvals`) |

## Quick Start (Full Rust and Python Pipeline)

### Terminal 1: Start PrintGuard (Rust Gateway)

```bash
cd printguard
cp config.example.toml printguard.toml
export PRINTGUARD_ADMIN_TOKEN="$(openssl rand -hex 32)"
export PRINTGUARD_HMAC_SECRET="$(openssl rand -hex 32)"
CARGO_BUILD_JOBS=2 cargo build --release
./target/release/printguard --config printguard.toml
```

Make sure your queue upstream in `printguard.toml` points to `socket://127.0.0.1:9102` when routing receipts into `demo_bridge.py`.
Open the Admin Dashboard at `http://localhost:8631/admin` (HTTP Basic Auth user `admin` and password `PRINTGUARD_ADMIN_TOKEN`, or `Authorization: Bearer <token>`).

### Terminal 2: Start the Thermal Bridge (Python)

Dry-run through PrintGuard (no physical printer needed):

```bash
python3 demo_bridge.py --dry-run --pg-port 9100 --listen-port 9102
```

Live with a 58mm USB-serial thermal printer (macOS example):

```bash
python3 demo_bridge.py --port /dev/cu.YOUR_PRINTER --pg-port 9100 --listen-port 9102
```

Optional UI-only loopback without PrintGuard:

```bash
python3 demo_bridge.py --dry-run --pg-port 9102 --listen-port 9102
```

Open `http://127.0.0.1:8765/pos` and `http://127.0.0.1:8765/customer`, send a payment prompt (example: `0712345678`), pay in Customer, and approve in Cashier.

## Key PrintGuard Capabilities

- **Dual-Protocol Ingress:** IPP RFC 8010/8011 (`POST /ipp/print/{queue}`, `/printers/{queue}`) and RAW TCP `9100+` with HP PJL parsing and lossless re-wrapping.
- **Pure-Rust Vector PDF QR Stamping:** `lopdf` + `qrcode` with 4-module quiet zone, `/CropBox`, `/MediaBox`, `/Rotate` (`0`/`90`/`180`/`270`), unbalanced CTM handling, and non-PDF passthrough.
- **HMAC-SHA256 Verification:** `GET /verify/{job_id}?sig={hmac}` with constant-time checking (`subtle`).
- **Audit Ledger and Policy Engine:** WAL SQLite (`jobs`, `job_events`, `routing_rules`, `queue_overrides`, `admin_events`, `ipp_job_seq`), atomic `YYYY/MM/DD/` archival, and `forward`/`redirect`/`hold`/`block` rules.
- **Upstream Backends:** `raw_tcp` (`socket://host:port`), `ipp`, and `file_sink`.

## External POS Import Example

```bash
curl -X POST http://127.0.0.1:8765/api/pos/import \
  -H "Content-Type: application/json" \
  -d '{"pos_system":"savanna_pos","external_receipt_id":"EXT-1001","merchant":"Savanna POS","total":650,"items":[{"name":"Latte","qty":1,"price":350},{"name":"Croissant","qty":1,"price":300}],"print":false}'
```

Download the PDF by external ID:

```bash
curl -L -o receipt.pdf "http://127.0.0.1:8765/api/pos/savanna_pos/receipts/EXT-1001.pdf?download=1"
```

## Tests and Checks

```bash
cd printguard
CARGO_BUILD_JOBS=2 cargo test
CARGO_BUILD_JOBS=2 cargo clippy --all-targets
```

## Notes and Demo Limits

- Raw and PJL-wrapped `%PDF-` bytes are blocked on port `9102` so binary PDF data never reaches a thermal printhead.
- Customer wallet balances in `/customer` are simulated in SQLite (no real M-Pesa money moves); clicking **Reject** stops receipt printing without auto-refunding.
- Keep `printguard.toml`, `data/`, `target/`, `*.db`, and `*.secret` out of Git (already excluded by `.gitignore`).
