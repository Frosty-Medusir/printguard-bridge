# PrintGuard Thermal Bridge

A lightweight Python app that turns customer payments and POS orders into
**tamper-evident receipts** (PDF, QR verification link, and 58mm thermal
printout) with a **cashier approval step** before anything prints.

> Zero external dependencies -- uses only Python 3 stdlib and SQLite.

## How It Works (End-to-End Pipeline)

```mermaid
flowchart LR
    subgraph Users["1. Who Uses It"]
        CUST["Customer Phone (/customer)"]
        POS["Cashier Screen (/pos)"]
        EXT["External POS / Gateway"]
    end
    subgraph Bridge["2. Bridge Server (:8765)"]
        API["Web App and Approval Gate"]
        DB[("SQLite Database")]
        SIGN["HMAC-SHA256 Signer"]
        DOC["PDF and Verify Link"]
    end
    subgraph Print["3. Printing (Optional)"]
        PG["PrintGuard (:9100)"]
        UP["Listener (:9102)"]
        PR["Rongta RPP02N-BU"]
    end
    CUST -->|"Pays order"| API
    POS -->|"Prompt / Approve"| API
    EXT -->|"Webhook / POS import"| API
    API <-->|"Dedup and persist"| DB
    API -->|"Sign receipt"| SIGN
    API -->|"PDF and verify URL"| DOC
    API -->|"After approval"| PG
    PG --> UP
    UP -->|"ESC/POS + QR"| PR
```

## Payment and Approval Flow

```mermaid
stateDiagram-v2
    direction LR
    AWAITING_PAYMENT --> PAID: Customer pays
    AWAITING_PAYMENT --> CANCELLED: Cancelled
    PAID --> PENDING_APPROVAL: Cashier popup
    PENDING_APPROVAL --> PROCESSING: Accept and Print
    PENDING_APPROVAL --> REJECTED: Reject (no print)
    PROCESSING --> SENT_TO_PRINTGUARD: Print sent
    PROCESSING --> PRINT_FAILED: Unreachable
    PRINT_FAILED --> PROCESSING: Retry
```

## Try It in 60 Seconds (No Printer Needed)

1. Start in dry-run mode:

```bash
python3 demo_bridge.py --dry-run --pg-port 9102 --listen-port 9102
```

2. Open two browser tabs:
- Cashier screen: http://127.0.0.1:8765/pos
- Customer wallet: http://127.0.0.1:8765/customer

3. Walk through one sale:
- In **Cashier**, add an item and send a payment prompt (example: 0712345678).
- In **Customer**, sign in with that phone number and tap **Pay**.
- In **Cashier**, approve the popup to get a PDF receipt and QR verify link.

## Receipt Verification

Every receipt carries an HMAC-SHA256 signature:
- Valid link: returns **Authentic** (200 OK).
- Modified link (even 1 character): returns **Invalid / Tampered** (403 Forbidden).

## Files Included

| File | Role |
| :--- | :--- |
| demo_bridge.py | Server, SQLite ledger, HMAC signing, PDF export, printer bridge |
| pos.html | Cashier UI (/pos): cart, prompts, approvals, PDFs, history |
| customer.html | Simulated M-Pesa wallet (/customer) for test payments |
| approvals.html | Dedicated approval queue (/approvals), if included |

## External POS Import Example

```bash
curl -X POST http://127.0.0.1:8765/api/pos/import \
  -H "Content-Type: application/json" \
  -d '{"pos_system":"savanna_pos","external_receipt_id":"EXT-1001","merchant":"Savanna POS","total":650,"items":[{"name":"Latte","qty":1,"price":350},{"name":"Croissant","qty":1,"price":300}],"print":false}'
```

Download the PDF by external receipt ID:

```bash
curl -L -o receipt.pdf "http://127.0.0.1:8765/api/pos/savanna_pos/receipts/EXT-1001.pdf?download=1"
```

## Connecting Real Hardware

With PrintGuard running on port 9100 and a 58mm USB-serial printer plugged in:

```bash
python3 demo_bridge.py --port /dev/cu.YOUR_PRINTER --pg-port 9100 --listen-port 9102
```

Raw %PDF- bytes are automatically blocked on port 9102 so binary data never reaches the printhead.

## Demo Limits

- Customer wallet balances are simulated in SQLite (no real M-Pesa money moves).
- Clicking **Reject** stops printing without auto-refunding the simulated balance.
- Fresh .secret and .db files are created automatically on first run and ignored by Git.
