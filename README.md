# PrintGuard Thermal Bridge

A lightweight Python app that turns customer payments and POS orders into
**tamper-evident receipts** (PDF, QR verification link, and 58mm thermal
printout) with a **cashier approval step** before anything prints.

> Zero external dependencies - uses only Python 3 stdlib and SQLite.

## How It Works

```mermaid
graph LR
    CUST[Customer Phone]
    POS[Cashier Screen]
    EXT[External POS]
    API[Bridge Server 8765]
    DB[(SQLite Database)]
    SIGN[HMAC Signer]
    DOC[PDF and Verify Link]
    PG[PrintGuard 9100]
    UP[Listener 9102]
    PR[Rongta Thermal Printer]
    CUST -->|Pays order| API
    POS -->|Prompt or Approve| API
    EXT -->|Webhook or Import| API
    API -->|Save and dedup| DB
    DB -->|State| API
    API -->|Sign receipt| SIGN
    API -->|Generate| DOC
    API -->|After approval| PG
    PG --> UP
    UP -->|ESC POS and QR| PR
```

## Payment and Approval Flow

```mermaid
graph LR
    A[Awaiting Payment] -->|Customer pays| B[Paid]
    A -->|Cancel| C[Cancelled]
    B -->|Queue popup| D[Pending Approval]
    D -->|Accept and Print| E[Processing]
    D -->|Reject no print| F[Rejected]
    E -->|Sent OK| G[Sent to PrintGuard]
    E -->|Unreachable| H[Print Failed]
    H -->|Retry| E
```

## Try It in 60 Seconds

1. Start in dry-run mode (no printer needed):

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
- Modified link: returns **Invalid / Tampered** (403 Forbidden).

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
