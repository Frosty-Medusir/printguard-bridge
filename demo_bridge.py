#!/usr/bin/env python3
"""PrintGuard <-> Rongta RPP02N-BU bridge + /pos + /customer + wallets + POS import/PDF."""

import argparse
import base64
import binascii
import glob
import hashlib
import hmac
import html
import json
import math
import os
import secrets
import socket
import socketserver
import sqlite3
import sys
import termios
import threading
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

WIDTH_COLS = 32
MAX_JOB_BYTES = 2 * 1024 * 1024
DEFAULT_DEMO_BALANCE = 5000.0
UEL = b"\x1b%-12345X"
DB_LOCK = threading.Lock()
PRINTER_LOCK = threading.Lock()

BAUD_MAP = {
    9600: termios.B9600,
    19200: termios.B19200,
    38400: termios.B38400,
    57600: termios.B57600,
    115200: termios.B115200,
}

POS_SYSTEM_ALIASES: Dict[str, str] = {
    "pos": "Native POS",
    "savanna": "Savanna POS",
    "savanna_pos": "Savanna POS",
    "mpesa_tap": "M-Pesa Tap & Pay",
    "generic_json": "POS Import",
    "webhook": "Payment Webhook",
}

CONFIG: Dict[str, object] = {
    "port": None,
    "baud": 9600,
    "dry_run": False,
    "auto_approve": False,
    "db_path": "demo_receipts.db",
    "secret": b"",
    "webhook_secret": "",
    "approval_token": "",
    "base_url": "http://127.0.0.1:8765",
    "pg_host": "127.0.0.1",
    "pg_port": 9100,
    "chunk_size": 256,
    "delay": 0.03,
}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
POS_PATH = os.path.join(BASE_DIR, "pos.html")
CUSTOMER_PATH = os.path.join(BASE_DIR, "customer.html")
APPROVALS_PATH = os.path.join(BASE_DIR, "approvals.html")


class ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def normalize_phone(raw: object) -> str:
    """Normalize Kenyan numbers like 0712345678 / 0112345678 / +254712345678 -> 254XXXXXXXXX."""
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    if digits.startswith("0") and len(digits) == 10:
        return "254" + digits[1:]
    if len(digits) == 9 and digits[0] in ("7", "1"):
        return "254" + digits
    return digits


def is_valid_phone(phone: str) -> bool:
    return phone.isdigit() and 9 <= len(phone) <= 15


def sanitize_qr_url(raw_url: object, fallback: str) -> str:
    s = str(raw_url or "").strip()
    if s.startswith(("http://", "https://")) and len(s) <= 260 and "\n" not in s and "\r" not in s:
        return s
    return fallback


def load_or_create_secret(db_path: str) -> bytes:
    env_secret = os.environ.get("DEMO_HMAC_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    secret_path = db_path + ".secret"
    if os.path.exists(secret_path):
        with open(secret_path, "rb") as fh:
            data = fh.read().strip()
            if data:
                return data
    new_secret = secrets.token_hex(32).encode("ascii")
    with open(secret_path, "wb") as fh:
        fh.write(new_secret)
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return new_secret


def init_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS receipts (
                job_id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                merchant TEXT NOT NULL,
                items_json TEXT NOT NULL,
                total REAL NOT NULL,
                currency TEXT NOT NULL,
                payment_method TEXT NOT NULL DEFAULT '',
                customer_phone TEXT NOT NULL DEFAULT '',
                hmac_sig TEXT NOT NULL,
                verify_url TEXT NOT NULL,
                created_at TEXT NOT NULL,
                print_count INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        r_cols = {row[1] for row in conn.execute("PRAGMA table_info(receipts)").fetchall()}
        if "payment_method" not in r_cols:
            conn.execute("ALTER TABLE receipts ADD COLUMN payment_method TEXT NOT NULL DEFAULT ''")
        if "customer_phone" not in r_cols:
            conn.execute("ALTER TABLE receipts ADD COLUMN customer_phone TEXT NOT NULL DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS external_receipts (
                pos_system TEXT NOT NULL,
                external_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                PRIMARY KEY (pos_system, external_id)
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS payment_events (
                tx_id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                amount REAL NOT NULL,
                currency TEXT NOT NULL,
                provider TEXT NOT NULL,
                status TEXT NOT NULL,
                job_id TEXT NOT NULL DEFAULT '',
                received_at TEXT NOT NULL,
                payload_json TEXT NOT NULL DEFAULT '{}',
                decided_at TEXT NOT NULL DEFAULT ''
            )
            """
        )
        p_cols = {row[1] for row in conn.execute("PRAGMA table_info(payment_events)").fetchall()}
        if "payload_json" not in p_cols:
            conn.execute("ALTER TABLE payment_events ADD COLUMN payload_json TEXT NOT NULL DEFAULT '{}'")
        if "decided_at" not in p_cols:
            conn.execute("ALTER TABLE payment_events ADD COLUMN decided_at TEXT NOT NULL DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS wallets (
                phone TEXT PRIMARY KEY,
                display_name TEXT NOT NULL DEFAULT '',
                balance REAL NOT NULL DEFAULT 5000.0,
                currency TEXT NOT NULL DEFAULT 'KES',
                updated_at TEXT NOT NULL
            )
            """
        )
        w_cols = {row[1] for row in conn.execute("PRAGMA table_info(wallets)").fetchall()}
        if "display_name" not in w_cols:
            conn.execute("ALTER TABLE wallets ADD COLUMN display_name TEXT NOT NULL DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS checkout_prompts (
                prompt_id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                merchant TEXT NOT NULL,
                phone TEXT NOT NULL,
                items_json TEXT NOT NULL,
                amount REAL NOT NULL,
                currency TEXT NOT NULL,
                status TEXT NOT NULL,
                tx_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def compute_sig(
    secret: bytes,
    job_id: str,
    order_id: str,
    merchant: str,
    total: float,
    currency: str,
    created_at: str,
) -> str:
    payload = f"{job_id}|{order_id}|{merchant}|{total:.2f}|{currency}|{created_at}"
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def fmt_pair(left: str, right: str, width: int = WIDTH_COLS) -> str:
    left = str(left)
    right = str(right)
    if len(right) >= width:
        return f"{left[:width]}\n{right.rjust(width)}"
    space = width - len(left) - len(right)
    if space < 1:
        left = left[: max(0, width - len(right) - 1)]
        space = 1
    return f"{left}{' ' * space}{right}"


def to_ascii(text: str) -> bytes:
    return text.encode("ascii", errors="replace")


def escpos_qr(url: str) -> bytes:
    data = to_ascii(url)
    module_size = 6 if len(data) <= 85 else 5
    length = len(data) + 3
    p_l = length & 0xFF
    p_h = (length >> 8) & 0xFF
    return b"".join(
        [
            b"\x1d\x28\x6b\x04\x00\x31\x41\x32\x00",
            bytes([0x1D, 0x28, 0x6B, 0x03, 0x00, 0x31, 0x43, module_size]),
            b"\x1d\x28\x6b\x03\x00\x31\x45\x31",
            bytes([0x1D, 0x28, 0x6B, p_l, p_h, 0x31, 0x50, 0x30]) + data,
            b"\x1d\x28\x6b\x03\x00\x31\x51\x30",
        ]
    )


def build_receipt_text_and_preview(record: Dict[str, object], qr_override: str = "") -> Tuple[str, str]:
    merchant = str(record["merchant"])[:WIDTH_COLS]
    order_id = str(record["order_id"])
    job_id = str(record["job_id"])
    currency = str(record["currency"])
    payment_method = str(record.get("payment_method") or "").strip()
    customer_phone = str(record.get("customer_phone") or "").strip()
    total = float(record["total"])
    created_at = str(record["created_at"])
    verify_url = sanitize_qr_url(qr_override, str(record["verify_url"]))
    items = record["items"]  # type: ignore[assignment]

    sep = "-" * WIDTH_COLS
    lines: List[str] = [
        merchant.center(WIDTH_COLS),
        "VERIFIED RECEIPT".center(WIDTH_COLS),
        sep,
        fmt_pair("Order:", order_id),
        fmt_pair("Ref:", job_id),
    ]
    if payment_method:
        lines.append(fmt_pair("Payment:", payment_method))
    if customer_phone:
        lines.append(fmt_pair("Phone:", customer_phone))
    lines.extend([created_at, sep])

    for item in items:
        name = str(item.get("name", "Item"))
        qty = float(item.get("qty", 1))
        qty_str = str(int(qty)) if qty.is_integer() else f"{qty:.2f}"
        price = float(item.get("price", 0.0))
        line_total = qty * price
        left = f"{qty_str}x {name}"
        right = f"{line_total:,.2f}"
        if len(left) + 1 + len(right) <= WIDTH_COLS:
            lines.append(fmt_pair(left, right))
        else:
            lines.append(name[:WIDTH_COLS])
            lines.append(fmt_pair(f"  {qty_str} x {price:,.2f}", right))

    lines.append(sep)
    lines.append(fmt_pair("TOTAL", f"{currency} {total:,.2f}"))
    lines.append(sep)
    lines.append("Scan to verify receipt:".center(WIDTH_COLS))
    lines.append(f"[[QR:{verify_url}]]")
    lines.append(f"ID: {job_id}".center(WIDTH_COLS))
    lines.append("Thank you!".center(WIDTH_COLS))

    wire_text = "\n".join(lines) + "\n"
    pg_target = f"{CONFIG['pg_host']}:{CONFIG['pg_port']}"
    preview = "\n".join(
        line.replace(f"[[QR:{verify_url}]]", f"[QR: {verify_url}]") for line in lines
    )
    preview += f"\n\n(Routed via PrintGuard {pg_target})"
    return wire_text, preview


def _pdf_escape(text: str) -> str:
    ascii_only = text.encode("ascii", errors="replace").decode("ascii")
    return ascii_only.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_receipt_pdf(record: Dict[str, object], qr_url: str) -> bytes:
    """Generate a valid PDF 1.4 receipt sized to fit all lines, full QR URL, and HMAC."""
    width = 220
    margin = 14
    title_cols = 30  # 10pt Courier (~6.0pt/char) -> 180pt max
    body_cols = 38   # 8pt Courier  (~4.8pt/char) -> 182.4pt max
    small_cols = 44  # 7pt Courier  (~4.2pt/char) -> 184.8pt max
    sep = "-" * body_cols

    def wrap_line(text: str, max_cols: int) -> List[str]:
        s = str(text)
        if len(s) <= max_cols:
            return [s]
        out: List[str] = []
        while len(s) > max_cols:
            cut = s.rfind(" ", 0, max_cols + 1)
            if cut <= 0:
                cut = max_cols
            out.append(s[:cut].rstrip())
            s = s[cut:].lstrip() if cut < len(s) and s[cut] == " " else s[cut:]
        if s:
            out.append(s)
        return out

    # Each tuple: (text, font_size, line_gap)
    styled_lines: List[Tuple[str, int, int]] = []
    for line in wrap_line(str(record["merchant"]), title_cols):
        styled_lines.append((line, 10, 13))
    styled_lines.append(("VERIFIED RECEIPT", 8, 12))
    styled_lines.append((sep, 8, 11))

    meta_lines = [
        f"Order ID : {record['order_id']}",
        f"Receipt  : {record['job_id']}",
        f"Date     : {record['created_at']}",
    ]
    if record.get("payment_method"):
        meta_lines.append(f"Payment  : {record['payment_method']}")
    if record.get("customer_phone"):
        meta_lines.append(f"Phone    : {record['customer_phone']}")
    for raw in meta_lines:
        for line in wrap_line(raw, body_cols):
            styled_lines.append((line, 8, 11))
    styled_lines.append((sep, 8, 11))

    items = record.get("items")  # type: ignore[assignment]
    item_list = items if isinstance(items, list) else []
    currency = str(record["currency"])
    for item in item_list:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "Item"))
        qty = float(item.get("qty", 1))
        price = float(item.get("price", 0.0))
        qty_s = str(int(qty)) if qty.is_integer() else f"{qty:.2f}"
        left = f"{qty_s}x {name}"
        right = f"{qty * price:,.2f}"
        if len(left) + 1 + len(right) <= body_cols:
            styled_lines.append((fmt_pair(left, right, body_cols), 8, 11))
        else:
            for line in wrap_line(name, body_cols):
                styled_lines.append((line, 8, 11))
            styled_lines.append((fmt_pair(f"  {qty_s} x {price:,.2f}", right, body_cols), 8, 11))

    styled_lines.append((sep, 8, 11))
    styled_lines.append((fmt_pair("TOTAL:", f"{currency} {float(record['total']):,.2f}", body_cols), 8, 12))
    styled_lines.append((fmt_pair("Prints:", str(record["print_count"]), body_cols), 8, 11))
    styled_lines.append((sep, 8, 11))
    styled_lines.append(("QR / Verify Target:", 8, 10))
    for line in wrap_line(qr_url, small_cols):
        styled_lines.append((line, 7, 10))
    for line in wrap_line(f"HMAC Sig : {record['hmac_sig']}", small_cols):
        styled_lines.append((line, 7, 10))

    top_pad = 24
    bottom_pad = 22
    height = max(240, top_pad + sum(gap for _, _, gap in styled_lines) + bottom_pad)
    y = height - top_pad
    ops = ["BT"]
    for text, font_size, gap in styled_lines:
        ops.append(f"/F1 {font_size} Tf")
        ops.append(f"1 0 0 1 {margin} {y} Tm ({_pdf_escape(text)}) Tj")
        y -= gap
    ops.append("ET")
    stream = ("\n".join(ops) + "\n").encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".encode("ascii"),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"endstream\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)

def build_pending_preview(
    merchant: str,
    order_id: str,
    provider: str,
    tx_id: str,
    currency: str,
    amount: float,
    items: List[Dict[str, object]],
    received_at: str,
    customer_phone: str = "",
) -> str:
    sep = "-" * WIDTH_COLS
    lines: List[str] = [
        merchant[:WIDTH_COLS].center(WIDTH_COLS),
        "AWAITING APPROVAL".center(WIDTH_COLS),
        sep,
        fmt_pair("Order:", order_id),
        fmt_pair("Payment:", f"{provider} {tx_id}"[:23]),
    ]
    if customer_phone:
        lines.append(fmt_pair("Phone:", customer_phone))
    lines.extend([received_at, sep])
    for item in items:
        name = str(item.get("name", "Item"))
        try:
            qty = float(item.get("qty", 1))
            price = float(item.get("price", 0.0))
        except (TypeError, ValueError):
            qty, price = 1.0, 0.0
        qty_str = str(int(qty)) if qty.is_integer() else f"{qty:.2f}"
        line_total = qty * price
        left = f"{qty_str}x {name}"
        right = f"{line_total:,.2f}"
        if len(left) + 1 + len(right) <= WIDTH_COLS:
            lines.append(fmt_pair(left, right))
        else:
            lines.append(name[:WIDTH_COLS])
            lines.append(fmt_pair(f"  {qty_str} x {price:,.2f}", right))
    lines.append(sep)
    lines.append(fmt_pair("TOTAL", f"{currency} {amount:,.2f}"))
    lines.append(sep)
    lines.append("[QR generated on Accept]".center(WIDTH_COLS))
    return "\n".join(lines)


def wrap_pjl(job_name: str, username: str, body_text: str) -> bytes:
    safe_job = "".join(ch for ch in job_name if 32 <= ord(ch) < 127 and ch != '"')[:48] or "receipt"
    safe_user = "".join(ch for ch in username if 32 <= ord(ch) < 127 and ch != '"')[:32] or "pos-demo"
    body_bytes = to_ascii(body_text.replace("\r\n", "\n").replace("\n", "\r\n"))
    header = (
        UEL
        + f'@PJL JOB NAME = "{safe_job}"\r\n'.encode("ascii")
        + f'@PJL SET USERNAME = "{safe_user}"\r\n'.encode("ascii")
        + b"@PJL ENTER LANGUAGE = TEXT\r\n"
    )
    trailer = b"\r\n" + UEL + b"@PJL EOJ\r\n" + UEL
    return header + body_bytes + trailer


def strip_pjl(raw: bytes) -> bytes:
    data = raw.replace(UEL, b"\n")
    lines = data.splitlines(keepends=True)
    while lines and (
        lines[0].strip(b" \t\r\n\x00") == b""
        or lines[0].lstrip(b" \t\x00").upper().startswith(b"@PJL")
    ):
        lines.pop(0)
    while lines and (
        lines[-1].strip(b" \t\r\n\x00") == b""
        or lines[-1].lstrip(b" \t\x00").upper().startswith(b"@PJL")
    ):
        lines.pop()
    return b"".join(lines)


def send_to_printguard(pg_bytes: bytes) -> Tuple[bool, Optional[str]]:
    host = str(CONFIG["pg_host"])
    port = int(CONFIG["pg_port"])  # type: ignore[arg-type]
    try:
        with socket.create_connection((host, port), timeout=5.0) as sock:
            sock.sendall(pg_bytes)
        print(f"[TO PRINTGUARD] Sent {len(pg_bytes)} PJL bytes -> {host}:{port}")
        return True, None
    except OSError as exc:
        print(f"[TO PRINTGUARD ERROR] {host}:{port} -> {exc}", file=sys.stderr)
        return False, str(exc)


def render_escpos_from_body(body_bytes: bytes) -> bytes:
    text = body_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    out = bytearray(b"\x1b\x40")
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("[[QR:") and stripped.endswith("]]"):
            url = stripped[5:-2].strip()
            out += b"\x1b\x61\x01\n" + escpos_qr(url) + b"\n\x1b\x61\x00"
        elif line.startswith("TOTAL "):
            out += b"\x1b\x45\x01" + to_ascii(line + "\n") + b"\x1b\x45\x00"
        else:
            out += to_ascii(line + "\n")
    out += b"\n\n\n\n"
    return bytes(out)


def write_to_printer(
    port: str,
    data: bytes,
    baud: int = 9600,
    chunk_size: int = 256,
    delay: float = 0.03,
) -> None:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    configured_tty = False
    try:
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[2] = (
                (attrs[2] & ~(termios.CSIZE | termios.PARENB | termios.CSTOPB))
                | termios.CS8
                | termios.CREAD
                | termios.CLOCAL
            )
            attrs[3] = 0
            baud_const = BAUD_MAP.get(baud, termios.B9600)
            attrs[4] = baud_const
            attrs[5] = baud_const
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 10
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
            configured_tty = True
        except termios.error:
            pass

        for idx in range(0, len(data), chunk_size):
            chunk = data[idx : idx + chunk_size]
            view = memoryview(chunk)
            written = 0
            while written < len(chunk):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Zero bytes written to serial device")
                written += n
            time.sleep(delay)

        if configured_tty:
            try:
                termios.tcdrain(fd)
            except termios.error:
                pass
    finally:
        os.close(fd)


def dispatch_to_thermal(escpos_bytes: bytes) -> None:
    if CONFIG["dry_run"]:
        print(f"[UPSTREAM DRY-RUN] PrintGuard delivered job -> would print {len(escpos_bytes)} ESC/POS bytes.")
        return
    port = str(CONFIG["port"])
    baud = int(CONFIG["baud"])  # type: ignore[arg-type]
    chunk_size = int(CONFIG["chunk_size"])  # type: ignore[arg-type]
    delay = float(CONFIG["delay"])  # type: ignore[arg-type]
    with PRINTER_LOCK:
        try:
            write_to_printer(port, escpos_bytes, baud=baud, chunk_size=chunk_size, delay=delay)
            print(f"[UPSTREAM PRINTED] Sent {len(escpos_bytes)} ESC/POS bytes to {port}.")
        except OSError as exc:
            print(f"[UPSTREAM PRINTER ERROR] {port}: {exc}", file=sys.stderr)


class PrintGuardUpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        buf = bytearray()
        truncated = False
        try:
            while True:
                chunk = self.request.recv(4096)
                if not chunk:
                    break
                if len(buf) + len(chunk) > MAX_JOB_BYTES:
                    truncated = True
                    break
                buf.extend(chunk)
        except socket.timeout:
            pass

        if truncated:
            print(
                f"[UPSTREAM] Dropped oversized job (> {MAX_JOB_BYTES} bytes) from {self.client_address[0]}.",
                file=sys.stderr,
            )
            return
        if not buf:
            return

        print(f"[FROM PRINTGUARD] Received {len(buf)} bytes from {self.client_address[0]}.")
        raw = bytes(buf)
        if raw.lstrip().startswith(b"%PDF-"):
            print("[UPSTREAM] Skipped raw PDF payload — thermal printer expects text/receipt jobs, not PDF bytes.")
            return
        body = strip_pjl(raw)
        if body.lstrip().startswith(b"%PDF-"):
            print("[UPSTREAM] Skipped PJL-wrapped PDF payload — thermal printer expects text/receipt jobs.")
            return
        if not body.strip():
            print("[UPSTREAM] Ignored empty payload after PJL stripping.")
            return

        escpos_bytes = render_escpos_from_body(body)
        dispatch_to_thermal(escpos_bytes)


def parse_items_and_total(
    raw_items: object, raw_total: object = None
) -> Tuple[List[Dict[str, object]], float]:
    items: List[Dict[str, object]] = []
    computed_total = 0.0
    if isinstance(raw_items, list) and raw_items:
        for row in raw_items:
            if not isinstance(row, dict):
                continue
            name = str(row.get("name") or "Item").strip() or "Item"
            qty = float(row.get("qty", 1))
            price = float(row.get("price", 0.0))
            if not (math.isfinite(qty) and math.isfinite(price)) or qty <= 0 or price < 0:
                raise ValueError("Item qty must be > 0 and price must be >= 0")
            items.append({"name": name, "qty": qty, "price": round(price, 2)})
            computed_total += qty * price

    if raw_total is not None and str(raw_total).strip() != "":
        total = round(float(raw_total), 2)
    else:
        total = round(computed_total, 2)

    if not math.isfinite(total) or total <= 0:
        raise ValueError("Order total must be a positive number")

    if not items:
        items = [{"name": "Sale Total", "qty": 1, "price": total}]

    return items, total


def format_receipt_row(row: sqlite3.Row) -> Dict[str, object]:
    sig = str(row["hmac_sig"])
    verify_url = str(row["verify_url"])
    job_id = str(row["job_id"])
    base_part = verify_url.split("?sig=")[0]
    bad_char = "0" if sig[0] != "0" else "1"
    keys = row.keys()
    base_url = str(CONFIG["base_url"]).rstrip("/")
    return {
        "job_id": job_id,
        "order_id": row["order_id"],
        "merchant": row["merchant"],
        "items": json.loads(row["items_json"]),
        "total": row["total"],
        "currency": row["currency"],
        "payment_method": row["payment_method"] if "payment_method" in keys else "",
        "customer_phone": row["customer_phone"] if "customer_phone" in keys else "",
        "hmac_sig": sig,
        "verify_url": verify_url,
        "tampered_url": f"{base_part}?sig={bad_char}{sig[1:]}",
        "pdf_url": f"{base_url}/receipt/{job_id}.pdf?download=1",
        "txt_url": f"{base_url}/receipt/{job_id}.txt",
        "created_at": row["created_at"],
        "print_count": row["print_count"],
    }


def create_and_save_receipt(payload: Dict[str, object]) -> Dict[str, object]:
    merchant = str(payload.get("merchant") or "Savanna Coffee Demo").strip()[:48]
    order_id = str(payload.get("order_id") or f"ORD-{int(time.time()) % 100000}").strip()[:32]
    currency = str(payload.get("currency") or "KES").strip()[:6]
    payment_method = str(payload.get("payment_method") or "").strip()[:23]
    customer_phone = normalize_phone(payload.get("customer_phone") or "")
    items, total = parse_items_and_total(payload.get("items"), payload.get("total"))

    job_id = uuid.uuid4().hex[:8]
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    secret = CONFIG["secret"]  # type: ignore[assignment]
    sig = compute_sig(secret, job_id, order_id, merchant, total, currency, created_at)
    base_url = str(CONFIG["base_url"]).rstrip("/")
    default_verify_url = f"{base_url}/verify/{job_id}?sig={sig}"
    verify_url = sanitize_qr_url(payload.get("qr_url"), default_verify_url)
    bad_char = "0" if sig[0] != "0" else "1"
    tampered_url = f"{base_url}/verify/{job_id}?sig={bad_char}{sig[1:]}"

    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.execute(
                """
                INSERT INTO receipts
                (job_id, order_id, merchant, items_json, total, currency, payment_method, customer_phone, hmac_sig, verify_url, created_at, print_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    job_id,
                    order_id,
                    merchant,
                    json.dumps(items),
                    total,
                    currency,
                    payment_method,
                    customer_phone,
                    sig,
                    verify_url,
                    created_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    return {
        "job_id": job_id,
        "order_id": order_id,
        "merchant": merchant,
        "items": items,
        "total": total,
        "currency": currency,
        "payment_method": payment_method,
        "customer_phone": customer_phone,
        "hmac_sig": sig,
        "verify_url": verify_url,
        "tampered_url": tampered_url,
        "pdf_url": f"{base_url}/receipt/{job_id}.pdf?download=1",
        "txt_url": f"{base_url}/receipt/{job_id}.txt",
        "created_at": created_at,
        "print_count": 1,
    }


def fetch_receipt(job_id: str) -> Optional[Dict[str, object]]:
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM receipts WHERE job_id = ?", (job_id,)).fetchone()
        finally:
            conn.close()
    if not row:
        return None
    return format_receipt_row(row)


def list_receipts(limit: int = 30) -> List[Dict[str, object]]:
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM receipts ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        finally:
            conn.close()
    out: List[Dict[str, object]] = []
    for row in rows:
        rec = format_receipt_row(row)
        _wt, preview = build_receipt_text_and_preview(rec)
        rec["preview"] = preview
        out.append(rec)
    return out


def increment_print_count(job_id: str) -> None:
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.execute(
                "UPDATE receipts SET print_count = print_count + 1 WHERE job_id = ?",
                (job_id,),
            )
            conn.commit()
        finally:
            conn.close()


# --- External POS Ingest & Lookup Helpers ---


def normalize_pos_payload(pos_system: str, data: Dict[str, object]) -> Dict[str, object]:
    slug = (pos_system or "generic_json").strip().lower()[:24] or "generic_json"
    label = POS_SYSTEM_ALIASES.get(slug, slug.replace("_", " ").title()[:24])
    raw_items = data.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = data.get("line_items")
    pay_raw = str(data.get("payment_method") or data.get("provider") or "PAID").strip()
    pay_label = f"{label} · {pay_raw}"[:23]
    phone_raw = data.get("customer_phone") or data.get("phone") or ""
    total_raw = data.get("total") if data.get("total") is not None else data.get("amount")
    ext_id = str(
        data.get("external_receipt_id") or data.get("external_id") or data.get("receipt_no") or data.get("order_id") or ""
    ).strip()[:48]
    order_id = str(data.get("order_id") or ext_id or f"POS-{int(time.time()) % 100000}").strip()[:32]
    return {
        "pos_system": slug,
        "external_id": ext_id,
        "merchant": str(data.get("merchant") or label).strip()[:48],
        "order_id": order_id,
        "currency": str(data.get("currency") or "KES").strip()[:6],
        "payment_method": pay_label,
        "customer_phone": normalize_phone(phone_raw),
        "items": raw_items,
        "total": total_raw,
        "qr_url": data.get("qr_url") or "",
    }


def import_external_pos_receipt(
    pos_system: str, payload: Dict[str, object], should_print: bool = False
) -> Tuple[int, Dict[str, object]]:
    norm = normalize_pos_payload(pos_system, payload)
    slug = str(norm["pos_system"])
    ext_id = str(norm["external_id"])
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    existing_job_id = ""
    if ext_id:
        with DB_LOCK:
            conn = sqlite3.connect(str(CONFIG["db_path"]))
            try:
                row = conn.execute(
                    "SELECT job_id FROM external_receipts WHERE pos_system = ? AND external_id = ?",
                    (slug, ext_id),
                ).fetchone()
                if row:
                    existing_job_id = str(row[0])
            finally:
                conn.close()

    deduplicated = False
    if existing_job_id:
        record = fetch_receipt(existing_job_id)
        if record is not None:
            deduplicated = True
        else:
            record = create_and_save_receipt(norm)
    else:
        try:
            record = create_and_save_receipt(norm)
        except (ValueError, TypeError) as exc:
            return 400, {"error": f"Invalid POS receipt payload: {exc}"}
        if ext_id:
            with DB_LOCK:
                conn = sqlite3.connect(str(CONFIG["db_path"]))
                try:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO external_receipts (pos_system, external_id, job_id, imported_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (slug, ext_id, str(record["job_id"]), now),
                    )
                    conn.commit()
                finally:
                    conn.close()

    qr_override = sanitize_qr_url(norm.get("qr_url"), str(record["verify_url"]))
    wire_text, preview = build_receipt_text_and_preview(record, qr_override=qr_override)

    printed = False
    pg_err: Optional[str] = None
    if should_print:
        pjl_payload = wrap_pjl(str(record["order_id"]), f"pos-{slug}", wire_text)
        printed, pg_err = send_to_printguard(pjl_payload)
        if printed and deduplicated:
            increment_print_count(str(record["job_id"]))
            record = fetch_receipt(str(record["job_id"])) or record

    body: Dict[str, object] = {
        "status": "deduplicated" if deduplicated else "imported",
        "pos_system": slug,
        "external_id": ext_id,
        "job_id": record["job_id"],
        "order_id": record["order_id"],
        "verify_url": record["verify_url"],
        "tampered_url": record["tampered_url"],
        "pdf_url": record["pdf_url"],
        "txt_url": record["txt_url"],
        "preview": preview,
        "printed": printed,
        "dry_run": bool(CONFIG["dry_run"]),
    }
    if should_print and not printed:
        body["error"] = f"Imported, but PrintGuard unreachable: {pg_err}"
        return 502, body
    return 200, body


def fetch_receipt_by_external_id(pos_system: str, external_id: str) -> Optional[Dict[str, object]]:
    slug = (pos_system or "").strip().lower()[:24]
    ext_id = (external_id or "").strip()[:48]
    if not slug or not ext_id:
        return None
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            row = conn.execute(
                "SELECT job_id FROM external_receipts WHERE pos_system = ? AND external_id = ?",
                (slug, ext_id),
            ).fetchone()
        finally:
            conn.close()
    if not row:
        return None
    return fetch_receipt(str(row[0]))


# --- Simulated M-Pesa Wallet Helpers ---


def get_wallet(phone: str) -> Optional[Dict[str, object]]:
    p = normalize_phone(phone)
    if not is_valid_phone(p):
        return None
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM wallets WHERE phone = ?", (p,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


def login_or_create_wallet(
    phone: str,
    display_name: str = "",
    initial_balance: float = DEFAULT_DEMO_BALANCE,
    currency: str = "KES",
) -> Tuple[bool, Dict[str, object]]:
    p = normalize_phone(phone)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_name = display_name.strip()[:40]
    clean_bal = round(float(initial_balance), 2)
    clean_cur = currency.strip()[:6] or "KES"

    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]), isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM wallets WHERE phone = ?", (p,)).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO wallets (phone, display_name, balance, currency, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (p, clean_name, clean_bal, clean_cur, now),
                )
                row = conn.execute("SELECT * FROM wallets WHERE phone = ?", (p,)).fetchone()
                conn.execute("COMMIT")
                return True, dict(row)

            if clean_name and not str(row["display_name"] or "").strip():
                conn.execute(
                    "UPDATE wallets SET display_name = ?, updated_at = ? WHERE phone = ?",
                    (clean_name, now, p),
                )
                row = conn.execute("SELECT * FROM wallets WHERE phone = ?", (p,)).fetchone()
            conn.execute("COMMIT")
            return False, dict(row)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def topup_wallet(phone: str, delta: float) -> Dict[str, object]:
    p = normalize_phone(phone)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    amount = round(float(delta), 2)

    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]), isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT OR IGNORE INTO wallets (phone, display_name, balance, currency, updated_at)
                VALUES (?, '', ?, 'KES', ?)
                """,
                (p, DEFAULT_DEMO_BALANCE, now),
            )
            conn.execute(
                "UPDATE wallets SET balance = ROUND(balance + ?, 2), updated_at = ? WHERE phone = ?",
                (amount, now, p),
            )
            row = conn.execute("SELECT * FROM wallets WHERE phone = ?", (p,)).fetchone()
            conn.execute("COMMIT")
            return dict(row)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


# --- Checkout Prompt Helpers ---


def format_prompt_row(row: sqlite3.Row) -> Dict[str, object]:
    return {
        "prompt_id": row["prompt_id"],
        "order_id": row["order_id"],
        "merchant": row["merchant"],
        "phone": row["phone"],
        "items": json.loads(row["items_json"]),
        "amount": row["amount"],
        "currency": row["currency"],
        "status": row["status"],
        "tx_id": row["tx_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create_checkout_prompt(
    merchant: str,
    order_id: str,
    phone: str,
    items: List[Dict[str, object]],
    amount: float,
    currency: str,
) -> Dict[str, object]:
    p = normalize_phone(phone)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    prompt_id = f"PRM-{uuid.uuid4().hex[:6].upper()}"

    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]), isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE checkout_prompts
                SET status = 'CANCELLED', updated_at = ?
                WHERE phone = ? AND status = 'AWAITING_PAYMENT'
                """,
                (now, p),
            )
            conn.execute(
                """
                INSERT INTO checkout_prompts
                (prompt_id, order_id, merchant, phone, items_json, amount, currency, status, tx_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'AWAITING_PAYMENT', '', ?, ?)
                """,
                (prompt_id, order_id, merchant, p, json.dumps(items), amount, currency, now, now),
            )
            row = conn.execute(
                "SELECT * FROM checkout_prompts WHERE prompt_id = ?", (prompt_id,)
            ).fetchone()
            conn.execute("COMMIT")
            return format_prompt_row(row)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def get_active_checkout_prompt(
    phone: str = "", prompt_id: str = ""
) -> Optional[Dict[str, object]]:
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            if prompt_id:
                row = conn.execute(
                    "SELECT * FROM checkout_prompts WHERE prompt_id = ?", (prompt_id,)
                ).fetchone()
                return format_prompt_row(row) if row else None
            if phone:
                p = normalize_phone(phone)
                row = conn.execute(
                    """
                    SELECT * FROM checkout_prompts
                    WHERE phone = ? AND status = 'AWAITING_PAYMENT'
                    ORDER BY rowid DESC LIMIT 1
                    """,
                    (p,),
                ).fetchone()
                if row is None:
                    row = conn.execute(
                        """
                        SELECT * FROM checkout_prompts
                        WHERE phone = ? AND status = 'PAID'
                        ORDER BY rowid DESC LIMIT 1
                        """,
                        (p,),
                    ).fetchone()
                return format_prompt_row(row) if row else None

            row = conn.execute(
                """
                SELECT * FROM checkout_prompts
                WHERE status = 'AWAITING_PAYMENT'
                ORDER BY rowid DESC LIMIT 1
                """
            ).fetchone()
            if row is None:
                row = conn.execute(
                    """
                    SELECT * FROM checkout_prompts
                    WHERE status != 'CANCELLED'
                    ORDER BY rowid DESC LIMIT 1
                    """
                ).fetchone()
            return format_prompt_row(row) if row else None
        finally:
            conn.close()


def cancel_checkout_prompt(prompt_id: str) -> Tuple[int, Dict[str, object]]:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]), isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM checkout_prompts WHERE prompt_id = ?", (prompt_id,)
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return 404, {"error": "Prompt not found"}
            if row["status"] == "PAID":
                conn.execute("ROLLBACK")
                return 409, {"error": "Prompt is already paid", "tx_id": row["tx_id"]}
            conn.execute(
                "UPDATE checkout_prompts SET status = 'CANCELLED', updated_at = ? WHERE prompt_id = ?",
                (now, prompt_id),
            )
            updated = conn.execute(
                "SELECT * FROM checkout_prompts WHERE prompt_id = ?", (prompt_id,)
            ).fetchone()
            conn.execute("COMMIT")
            return 200, {"prompt": format_prompt_row(updated)}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def pay_checkout_prompt(
    prompt_id: str, payer_phone_raw: str, provider: str = "M-Pesa"
) -> Tuple[int, Dict[str, object]]:
    """Atomically debit wallet, mark prompt PAID, and queue the payment webhook event."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_provider = provider.strip()[:12] or "M-Pesa"
    auto_approve = bool(CONFIG["auto_approve"])
    tx_id = f"UC{uuid.uuid4().hex[:8].upper()}"

    committed_meta: Optional[Dict[str, object]] = None
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]), isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE")
            prompt_row = conn.execute(
                "SELECT * FROM checkout_prompts WHERE prompt_id = ?", (prompt_id,)
            ).fetchone()
            if prompt_row is None:
                conn.execute("ROLLBACK")
                return 404, {"error": "Payment prompt not found"}

            if prompt_row["status"] == "PAID":
                conn.execute("ROLLBACK")
                return 409, {
                    "error": "This prompt has already been paid",
                    "tx_id": prompt_row["tx_id"],
                }
            if prompt_row["status"] != "AWAITING_PAYMENT":
                conn.execute("ROLLBACK")
                return 409, {"error": f"Prompt is no longer active ({prompt_row['status']})"}

            prompt_phone = str(prompt_row["phone"])
            payer_phone = normalize_phone(payer_phone_raw or prompt_phone)
            if not is_valid_phone(payer_phone):
                conn.execute("ROLLBACK")
                return 400, {"error": "Enter a valid M-Pesa phone number"}
            if prompt_phone and payer_phone != prompt_phone:
                conn.execute("ROLLBACK")
                return 403, {
                    "error": f"This prompt was sent to {prompt_phone}, not {payer_phone}"
                }

            amount = round(float(prompt_row["amount"]), 2)
            currency = str(prompt_row["currency"])
            merchant = str(prompt_row["merchant"])
            order_id = str(prompt_row["order_id"])
            items = json.loads(prompt_row["items_json"])

            conn.execute(
                """
                INSERT OR IGNORE INTO wallets (phone, display_name, balance, currency, updated_at)
                VALUES (?, '', ?, ?, ?)
                """,
                (payer_phone, DEFAULT_DEMO_BALANCE, currency, now),
            )
            cur = conn.execute(
                """
                UPDATE wallets
                SET balance = ROUND(balance - ?, 2), updated_at = ?
                WHERE phone = ? AND ROUND(balance, 2) >= ROUND(?, 2)
                """,
                (amount, now, payer_phone, amount),
            )
            if cur.rowcount == 0:
                w_row = conn.execute(
                    "SELECT * FROM wallets WHERE phone = ?", (payer_phone,)
                ).fetchone()
                conn.execute("ROLLBACK")
                return 402, {
                    "error": f"Insufficient simulated M-Pesa balance ({currency} {float(w_row['balance']):,.2f})",
                    "wallet": dict(w_row),
                }

            conn.execute(
                """
                UPDATE checkout_prompts
                SET status = 'PAID', tx_id = ?, updated_at = ?
                WHERE prompt_id = ?
                """,
                (tx_id, now, prompt_id),
            )

            ev_status = "PROCESSING" if auto_approve else "PENDING_APPROVAL"
            meta = {"merchant": merchant, "items": items, "phone": payer_phone}
            conn.execute(
                """
                INSERT INTO payment_events
                (tx_id, order_id, amount, currency, provider, status, job_id, received_at, payload_json, decided_at)
                VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, '')
                """,
                (tx_id, order_id, amount, currency, clean_provider, ev_status, now, json.dumps(meta)),
            )

            updated_prompt = format_prompt_row(
                conn.execute(
                    "SELECT * FROM checkout_prompts WHERE prompt_id = ?", (prompt_id,)
                ).fetchone()
            )
            updated_wallet = dict(
                conn.execute("SELECT * FROM wallets WHERE phone = ?", (payer_phone,)).fetchone()
            )
            conn.execute("COMMIT")
            committed_meta = {
                "tx_id": tx_id,
                "order_id": order_id,
                "amount": amount,
                "currency": currency,
                "provider": clean_provider,
                "job_id": "",
                "prev_status": "PENDING_APPROVAL",
                "payload_json": json.dumps(meta),
                "prompt": updated_prompt,
                "wallet": updated_wallet,
            }
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    assert committed_meta is not None
    print(
        f"[CHECKOUT -> WEBHOOK] prompt={prompt_id} phone={committed_meta['wallet']['phone']} "
        f"tx_id={tx_id} ({committed_meta['currency']} {committed_meta['amount']:.2f})"
    )

    if auto_approve:
        code, body = dispatch_approved_event(committed_meta)
        body["prompt"] = committed_meta["prompt"]
        body["wallet"] = committed_meta["wallet"]
        return code, body

    return 200, {
        "status": "pending_approval",
        "tx_id": tx_id,
        "prompt": committed_meta["prompt"],
        "wallet": committed_meta["wallet"],
        "approval_url": f"{str(CONFIG['base_url']).rstrip('/')}/pos",
    }


# --- Payment Event / Approval Queue Helpers ---


def register_payment_event(
    tx_id: str,
    order_id: str,
    amount: float,
    currency: str,
    provider: str,
    payload_meta: Dict[str, object],
    auto_approve: bool,
) -> Tuple[str, str, Optional[str]]:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    initial_status = "PROCESSING" if auto_approve else "PENDING_APPROVAL"
    meta_json = json.dumps(payload_meta)

    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            row = conn.execute(
                "SELECT status, job_id FROM payment_events WHERE tx_id = ?",
                (tx_id,),
            ).fetchone()
            if row is None:
                try:
                    conn.execute(
                        """
                        INSERT INTO payment_events
                        (tx_id, order_id, amount, currency, provider, status, job_id, received_at, payload_json, decided_at)
                        VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, '')
                        """,
                        (tx_id, order_id, amount, currency, provider, initial_status, now, meta_json),
                    )
                    conn.commit()
                    return ("claimed_auto" if auto_approve else "queued"), initial_status, None
                except sqlite3.IntegrityError:
                    row = conn.execute(
                        "SELECT status, job_id FROM payment_events WHERE tx_id = ?",
                        (tx_id,),
                    ).fetchone()
                    if row is None:
                        return "duplicate", "PROCESSING", None

            status, job_id = str(row[0]), str(row[1] or "")
            if auto_approve and status == "PRINT_FAILED":
                conn.execute(
                    "UPDATE payment_events SET status = 'PROCESSING', received_at = ? WHERE tx_id = ?",
                    (now, tx_id),
                )
                conn.commit()
                return "claimed_auto", "PROCESSING", (job_id or None)
            return "duplicate", status, (job_id or None)
        finally:
            conn.close()


def claim_event_for_approval(tx_id: str) -> Tuple[str, Optional[Dict[str, object]]]:
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM payment_events WHERE tx_id = ?", (tx_id,)).fetchone()
            if row is None:
                return "not_found", None
            status = str(row["status"])
            info = dict(row)
            if status == "SENT_TO_PRINTGUARD":
                return "already_printed", info
            if status == "REJECTED":
                return "rejected", info
            if status == "PROCESSING":
                return "processing", info
            conn.execute(
                "UPDATE payment_events SET status = 'PROCESSING' WHERE tx_id = ?",
                (tx_id,),
            )
            conn.commit()
            info["prev_status"] = status
            return "claimed", info
        finally:
            conn.close()


def reject_payment_event(tx_id: str) -> Tuple[str, Optional[Dict[str, object]]]:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM payment_events WHERE tx_id = ?", (tx_id,)).fetchone()
            if row is None:
                return "not_found", None
            status = str(row["status"])
            info = dict(row)
            if status not in {"PENDING_APPROVAL", "PRINT_FAILED"}:
                return f"locked:{status}", info
            conn.execute(
                "UPDATE payment_events SET status = 'REJECTED', decided_at = ? WHERE tx_id = ?",
                (now, tx_id),
            )
            conn.commit()
            info["status"] = "REJECTED"
            info["decided_at"] = now
            return "rejected", info
        finally:
            conn.close()


def finish_payment_event(tx_id: str, status: str, job_id: str, set_decided: bool = True) -> None:
    decided_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S") if set_decided else ""
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.execute(
                "UPDATE payment_events SET status = ?, job_id = ?, decided_at = ? WHERE tx_id = ?",
                (status, job_id, decided_at, tx_id),
            )
            conn.commit()
        finally:
            conn.close()


def parse_event_meta(row: Dict[str, object]) -> Tuple[str, List[Dict[str, object]], str]:
    tx_id = str(row["tx_id"])
    amount = float(row["amount"])
    merchant = "Savanna Coffee Demo"
    phone = ""
    items: List[Dict[str, object]] = [{"name": f"Paid ({tx_id})", "qty": 1, "price": amount}]
    raw_meta = str(row.get("payload_json") or "{}")
    try:
        meta = json.loads(raw_meta)
        if isinstance(meta, dict):
            if meta.get("merchant"):
                merchant = str(meta["merchant"]).strip()
            if meta.get("phone"):
                phone = normalize_phone(meta["phone"])
            raw_items = meta.get("items")
            if isinstance(raw_items, list) and raw_items:
                items = [it for it in raw_items if isinstance(it, dict)]
    except json.JSONDecodeError:
        pass
    return merchant, items, phone


def list_payment_events_for_gui() -> Dict[str, object]:
    with DB_LOCK:
        conn = sqlite3.connect(str(CONFIG["db_path"]))
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM payment_events ORDER BY rowid DESC LIMIT 60"
            ).fetchall()
        finally:
            conn.close()

    pending: List[Dict[str, object]] = []
    recent: List[Dict[str, object]] = []
    for r in rows:
        d = dict(r)
        merchant, items, customer_phone = parse_event_meta(d)
        tx_id = str(d["tx_id"])
        order_id = str(d["order_id"])
        currency = str(d["currency"])
        provider = str(d["provider"])
        amount = float(d["amount"])
        status = str(d["status"])
        job_id = str(d.get("job_id") or "")
        received_at = str(d.get("received_at") or "")
        decided_at = str(d.get("decided_at") or "")

        verify_url = ""
        pdf_url = ""
        preview = ""
        if job_id:
            rec = fetch_receipt(job_id)
            if rec:
                verify_url = str(rec["verify_url"])
                pdf_url = str(rec["pdf_url"])
                _wt, preview = build_receipt_text_and_preview(rec)
        if not preview:
            preview = build_pending_preview(
                merchant,
                order_id,
                provider,
                tx_id,
                currency,
                amount,
                items,
                received_at,
                customer_phone,
            )

        item_view = {
            "tx_id": tx_id,
            "order_id": order_id,
            "merchant": merchant,
            "provider": provider,
            "phone": customer_phone,
            "currency": currency,
            "amount": amount,
            "status": status,
            "job_id": job_id,
            "verify_url": verify_url,
            "pdf_url": pdf_url,
            "received_at": received_at,
            "decided_at": decided_at,
            "preview": preview,
        }
        if status == "PENDING_APPROVAL":
            pending.append(item_view)
        else:
            recent.append(item_view)

    return {
        "pending": pending,
        "recent": recent[:25],
        "auto_approve": bool(CONFIG["auto_approve"]),
        "dry_run": bool(CONFIG["dry_run"]),
        "printguard": f"{CONFIG['pg_host']}:{CONFIG['pg_port']}",
    }


def dispatch_approved_event(row_info: Dict[str, object]) -> Tuple[int, Dict[str, object]]:
    tx_id = str(row_info["tx_id"])
    order_id = str(row_info["order_id"])
    amount = float(row_info["amount"])
    currency = str(row_info["currency"])
    provider = str(row_info["provider"])
    existing_job_id = str(row_info.get("job_id") or "")
    prev_status = str(row_info.get("prev_status") or "PENDING_APPROVAL")
    merchant, items, customer_phone = parse_event_meta(row_info)

    record = fetch_receipt(existing_job_id) if existing_job_id else None
    if record is None:
        pay_label = f"{provider} {tx_id}"[:23]
        receipt_payload: Dict[str, object] = {
            "merchant": merchant,
            "order_id": order_id,
            "currency": currency,
            "payment_method": pay_label,
            "customer_phone": customer_phone,
            "total": amount,
            "items": items,
        }
        try:
            record = create_and_save_receipt(receipt_payload)
        except (ValueError, TypeError) as exc:
            finish_payment_event(tx_id, prev_status, existing_job_id, set_decided=False)
            return 400, {"error": f"Invalid receipt fields: {exc}", "tx_id": tx_id}

    wire_text, _preview = build_receipt_text_and_preview(record)
    pjl_payload = wrap_pjl(order_id, f"webhook-{provider}", wire_text)
    ok, err = send_to_printguard(pjl_payload)
    if not ok:
        finish_payment_event(tx_id, "PRINT_FAILED", str(record["job_id"]), set_decided=True)
        return 502, {
            "status": "print_failed",
            "error": f"PrintGuard unreachable: {err}",
            "tx_id": tx_id,
            "job_id": record["job_id"],
            "pdf_url": record["pdf_url"],
        }

    finish_payment_event(tx_id, "SENT_TO_PRINTGUARD", str(record["job_id"]), set_decided=True)
    print(f"[APPROVED -> PRINTGUARD] tx_id={tx_id} ({currency} {amount:.2f}) job_id={record['job_id']}")
    return 200, {
        "status": "sent_to_printguard",
        "tx_id": tx_id,
        "job_id": record["job_id"],
        "verify_url": record["verify_url"],
        "pdf_url": record["pdf_url"],
    }


def is_approval_authorized(headers) -> bool:
    expected = str(CONFIG["approval_token"])
    if not expected:
        return True
    auth = headers.get("Authorization", "").strip()
    if auth.startswith("Bearer "):
        return hmac.compare_digest(auth[7:].strip(), expected)
    if auth.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth[6:].strip(), validate=True).decode("utf-8")
            _user, sep, pwd = decoded.partition(":")
            return bool(sep) and hmac.compare_digest(pwd, expected)
        except (binascii.Error, UnicodeDecodeError):
            return False
    return False


HOME_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>PrintGuard Thermal Bridge</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", sans-serif; background: #f2f2f7; color: #1c1c1e; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: rgba(255,255,255,.9); border: 1px solid rgba(0,0,0,.08); border-radius: 20px; padding: 28px; max-width: 520px; width: 100%; text-align: center; box-shadow: 0 12px 32px rgba(0,0,0,.06); backdrop-filter: blur(20px); }
    h1 { font-size: 20px; margin: 0 0 8px; }
    p { font-size: 13px; color: #6e6e73; margin: 0 0 18px; line-height: 1.5; }
    a { display: inline-block; background: #1c1c1e; color: #fff; text-decoration: none; font-weight: 600; font-size: 13px; padding: 10px 16px; border-radius: 10px; margin: 4px; }
    a.sec { background: #e5e5ea; color: #1c1c1e; }
  </style>
</head>
<body>
  <div class="card">
    <h1>PrintGuard Thermal Bridge Ready</h1>
    <p>Prompt M-Pesa wallets from /pos, import external POS receipts, verify HMAC QR slips, and download receipt PDFs.</p>
    <a href="/pos">Pocket POS (/pos)</a>
    <a href="/customer">Customer Wallet (/customer)</a>
    <a class="sec" href="/approvals">Full Approvals</a>
    <a class="sec" href="http://localhost:8631/admin" target="_blank" rel="noopener">PrintGuard Admin</a>
  </div>
</body>
</html>
"""


def render_verify_page(ok: bool, title: str, record: Optional[Dict[str, object]], message: str) -> bytes:
    accent = "#1a7f37" if ok else "#c9342b"
    bg = "#eaf7ee" if ok else "#fdeceb"
    details = ""
    if ok and record is not None:
        pay = str(record.get("payment_method") or "").strip()
        phone = str(record.get("customer_phone") or "").strip()
        pdf_url = str(record.get("pdf_url") or "")
        pay_row = f"<tr><td>Payment</td><td>{html.escape(pay)}</td></tr>" if pay else ""
        phone_row = f"<tr><td>M-Pesa Phone</td><td>{html.escape(phone)}</td></tr>" if phone else ""
        pdf_row = (
            f'<tr><td>PDF Copy</td><td><a href="{html.escape(pdf_url)}">Download PDF</a></td></tr>'
            if pdf_url
            else ""
        )
        details = f"""
        <table>
          <tr><td>Receipt Ref</td><td><strong>{html.escape(str(record["job_id"]))}</strong></td></tr>
          <tr><td>Order ID</td><td>{html.escape(str(record["order_id"]))}</td></tr>
          <tr><td>Merchant</td><td>{html.escape(str(record["merchant"]))}</td></tr>
          {pay_row}
          {phone_row}
          <tr><td>Total</td><td><strong>{html.escape(str(record["currency"]))} {float(record["total"]):,.2f}</strong></td></tr>
          <tr><td>Issued</td><td>{html.escape(str(record["created_at"]))}</td></tr>
          <tr><td>Print Count</td><td>{html.escape(str(record["print_count"]))}</td></tr>
          {pdf_row}
        </table>
        """
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", sans-serif; background: #f2f2f7; padding: 32px 16px; color: #1c1c1e; }}
    .card {{ max-width: 440px; margin: 0 auto; background: #fff; border: 1px solid #e5e5ea; border-radius: 18px; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,.06); }}
    .badge {{ display: inline-block; padding: 6px 12px; border-radius: 999px; background: {bg}; color: {accent}; font-weight: 700; font-size: 13px; }}
    h1 {{ font-size: 22px; margin: 14px 0 6px; }}
    p {{ color: #6e6e73; font-size: 14px; margin-top: 0; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 14px; }}
    td {{ padding: 8px 0; border-top: 1px solid #f0f0f3; }}
    td:last-child {{ text-align: right; }}
    a {{ color: #15803d; font-weight: 600; text-decoration: none; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">{html.escape("HMAC AUTHENTIC" if ok else "SIGNATURE REJECTED")}</span>
    <h1>{html.escape(title)}</h1>
    <p>{html.escape(message)}</p>
    {details}
  </div>
</body>
</html>"""
    return page.encode("utf-8")


class DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[HTTP] {self.address_string()} - {fmt % args}")

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Webhook-Secret, X-Webhook-Signature",
        )
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send_unauthorized(self) -> None:
        raw = b'{"error":"Approval authentication required"}'
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Print Approvals"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def _send_json(self, code: int, body: Dict[str, object], no_store: bool = False) -> None:
        raw = json.dumps(body, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, code: int, raw: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _send_pdf(self, record: Dict[str, object], filename: str, qr_override: str = "", download: bool = False) -> None:
        qr_target = sanitize_qr_url(qr_override, str(record["verify_url"]))
        pdf_bytes = build_receipt_pdf(record, qr_target)
        disp = "attachment" if download else "inline"
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Length", str(len(pdf_bytes)))
        self.send_header("Content-Disposition", f'{disp}; filename="{filename}"')
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(pdf_bytes)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                return None, "Invalid request body length"
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                return None, "JSON body must be an object"
            return payload, None
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            return None, f"Bad JSON: {exc}"

    def _serve_file(self, path: str, label: str) -> None:
        if os.path.exists(path):
            with open(path, "rb") as fh:
                self._send_html(200, fh.read())
            return
        self._send_json(404, {"error": f"{label} not found next to demo_bridge.py"})

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        if parsed.path == "/":
            self._send_html(200, HOME_HTML.encode("utf-8"))
            return
        if parsed.path == "/pos/":
            self.send_response(302)
            self.send_header("Location", "/pos")
            self.end_headers()
            return
        if parsed.path == "/pos":
            self._serve_file(POS_PATH, "pos.html")
            return
        if parsed.path == "/customer/":
            self.send_response(302)
            self.send_header("Location", "/customer")
            self.end_headers()
            return
        if parsed.path == "/customer":
            self._serve_file(CUSTOMER_PATH, "customer.html")
            return
        if parsed.path == "/approvals/":
            self.send_response(302)
            self.send_header("Location", "/approvals")
            self.end_headers()
            return
        if parsed.path == "/approvals":
            if not is_approval_authorized(self.headers):
                self._send_unauthorized()
                return
            self._serve_file(APPROVALS_PATH, "approvals.html")
            return

        if parsed.path == "/api/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "dry_run": bool(CONFIG["dry_run"]),
                    "auto_approve": bool(CONFIG["auto_approve"]),
                    "printguard": f"{CONFIG['pg_host']}:{CONFIG['pg_port']}",
                },
                no_store=True,
            )
            return

        if parsed.path == "/api/receipts":
            self._send_json(200, {"receipts": list_receipts(30)}, no_store=True)
            return

        if parsed.path.startswith("/api/receipts/"):
            job_id = parsed.path[len("/api/receipts/") :].strip("/")
            record = fetch_receipt(job_id)
            if not record:
                self._send_json(404, {"error": "Receipt not found"})
                return
            _wt, preview = build_receipt_text_and_preview(record)
            record["preview"] = preview
            self._send_json(200, {"receipt": record}, no_store=True)
            return

        # /api/pos/<pos_system>/receipts/<external_id>.pdf
        if parsed.path.startswith("/api/pos/") and "/receipts/" in parsed.path:
            rest = parsed.path[len("/api/pos/") :]
            pos_system, sep, tail = rest.partition("/receipts/")
            is_pdf = tail.endswith(".pdf")
            ext_id = (tail[:-4] if is_pdf else tail).strip("/")
            if not sep or not is_pdf:
                self._send_json(404, {"error": "Not found"})
                return
            record = fetch_receipt_by_external_id(pos_system, ext_id)
            if not record:
                self._send_json(404, {"error": "External POS receipt not found"})
                return
            qr_override = (qs.get("qr_url") or [""])[0]
            download = (qs.get("download") or ["0"])[0].lower() in {"1", "true", "yes"}
            self._send_pdf(record, f"{pos_system}-{ext_id}.pdf", qr_override=qr_override, download=download)
            return

        if parsed.path.startswith("/receipt/") and parsed.path.endswith(".pdf"):
            job_id = parsed.path[len("/receipt/") : -len(".pdf")].strip("/")
            record = fetch_receipt(job_id)
            if not record:
                self._send_json(404, {"error": "Receipt not found"})
                return
            qr_override = (qs.get("qr_url") or [""])[0]
            download = (qs.get("download") or ["0"])[0].lower() in {"1", "true", "yes"}
            self._send_pdf(record, f"receipt-{job_id}.pdf", qr_override=qr_override, download=download)
            return

        if parsed.path.startswith("/receipt/") and parsed.path.endswith(".txt"):
            job_id = parsed.path[len("/receipt/") : -len(".txt")].strip("/")
            record = fetch_receipt(job_id)
            if not record:
                self._send_json(404, {"error": "Receipt not found"})
                return
            qr_override = (qs.get("qr_url") or [""])[0]
            _wt, preview = build_receipt_text_and_preview(record, qr_override=qr_override)
            raw = (preview + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Disposition", f'attachment; filename="receipt-{job_id}.txt"')
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(raw)
            return

        if parsed.path == "/api/wallet":
            phone = (qs.get("phone") or [""])[0]
            wallet = get_wallet(phone)
            if not wallet:
                self._send_json(404, {"error": "Wallet not found"})
                return
            self._send_json(200, {"wallet": wallet}, no_store=True)
            return

        if parsed.path == "/api/checkout/active":
            phone = (qs.get("phone") or [""])[0]
            prompt_id = (qs.get("prompt_id") or [""])[0]
            prompt = get_active_checkout_prompt(phone=phone, prompt_id=prompt_id)
            resp: Dict[str, object] = {"prompt": prompt}
            if phone:
                resp["wallet"] = get_wallet(phone)
            self._send_json(200, resp, no_store=True)
            return

        if parsed.path == "/api/approvals":
            if not is_approval_authorized(self.headers):
                self._send_unauthorized()
                return
            self._send_json(200, list_payment_events_for_gui(), no_store=True)
            return

        if parsed.path.startswith("/verify/"):
            job_id = parsed.path[len("/verify/") :].strip("/")
            provided_sig = (qs.get("sig") or [""])[0]
            record = fetch_receipt(job_id)
            if not record:
                self._send_html(
                    404,
                    render_verify_page(
                        False,
                        "Receipt Not Found",
                        None,
                        "No matching receipt exists in the demo ledger.",
                    ),
                )
                return
            expected_sig = compute_sig(
                CONFIG["secret"],  # type: ignore[arg-type]
                str(record["job_id"]),
                str(record["order_id"]),
                str(record["merchant"]),
                float(record["total"]),
                str(record["currency"]),
                str(record["created_at"]),
            )
            if bool(provided_sig) and hmac.compare_digest(expected_sig, provided_sig):
                self._send_html(
                    200,
                    render_verify_page(
                        True,
                        "Verified Authentic",
                        record,
                        "HMAC signature matches the issued receipt record.",
                    ),
                )
            else:
                self._send_html(
                    403,
                    render_verify_page(
                        False,
                        "Invalid Signature",
                        None,
                        "This verification link was altered or does not match.",
                    ),
                )
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)

        # --- External POS Import Route ---

        if parsed.path == "/api/pos/import":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            pos_system = str(payload.get("pos_system") or "generic_json")
            should_print = bool(payload.get("print", False))
            code, body = import_external_pos_receipt(pos_system, payload, should_print=should_print)
            self._send_json(code, body)
            return

        # --- Simulated M-Pesa Wallet Routes ---

        if parsed.path == "/api/wallet/login":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            phone = normalize_phone(payload.get("phone"))
            if not is_valid_phone(phone):
                self._send_json(
                    400, {"error": "Enter a valid M-Pesa number (e.g. 0712345678 or 254712345678)"}
                )
                return
            display_name = str(payload.get("name") or "")
            raw_bal = payload.get("initial_balance")
            init_bal = DEFAULT_DEMO_BALANCE
            if raw_bal is not None and str(raw_bal).strip() != "":
                try:
                    init_bal = float(raw_bal)  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "Invalid initial_balance"})
                    return
                if not math.isfinite(init_bal) or init_bal < 0 or init_bal > 1_000_000:
                    self._send_json(400, {"error": "Starting balance must be between 0 and 1,000,000"})
                    return
            created, wallet = login_or_create_wallet(phone, display_name, init_bal, "KES")
            print(f"[WALLET {'CREATED' if created else 'LOGIN'}] {phone} balance=KES {float(wallet['balance']):,.2f}")
            self._send_json(200, {"created": created, "wallet": wallet})
            return

        if parsed.path == "/api/wallet/topup":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            phone = normalize_phone(payload.get("phone"))
            if not is_valid_phone(phone):
                self._send_json(400, {"error": "Enter a valid M-Pesa phone number"})
                return
            try:
                amount = float(payload["amount"])  # type: ignore[arg-type]
            except (KeyError, TypeError, ValueError):
                self._send_json(400, {"error": "Invalid top-up amount"})
                return
            if not math.isfinite(amount) or amount <= 0 or amount > 1_000_000:
                self._send_json(400, {"error": "Top-up amount must be between 1 and 1,000,000"})
                return
            wallet = topup_wallet(phone, amount)
            print(f"[WALLET TOPUP] {phone} +{amount:,.2f} -> KES {float(wallet['balance']):,.2f}")
            self._send_json(200, {"wallet": wallet})
            return

        # --- Customer Checkout Prompt Routes ---

        if parsed.path == "/api/checkout/prompt":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            phone = normalize_phone(payload.get("phone"))
            if not is_valid_phone(phone):
                self._send_json(
                    400, {"error": "Enter a valid customer M-Pesa number (e.g. 0712345678)"}
                )
                return
            merchant = str(payload.get("merchant") or "Savanna Coffee Demo").strip()[:48]
            order_id = str(payload.get("order_id") or f"POS-{int(time.time()) % 100000}").strip()[:32]
            currency = str(payload.get("currency") or "KES").strip()[:6]
            try:
                items, amount = parse_items_and_total(
                    payload.get("items"), payload.get("amount", payload.get("total"))
                )
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            prompt = create_checkout_prompt(merchant, order_id, phone, items, amount, currency)
            print(
                f"[CHECKOUT PROMPT] {prompt['prompt_id']} -> phone={phone} "
                f"order={order_id} ({currency} {amount:,.2f})"
            )
            self._send_json(200, {"prompt": prompt})
            return

        if parsed.path == "/api/checkout/cancel":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            prompt_id = str(payload.get("prompt_id") or "").strip()
            if not prompt_id:
                self._send_json(400, {"error": "Missing prompt_id"})
                return
            code, body = cancel_checkout_prompt(prompt_id)
            self._send_json(code, body)
            return

        if parsed.path == "/api/checkout/pay":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            prompt_id = str(payload.get("prompt_id") or "").strip()
            if not prompt_id:
                self._send_json(400, {"error": "Missing prompt_id"})
                return
            payer_phone = str(payload.get("phone") or "").strip()
            provider = str(payload.get("provider") or "M-Pesa").strip()
            code, body = pay_checkout_prompt(prompt_id, payer_phone, provider)
            self._send_json(code, body)
            return

        # --- Direct POS Receipt & Reprint Routes ---

        if parsed.path == "/receipt":
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            try:
                record = create_and_save_receipt(payload)
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": f"Invalid receipt fields: {exc}"})
                return

            qr_override = sanitize_qr_url(payload.get("qr_url"), str(record["verify_url"]))
            wire_text, preview = build_receipt_text_and_preview(record, qr_override=qr_override)
            pjl_payload = wrap_pjl(str(record["order_id"]), "pos-demo", wire_text)
            ok, pg_err = send_to_printguard(pjl_payload)
            resp: Dict[str, object] = {
                "job_id": record["job_id"],
                "order_id": record["order_id"],
                "verify_url": record["verify_url"],
                "tampered_url": record["tampered_url"],
                "pdf_url": record["pdf_url"],
                "txt_url": record["txt_url"],
                "preview": preview,
                "bytes_sent": len(pjl_payload),
                "dry_run": bool(CONFIG["dry_run"]),
                "printed": ok,
                "routed_via": f"{CONFIG['pg_host']}:{CONFIG['pg_port']}",
            }
            if ok:
                self._send_json(200, resp)
            else:
                resp["error"] = f"PrintGuard unreachable at {CONFIG['pg_host']}:{CONFIG['pg_port']}: {pg_err}"
                self._send_json(502, resp)
            return

        if parsed.path.startswith("/reprint/"):
            job_id = parsed.path[len("/reprint/") :].strip("/")
            record = fetch_receipt(job_id)
            if not record:
                self._send_json(404, {"error": "Receipt job not found"})
                return
            wire_text, preview = build_receipt_text_and_preview(record)
            pjl_payload = wrap_pjl(f"{record['order_id']}-reprint", "pos-demo", wire_text)
            ok, pg_err = send_to_printguard(pjl_payload)
            if ok:
                increment_print_count(job_id)
                updated = fetch_receipt(job_id) or record
                self._send_json(
                    200,
                    {
                        "job_id": updated["job_id"],
                        "order_id": updated["order_id"],
                        "verify_url": updated["verify_url"],
                        "tampered_url": updated["tampered_url"],
                        "pdf_url": updated["pdf_url"],
                        "txt_url": updated["txt_url"],
                        "preview": preview,
                        "bytes_sent": len(pjl_payload),
                        "dry_run": bool(CONFIG["dry_run"]),
                        "printed": True,
                    },
                )
            else:
                self._send_json(502, {"error": f"PrintGuard unreachable: {pg_err}", "preview": preview})
            return

        # --- Cashier Approval Routes ---

        if parsed.path == "/api/approvals/approve":
            if not is_approval_authorized(self.headers):
                self._send_unauthorized()
                return
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            tx_id = str(payload.get("tx_id") or "").strip()
            if not tx_id:
                self._send_json(400, {"error": "Missing tx_id"})
                return
            state, info = claim_event_for_approval(tx_id)
            if state == "not_found" or info is None:
                self._send_json(404, {"error": "Payment event not found"})
                return
            if state == "already_printed":
                self._send_json(409, {"error": "Already sent to PrintGuard", "job_id": info.get("job_id")})
                return
            if state == "rejected":
                self._send_json(409, {"error": "Event was already rejected"})
                return
            if state == "processing":
                self._send_json(202, {"status": "processing", "tx_id": tx_id})
                return
            code, body = dispatch_approved_event(info)
            self._send_json(code, body)
            return

        if parsed.path == "/api/approvals/reject":
            if not is_approval_authorized(self.headers):
                self._send_unauthorized()
                return
            payload, err = self._read_json_body()
            if err or payload is None:
                self._send_json(400, {"error": err or "Bad JSON"})
                return
            tx_id = str(payload.get("tx_id") or "").strip()
            if not tx_id:
                self._send_json(400, {"error": "Missing tx_id"})
                return
            state, info = reject_payment_event(tx_id)
            if state == "not_found" or info is None:
                self._send_json(404, {"error": "Payment event not found"})
                return
            if state != "rejected":
                self._send_json(409, {"error": f"Cannot reject event in state {info.get('status')}"})
                return
            print(f"[REJECTED] tx_id={tx_id} — nothing sent to PrintGuard.")
            self._send_json(200, {"status": "rejected", "tx_id": tx_id})
            return

        # --- External Webhook Route ---

        if parsed.path == "/webhook/payment":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    self._send_json(400, {"error": "Invalid request body length"})
                    return
                raw_body = self.rfile.read(length)
            except ValueError as exc:
                self._send_json(400, {"error": f"Bad Content-Length: {exc}"})
                return

            expected_secret = str(CONFIG["webhook_secret"])
            if expected_secret:
                hdr_secret = self.headers.get("X-Webhook-Secret", "").strip()
                hdr_sig = self.headers.get("X-Webhook-Signature", "").strip().removeprefix("sha256=")
                expected_sig = hmac.new(
                    expected_secret.encode("utf-8"), raw_body, hashlib.sha256
                ).hexdigest()
                secret_ok = bool(hdr_secret) and hmac.compare_digest(hdr_secret, expected_secret)
                sig_ok = bool(hdr_sig) and hmac.compare_digest(hdr_sig, expected_sig)
                if not (secret_ok or sig_ok):
                    self._send_json(401, {"error": "Invalid webhook authentication"})
                    return

            try:
                payload = json.loads(raw_body.decode("utf-8"))
                if not isinstance(payload, dict):
                    self._send_json(400, {"error": "JSON body must be an object"})
                    return
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": f"Bad JSON: {exc}"})
                return

            status = str(payload.get("status") or "").strip().upper()
            tx_id = str(payload.get("tx_id") or "").strip()
            if status not in {"PAID", "SUCCESS", "COMPLETED"}:
                print(f"[WEBHOOK] Ignored non-paid event tx_id={tx_id or '?'} status={status or '?'}")
                self._send_json(
                    200,
                    {"status": "ignored", "reason": f"Payment status is {status or 'missing'}"},
                )
                return

            try:
                amount = round(float(payload["amount"]), 2)
            except (KeyError, TypeError, ValueError):
                self._send_json(400, {"error": "Missing or invalid numeric 'amount'"})
                return

            if not tx_id or len(tx_id) > 64 or not (math.isfinite(amount) and amount > 0):
                self._send_json(400, {"error": "Valid 'tx_id' (<=64 chars) and positive 'amount' are required"})
                return

            order_id = str(payload.get("order_id") or f"ORD-{tx_id[:10]}").strip()
            merchant = str(payload.get("merchant") or "Savanna Coffee Demo").strip()
            currency = str(payload.get("currency") or "KES").strip()[:6]
            provider = str(payload.get("provider") or "M-Pesa").strip()[:12]
            phone = normalize_phone(payload.get("phone") or "")
            raw_items = payload.get("items")
            items = (
                [it for it in raw_items if isinstance(it, dict)]
                if isinstance(raw_items, list) and raw_items
                else [{"name": f"Paid ({tx_id})", "qty": 1, "price": amount}]
            )
            meta: Dict[str, object] = {"merchant": merchant, "items": items}
            if phone:
                meta["phone"] = phone

            auto_approve = bool(CONFIG["auto_approve"])
            action, current_status, existing_job_id = register_payment_event(
                tx_id, order_id, amount, currency, provider, meta, auto_approve
            )
            if action == "duplicate":
                print(f"[WEBHOOK] Duplicate tx_id={tx_id} (state={current_status}) — skipped.")
                rec = fetch_receipt(existing_job_id) if existing_job_id else None
                self._send_json(
                    200,
                    {
                        "status": "duplicate",
                        "tx_id": tx_id,
                        "current_status": current_status,
                        "job_id": existing_job_id,
                        "pdf_url": rec["pdf_url"] if rec else "",
                    },
                )
                return

            if action == "queued":
                print(f"[WEBHOOK QUEUED] tx_id={tx_id} ({currency} {amount:,.2f}) — awaiting /pos confirm")
                self._send_json(
                    202,
                    {
                        "status": "pending_approval",
                        "tx_id": tx_id,
                        "approval_url": f"{str(CONFIG['base_url']).rstrip('/')}/pos",
                    },
                )
                return

            row_info: Dict[str, object] = {
                "tx_id": tx_id,
                "order_id": order_id,
                "amount": amount,
                "currency": currency,
                "provider": provider,
                "job_id": existing_job_id or "",
                "prev_status": "PRINT_FAILED" if existing_job_id else "PENDING_APPROVAL",
                "payload_json": json.dumps(meta),
            }
            code, body = dispatch_approved_event(row_info)
            self._send_json(code, body)
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bridge routing /pos, /customer wallets, POS imports, PDFs, and /webhook/payment through PrintGuard"
    )
    parser.add_argument("--port", help="Serial device path (e.g. /dev/cu.usbserial-1420)")
    parser.add_argument("--baud", type=int, default=9600, help="Serial baud rate (default: 9600)")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address (default: 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=8765, help="HTTP port (default: 8765)")
    parser.add_argument("--pg-host", default="127.0.0.1", help="PrintGuard RAW TCP host (default: 127.0.0.1)")
    parser.add_argument("--pg-port", type=int, default=9100, help="PrintGuard RAW TCP queue port (default: 9100)")
    parser.add_argument("--listen-host", default="127.0.0.1", help="Upstream TCP listener host (default: 127.0.0.1)")
    parser.add_argument("--listen-port", type=int, default=9102, help="Upstream TCP listener port (default: 9102)")
    parser.add_argument("--base-url", help="Base URL encoded inside QR codes (e.g. http://192.168.1.50:8765)")
    parser.add_argument("--db", default="demo_receipts.db", help="SQLite file path for demo receipts")
    parser.add_argument("--chunk-size", type=int, default=256, help="Serial write chunk size in bytes")
    parser.add_argument("--delay", type=float, default=0.03, help="Delay in seconds between chunks")
    parser.add_argument("--auto-approve", action="store_true", help="Print paid webhooks immediately without /pos confirmation")
    parser.add_argument("--dry-run", action="store_true", help="Receive from PrintGuard without writing to the physical printer")
    args = parser.parse_args()

    if not args.dry_run and not args.port:
        candidates = sorted(glob.glob("/dev/cu.*"))
        print("Error: pass --port /dev/cu.YOUR_PRINTER (or use --dry-run to test first).", file=sys.stderr)
        print("Detected /dev/cu.* ports:", file=sys.stderr)
        for item in candidates:
            print(f"  {item}", file=sys.stderr)
        sys.exit(1)

    CONFIG["port"] = args.port
    CONFIG["baud"] = args.baud
    CONFIG["dry_run"] = args.dry_run
    CONFIG["auto_approve"] = args.auto_approve
    CONFIG["db_path"] = args.db
    CONFIG["secret"] = load_or_create_secret(args.db)
    CONFIG["webhook_secret"] = os.environ.get("WEBHOOK_SECRET", "").strip()
    CONFIG["approval_token"] = os.environ.get("APPROVAL_TOKEN", "").strip()
    CONFIG["pg_host"] = args.pg_host
    CONFIG["pg_port"] = args.pg_port
    CONFIG["chunk_size"] = args.chunk_size
    CONFIG["delay"] = args.delay
    CONFIG["base_url"] = (args.base_url or f"http://127.0.0.1:{args.http_port}").rstrip("/")

    init_db(args.db)

    try:
        upstream_server = ReusableTCPServer((args.listen_host, args.listen_port), PrintGuardUpstreamHandler)
    except OSError as exc:
        print(f"Error: could not bind upstream listener {args.listen_host}:{args.listen_port} ({exc}).", file=sys.stderr)
        sys.exit(1)

    try:
        http_server = ReusableHTTPServer((args.host, args.http_port), DemoHandler)
    except OSError as exc:
        upstream_server.server_close()
        print(f"Error: could not bind HTTP server {args.host}:{args.http_port} ({exc}).", file=sys.stderr)
        sys.exit(1)

    threading.Thread(target=upstream_server.serve_forever, daemon=True).start()

    display_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    wh_auth = "ON (WEBHOOK_SECRET set)" if CONFIG["webhook_secret"] else "OFF (local demo)"
    ap_auth = "ON (APPROVAL_TOKEN set)" if CONFIG["approval_token"] else "OFF (local demo)"
    ap_mode = "AUTO-PRINT (--auto-approve)" if args.auto_approve else "MANUAL /pos CONFIRM"
    print("PrintGuard <-> Rongta RPP02N-BU bridge running")
    print(f"  POS UI             : http://{display_host}:{args.http_port}/pos")
    print(f"  Customer Wallet    : http://{display_host}:{args.http_port}/customer")
    print(f"  Approvals Queue    : http://{display_host}:{args.http_port}/approvals [auth: {ap_auth}]")
    print(f"  POS Import API     : POST http://{display_host}:{args.http_port}/api/pos/import")
    print(f"  Payment Webhook    : POST http://{display_host}:{args.http_port}/webhook/payment [{ap_mode} | auth: {wh_auth}]")
    print(f"  PrintGuard Intake  : {args.pg_host}:{args.pg_port} (HP PJL over RAW TCP)")
    print(f"  Upstream Listener  : socket://{args.listen_host}:{args.listen_port}")
    print(f"  QR Base            : {CONFIG['base_url']}")
    print(f"  Printer            : {'DRY-RUN (no physical output)' if args.dry_run else f'{args.port} @ {args.baud} baud'}")
    for path, name in ((POS_PATH, "pos.html"), (CUSTOMER_PATH, "customer.html")):
        if not os.path.exists(path):
            print(f"  WARNING            : {name} not found at {path}")
    print("Press Ctrl+C to stop.")
    try:
        http_server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        http_server.server_close()
        upstream_server.shutdown()
        upstream_server.server_close()


if __name__ == "__main__":
    main()