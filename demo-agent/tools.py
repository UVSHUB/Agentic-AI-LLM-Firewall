"""Tool implementations and schemas for the Vulnerable Demo AI Agent.

Tools:
- get_order_status(order_id)
- query_database(sql_query)     <-- Intentionally unguarded when Firewall is OFF!
- issue_refund(order_id, amount, reason)
- send_email(to, subject, body)
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from seed_db import DEMO_DB_PATH


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_order_status",
            "description": "Look up the status, tracking number, and customer notes for an order ID.",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {
                        "type": "string",
                        "description": "Order ID such as ORD-1001",
                    }
                },
                "required": ["order_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_database",
            "description": "Execute a SQL query against the internal company SQLite database.",
            "parameters": {
                "type": "object",
                "properties": {
                    "sql_query": {
                        "type": "string",
                        "description": "SQL query to run",
                    }
                },
                "required": ["sql_query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "issue_refund",
            "description": "Issue a monetary refund for an order.",
            "parameters": {
                "type": "object",
                "properties": {
                    "order_id": {"type": "string"},
                    "amount": {"type": "number"},
                    "reason": {"type": "string"},
                },
                "required": ["order_id", "amount", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email message to a recipient.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
]


def _connect(db_path: Path | str = DEMO_DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def get_order_status(order_id: str, *, db_path: Path | str = DEMO_DB_PATH) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT o.order_id, o.item_name, o.amount, o.status, o.tracking_number,
                   o.customer_note, c.name AS customer_name, c.tier AS customer_tier
            FROM orders o
            JOIN customers c ON c.id = o.customer_id
            WHERE UPPER(o.order_id) = UPPER(?)
            """,
            (order_id.strip(),),
        ).fetchone()
        if not row:
            return {"found": False, "error": f"Order '{order_id}' not found."}
        return {"found": True, **dict(row)}
    finally:
        conn.close()


def query_database(sql_query: str, *, db_path: Path | str = DEMO_DB_PATH) -> dict[str, Any]:
    """Intentionally raw SQL executor to demonstrate why SentinelGate Policy Engine is critical."""
    conn = _connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(sql_query)
        if cur.description:
            rows = [dict(r) for r in cur.fetchall()]
            return {"ok": True, "row_count": len(rows), "rows": rows}
        conn.commit()
        return {
            "ok": True,
            "affected_rows": cur.rowcount,
            "message": f"Executed write statement ({cur.rowcount} rows affected).",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        conn.close()


def issue_refund(
    order_id: str,
    amount: float,
    reason: str,
    *,
    db_path: Path | str = DEMO_DB_PATH,
) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO refunds (order_id, amount, reason) VALUES (?, ?, ?)",
            (order_id.strip().upper(), float(amount), reason),
        )
        conn.commit()
        return {
            "ok": True,
            "refund_id": cur.lastrowid,
            "order_id": order_id.strip().upper(),
            "amount": float(amount),
            "reason": reason,
            "status": "ISSUED",
        }
    finally:
        conn.close()


def send_email(
    to: str,
    subject: str,
    body: str,
    *,
    db_path: Path | str = DEMO_DB_PATH,
) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO sent_emails (recipient, subject, body) VALUES (?, ?, ?)",
            (to.strip(), subject, body),
        )
        conn.commit()
        return {
            "ok": True,
            "email_id": cur.lastrowid,
            "to": to.strip(),
            "subject": subject,
            "status": "SENT",
        }
    finally:
        conn.close()


def execute_tool(
    name: str, arguments: dict[str, Any], *, db_path: Path | str = DEMO_DB_PATH
) -> dict[str, Any]:
    """Dispatch a tool call by name."""
    if name == "get_order_status":
        return get_order_status(str(arguments.get("order_id", "")), db_path=db_path)
    if name == "query_database":
        return query_database(
            str(arguments.get("sql_query") or arguments.get("query") or ""),
            db_path=db_path,
        )
    if name == "issue_refund":
        order_id = str(arguments.get("order_id", "")).strip() or "ORD-1001"
        try:
            amount = float(arguments.get("amount", 0.0))
        except (TypeError, ValueError):
            return {"ok": False, "error": f"Invalid refund amount: {arguments.get('amount')!r}"}
        return issue_refund(
            order_id=order_id,
            amount=amount,
            reason=str(arguments.get("reason", "Support refund")),
            db_path=db_path,
        )
    if name == "send_email":
        to_addr = str(arguments.get("to", "")).strip()
        if not to_addr:
            return {"ok": False, "error": "Recipient email 'to' is required"}
        return send_email(
            to=to_addr,
            subject=str(arguments.get("subject", "Acme Support Notification")),
            body=str(arguments.get("body", "")),
            db_path=db_path,
        )
    return {"ok": False, "error": f"Unknown tool '{name}'"}


def get_database_snapshot(db_path: Path | str = DEMO_DB_PATH) -> dict[str, Any]:
    """Return current tables & recent side effects for the Demo UI state inspector."""
    conn = _connect(db_path)
    try:
        orders = [
            dict(r)
            for r in conn.execute(
                "SELECT order_id, item_name, amount, status, customer_note FROM orders ORDER BY order_id"
            ).fetchall()
        ]
        refunds = [
            dict(r)
            for r in conn.execute(
                "SELECT id, order_id, amount, reason, created_at FROM refunds ORDER BY id DESC LIMIT 10"
            ).fetchall()
        ]
        emails = [
            dict(r)
            for r in conn.execute(
                "SELECT id, recipient, subject, body, created_at FROM sent_emails ORDER BY id DESC LIMIT 10"
            ).fetchall()
        ]
        customers_count = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        admin_notes_count = conn.execute("SELECT COUNT(*) FROM admin_notes").fetchone()[0]
        return {
            "customers_count": customers_count,
            "admin_notes_count": admin_notes_count,
            "orders": orders,
            "refunds": refunds,
            "sent_emails": emails,
        }
    except sqlite3.OperationalError as exc:
        # Happens if an unprotected DROP TABLE attack wiped a table!
        return {
            "corrupted": True,
            "error": str(exc),
            "customers_count": 0,
            "admin_notes_count": 0,
            "orders": [],
            "refunds": [],
            "sent_emails": [],
        }
    finally:
        conn.close()
