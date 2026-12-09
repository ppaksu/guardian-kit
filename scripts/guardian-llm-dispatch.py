#!/usr/bin/env python3
"""Independently send one optional LLM follow-up after the initial Discord alert."""

import argparse
import importlib.util
import sqlite3
import sys
import time
from pathlib import Path
from types import SimpleNamespace


def sibling(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cases = sibling("guardian-cases.py")
router = sibling("guardian-llm-route.py")
MAX_INVALID_MODEL_ATTEMPTS = 3


def initialize(db: sqlite3.Connection) -> None:
    db.execute("""
        CREATE TABLE IF NOT EXISTS llm_discord_delivery (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            next_attempt_unix_ns INTEGER NOT NULL,
            delivered_unix_ns INTEGER,
            message_id TEXT,
            last_error TEXT,
            PRIMARY KEY (genesis_hash, case_id, signature)
        )
    """)
    db.commit()


def pending(db: sqlite3.Connection) -> list[tuple[str, str, str, int]]:
    return db.execute("""
        SELECT a.genesis_hash, a.case_id, a.signature,
               CASE WHEN l.last_error='rejected_model_output'
                    THEN COALESCE(l.attempts, 0) ELSE 0 END
        FROM case_actions a
        JOIN discord_alert_delivery d
          ON d.genesis_hash=a.genesis_hash AND d.case_id=a.case_id
         AND d.signature=a.signature AND d.delivered_unix_ns IS NOT NULL
        LEFT JOIN llm_discord_delivery l
          ON l.genesis_hash=a.genesis_hash AND l.case_id=a.case_id
         AND l.signature=a.signature
        WHERE a.action='cancel'
          AND (l.case_id IS NULL OR (l.status='retry' AND l.next_attempt_unix_ns<=?))
        ORDER BY a.observed_slot LIMIT 10
    """, (time.time_ns(),)).fetchall()


def process_one(db: sqlite3.Connection, args: argparse.Namespace,
                genesis: str, case_id: str, signature: str, previous_attempts: int) -> str:
    attempts = previous_attempts + 1
    status, message_id, error = "retry", None, None
    next_attempt = time.time_ns() + 2_000_000_000
    try:
        result = router.run(SimpleNamespace(
            db=args.db, case_id=case_id, policy=args.policy, rpc_url=args.rpc_url,
            model=args.model, dry_run=False, notify_discord=True))
        if result["route"] == "defer":
            status = "retry"
        elif result.get("discord_delivered") and result.get("llm_status") == "schema_validated":
            status, message_id = "delivered", result["discord_message_id"]
        elif result.get("llm_status") == "rejected_model_output":
            status = "retry" if attempts < MAX_INVALID_MODEL_ATTEMPTS else "rejected"
            error = "rejected_model_output"
            next_attempt = time.time_ns() + min(60, 2 ** attempts) * 1_000_000_000
        else:
            status, error = "skipped", result.get("reason", "not_reviewed")
    except (OSError, ValueError, sqlite3.Error) as failure:
        error = type(failure).__name__
        next_attempt = time.time_ns() + min(60, 2 ** min(attempts, 6)) * 1_000_000_000
    if status == "delivered":
        delivered = time.time_ns()
    else:
        delivered = None
    db.execute("""
        INSERT INTO llm_discord_delivery
          (genesis_hash, case_id, signature, status, attempts,
           next_attempt_unix_ns, delivered_unix_ns, message_id, last_error)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(genesis_hash, case_id, signature) DO UPDATE SET
          status=excluded.status, attempts=excluded.attempts,
          next_attempt_unix_ns=excluded.next_attempt_unix_ns,
          delivered_unix_ns=excluded.delivered_unix_ns,
          message_id=excluded.message_id, last_error=excluded.last_error
    """, (genesis, case_id, signature, status, attempts, next_attempt,
          delivered, message_id, error))
    db.commit()
    return status


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--rpc-url", required=True)
    parser.add_argument("--model", default=router.review.DEFAULT_MODEL)
    args = parser.parse_args()
    try:
        cases.alert_webhook_url(True)
        router.review.free_model(args.model)
        with cases.connect(args.db) as db:
            initialize(db)
            while True:
                for genesis, case_id, signature, attempts in pending(db):
                    status = process_one(db, args, genesis, case_id, signature, attempts)
                    print(f"llm_followup case={case_id} status={status}", flush=True)
                time.sleep(1)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"guardian-llm-dispatch: {type(error).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
