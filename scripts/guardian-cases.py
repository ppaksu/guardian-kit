#!/usr/bin/env python3
"""Store and inspect confirmed Guardian actions without touching the decision path."""

import argparse
import base64
import fcntl
import hashlib
import json
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import os
import ssl


def rpc_ssl_context() -> ssl.SSLContext:
    """Use a verified CA bundle even on Python installs without a system bundle."""
    if ssl.get_default_verify_paths().cafile is None:
        try:
            import certifi
        except ImportError:
            pass
        else:
            return ssl.create_default_context(cafile=certifi.where())
    return ssl.create_default_context()


def network_genesis_hash(rpc_url: str) -> str:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getGenesisHash"}).encode()
    request = urllib.request.Request(
        rpc_url, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=5, context=rpc_ssl_context()) as response:
        payload = json.load(response)
    value = payload.get("result")
    if not isinstance(value, str) or not value:
        raise ValueError(f"getGenesisHash returned no hash: {payload.get('error')}")
    return value


def _connect_once(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("""
        CREATE TABLE IF NOT EXISTS case_actions (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            action TEXT NOT NULL,
            protocol TEXT NOT NULL,
            risk_type TEXT NOT NULL,
            observed_slot INTEGER NOT NULL,
            record_json TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE INDEX IF NOT EXISTS case_actions_latest
        ON case_actions(genesis_hash, observed_slot DESC)
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS followup_results (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            assessment TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_unix_ns TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature),
            FOREIGN KEY (genesis_hash, case_id, signature)
                REFERENCES case_actions(genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS alert_outbox (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            severity TEXT NOT NULL,
            alert_json TEXT NOT NULL,
            created_unix_ns TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature),
            FOREIGN KEY (genesis_hash, case_id, signature)
                REFERENCES case_actions(genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS case_evidence (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            expected_hash TEXT NOT NULL,
            status TEXT NOT NULL,
            record_json TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, expected_hash)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS alert_delivery (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            next_attempt_unix_ns INTEGER NOT NULL,
            delivered_unix_ns INTEGER,
            last_error TEXT,
            PRIMARY KEY (genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS discord_alert_delivery (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            next_attempt_unix_ns INTEGER NOT NULL,
            delivered_unix_ns INTEGER,
            last_error TEXT,
            PRIMARY KEY (genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS case_reinspections (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            checked_unix_ns TEXT NOT NULL,
            result_json TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature),
            FOREIGN KEY (genesis_hash, case_id, signature)
                REFERENCES case_actions(genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS case_reinspection_retries (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            next_attempt_unix_ns INTEGER NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS case_reinspection_schedule (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            checks INTEGER NOT NULL,
            next_check_unix_ns INTEGER NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS case_reinspection_history (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            checked_unix_ns TEXT NOT NULL,
            result_json TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature, checked_unix_ns)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS reinspection_alert_outbox (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            assessment TEXT NOT NULL,
            severity TEXT NOT NULL,
            alert_json TEXT NOT NULL,
            created_unix_ns TEXT NOT NULL,
            PRIMARY KEY (genesis_hash, case_id, signature, assessment),
            FOREIGN KEY (genesis_hash, case_id, signature)
                REFERENCES case_actions(genesis_hash, case_id, signature)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS reinspection_alert_delivery (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            assessment TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            next_attempt_unix_ns INTEGER NOT NULL,
            delivered_unix_ns INTEGER,
            last_error TEXT,
            PRIMARY KEY (genesis_hash, case_id, signature, assessment)
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS discord_reinspection_alert_delivery (
            genesis_hash TEXT NOT NULL,
            case_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            assessment TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            next_attempt_unix_ns INTEGER NOT NULL,
            delivered_unix_ns INTEGER,
            last_error TEXT,
            PRIMARY KEY (genesis_hash, case_id, signature, assessment)
        )
    """)
    return db


def connect(path: Path) -> sqlite3.Connection:
    # The follower and alert dispatcher start together. Serialize schema/WAL
    # initialization so a transient SQLite lock cannot kill either process.
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".init.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return _connect_once(path)
    finally:
        os.close(fd)


def read_action(line: str, source: Path, number: int) -> dict | None:
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None  # The worker log also contains ordinary diagnostic lines.
    if not isinstance(record, dict) or record.get("kind") != "guardian_case":
        return None
    evidence = record.get("evidence")
    signature = evidence.get("signature") if isinstance(evidence, dict) else None
    required = ("case_id", "action", "protocol", "risk_type", "observed_slot")
    if not all(record.get(key) is not None for key in required) or not isinstance(signature, str) or not signature:
        raise ValueError(f"invalid guardian_case at {source}:{number}")
    if (record.get("commitment") != "confirmed" or record.get("outcome") not in
            ("confirmed_effect_observed", "confirmed_ack_then_executed")):
        raise ValueError(f"unexpected case outcome at {source}:{number}")
    if record["outcome"] == "confirmed_ack_then_executed" and record["action"] != "ack":
        raise ValueError(f"executed case is not an Ack at {source}:{number}")
    if record["action"] not in ("ack", "cancel"):
        raise ValueError(f"unsupported case action at {source}:{number}")
    if not isinstance(record["observed_slot"], int) or record["observed_slot"] < 0:
        raise ValueError(f"invalid case slot at {source}:{number}")
    return record


def insert_action(db: sqlite3.Connection, genesis: str, record: dict) -> bool:
    result = db.execute(
        """INSERT OR IGNORE INTO case_actions
           (genesis_hash, case_id, signature, action, protocol,
            risk_type, observed_slot, record_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            genesis,
            record["case_id"],
            record["evidence"]["signature"],
            record["action"],
            record["protocol"],
            record["risk_type"],
            record["observed_slot"],
            json.dumps(record, separators=(",", ":"), ensure_ascii=False),
        ),
    )
    return bool(result.rowcount)


def read_evidence(line: str, source: Path, number: int) -> dict | None:
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict) or record.get("kind") != "guardian_evidence":
        return None
    status = record.get("status")
    if status not in ("saved", "unavailable") or not isinstance(record.get("case_id"), str):
        raise ValueError(f"invalid guardian_evidence at {source}:{number}")
    details = record.get("details") if status == "saved" else record
    digest = details.get("sha256" if status == "saved" else "expected_hash") if isinstance(details, dict) else None
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError(f"invalid evidence digest at {source}:{number}")
    if status == "saved":
        path = details.get("file")
        if not isinstance(path, str) or not path:
            raise ValueError(f"invalid evidence path at {source}:{number}")
        expected_path = source.resolve().parent / "evidence" / f"{digest}.elf"
        if Path(path).resolve() != expected_path.resolve():
            raise ValueError(f"evidence file is outside the private capture directory at {source}:{number}")
        # The file is content-addressed by the worker, but recheck before
        # treating the log line as a saved artifact. Never execute its bytes.
        try:
            with Path(path).open("rb") as stream:
                checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        except OSError as error:
            raise ValueError(f"evidence file unavailable at {source}:{number}: {error}") from error
        if checksum != digest:
            raise ValueError(f"evidence file hash mismatch at {source}:{number}")
    record["expected_hash"] = digest
    return record


def insert_evidence(db: sqlite3.Connection, genesis: str, record: dict) -> bool:
    existing = db.execute(
        """SELECT status FROM case_evidence
           WHERE genesis_hash=? AND case_id=? AND expected_hash=?""",
        (genesis, record["case_id"], record["expected_hash"]),
    ).fetchone()
    if existing and (existing[0] == "saved" or record["status"] == "unavailable"):
        return False
    db.execute(
        """INSERT INTO case_evidence
           (genesis_hash, case_id, expected_hash, status, record_json)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(genesis_hash, case_id, expected_hash)
           DO UPDATE SET status=excluded.status, record_json=excluded.record_json""",
        (genesis, record["case_id"], record["expected_hash"], record["status"],
         json.dumps(record, separators=(",", ":"), ensure_ascii=False)),
    )
    return True


def rule_result(genesis: str, record: dict) -> tuple[dict, dict | None]:
    """Classify a confirmed action; never infer finality or issue a transaction."""
    action, outcome = record["action"], record["outcome"]
    if action == "cancel" and outcome == "confirmed_effect_observed":
        rule_id, assessment, severity = "confirmed_cancel_v1", "CANCEL_CONFIRMED", "warning"
    elif action == "ack" and outcome == "confirmed_ack_then_executed":
        severity = None if record["protocol"] == "defi_admin" else "critical"
        rule_id, assessment = "executed_after_ack_v1", "EXECUTED_AFTER_ACK"
    elif action == "ack" and outcome == "confirmed_effect_observed":
        rule_id, assessment, severity = "confirmed_ack_v1", "ACK_CONFIRMED", None
    else:
        raise ValueError(f"unsupported case action/outcome: {action}/{outcome}")
    result = {
        "genesis_hash": genesis,
        "case_id": record["case_id"],
        "signature": record["evidence"]["signature"],
        "rule_id": rule_id,
        "assessment": assessment,
        "protocol": record["protocol"],
        "risk_type": record["risk_type"],
        "subject": record.get("subject"),
        "proposal": record.get("proposal"),
        "observed_slot": record["observed_slot"],
        "commitment": "confirmed",
        "evidence": record["evidence"],
    }
    alert = {"severity": severity, "result": result} if severity else None
    return result, alert


def process_pending(db: sqlite3.Connection, limit: int = 100) -> tuple[int, int]:
    """Atomically store one rule result and, if needed, one local alert per action."""
    rows = db.execute(
        """SELECT a.genesis_hash, a.case_id, a.signature, a.record_json
           FROM case_actions AS a LEFT JOIN followup_results AS f
             ON f.genesis_hash=a.genesis_hash AND f.case_id=a.case_id
             AND f.signature=a.signature
           WHERE f.signature IS NULL
           ORDER BY a.observed_slot, a.signature LIMIT ?""",
        (limit,),
    ).fetchall()
    alerts = 0
    for genesis, case_id, signature, payload in rows:
        record = json.loads(payload)
        result, alert = rule_result(genesis, record)
        if result["case_id"] != case_id or result["signature"] != signature:
            raise ValueError("stored case identity does not match its record")
        now = str(time.time_ns())
        db.execute(
            """INSERT OR IGNORE INTO followup_results
               (genesis_hash, case_id, signature, rule_id, assessment, result_json, created_unix_ns)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (genesis, case_id, signature, result["rule_id"], result["assessment"],
             json.dumps(result, separators=(",", ":"), ensure_ascii=False), now),
        )
        if alert:
            db.execute(
                """INSERT OR IGNORE INTO alert_outbox
                   (genesis_hash, case_id, signature, severity, alert_json, created_unix_ns)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (genesis, case_id, signature, alert["severity"],
                 json.dumps(alert, separators=(",", ":"), ensure_ascii=False), now),
            )
            alerts += 1
    return len(rows), alerts


def sync(args: argparse.Namespace) -> None:
    genesis = args.genesis_hash or network_genesis_hash(args.rpc_url)
    if not genesis:
        raise ValueError("network genesis hash is empty")
    with connect(args.db) as db:
        inserted = 0
        duplicates = 0
        evidence_updates = 0
        for source in args.log:
            with source.open(encoding="utf-8") as stream:
                for number, line in enumerate(stream, 1):
                    record = read_action(line, source, number)
                    if record is None:
                        try:
                            evidence = read_evidence(line, source, number)
                        except ValueError as error:
                            print(f"evidence unavailable: {error}", file=sys.stderr)
                            continue
                        if evidence is not None and insert_evidence(db, genesis, evidence):
                            evidence_updates += 1
                        continue
                    if insert_action(db, genesis, record):
                        inserted += 1
                    else:
                        duplicates += 1
        processed, alerts = 0, 0
        while True:
            more, new_alerts = process_pending(db)
            processed += more
            alerts += new_alerts
            if more < 100:
                break
    print(json.dumps({"genesis_hash": genesis, "inserted": inserted, "duplicates": duplicates,
                      "followups": processed, "alerts": alerts,
                      "evidence_updates": evidence_updates}))


def follow(args: argparse.Namespace) -> None:
    genesis = args.genesis_hash
    last_network_error = 0.0
    while not genesis:
        try:
            genesis = network_genesis_hash(args.rpc_url)
        except (OSError, ValueError) as error:
            if time.monotonic() - last_network_error >= 30:
                print(f"guardian-cases: waiting for network genesis hash: {error}", file=sys.stderr, flush=True)
                last_network_error = time.monotonic()
            time.sleep(args.poll_ms / 1000)
    if not genesis:
        raise ValueError("network genesis hash is empty")
    source = args.log
    file_identity = None
    position = 0
    line_number = 0
    with connect(args.db) as db:
        print(json.dumps({"kind": "case_store_ready", "genesis_hash": genesis, "log": str(source)}), flush=True)
        while True:
            try:
                stat = source.stat()
            except FileNotFoundError:
                time.sleep(args.poll_ms / 1000)
                continue
            identity = (stat.st_dev, stat.st_ino)
            if identity != file_identity or stat.st_size < position:
                file_identity, position, line_number = identity, 0, 0
            inserted = 0
            evidence_updates = 0
            with source.open(encoding="utf-8") as stream:
                stream.seek(position)
                while True:
                    start = stream.tell()
                    line = stream.readline()
                    if not line or not line.endswith("\n"):
                        position = start
                        break
                    position = stream.tell()
                    line_number += 1
                    try:
                        record = read_action(line, source, line_number)
                        evidence = read_evidence(line, source, line_number) if record is None else None
                    except ValueError as error:
                        print(f"guardian-cases: {error}", file=sys.stderr, flush=True)
                        continue
                    if record is not None and insert_action(db, genesis, record):
                        inserted += 1
                    if evidence is not None and insert_evidence(db, genesis, evidence):
                        evidence_updates += 1
            processed, alerts = process_pending(db)
            if inserted or processed or evidence_updates:
                db.commit()
                print(json.dumps({"kind": "case_store_synced", "inserted": inserted,
                                  "followups": processed, "alerts": alerts,
                                  "evidence_updates": evidence_updates,
                                  "genesis_hash": genesis}), flush=True)
            time.sleep(args.poll_ms / 1000)


def process_cases(args: argparse.Namespace) -> None:
    with connect(args.db) as db:
        processed, alerts = process_pending(db, args.limit)
    print(json.dumps({"followups": processed, "alerts": alerts}))


def list_alerts(args: argparse.Namespace) -> None:
    with connect(args.db) as db:
        rows = db.execute(
            """SELECT alert_json FROM (
                 SELECT alert_json, created_unix_ns FROM alert_outbox
                 UNION ALL
                 SELECT alert_json, created_unix_ns FROM reinspection_alert_outbox
               ) ORDER BY created_unix_ns DESC LIMIT ?""", (args.limit,)
        ).fetchall()
    for (payload,) in rows:
        print(payload)


def alert_webhook_url(discord: bool = False) -> str:
    url = os.environ.get("GUARDIAN_DISCORD_WEBHOOK_URL" if discord else
                         "GUARDIAN_ALERT_WEBHOOK_URL", "")
    parts = urlsplit(url)
    if (not url or parts.username or parts.password or not parts.hostname or
            parts.scheme not in ("https", "http") or
            (parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"))):
        raise ValueError("alert webhook must be HTTPS or loopback HTTP and contain no userinfo")
    if discord:
        local = parts.hostname in ("127.0.0.1", "localhost", "::1")
        path = parts.path.split("/")
        if (not local and (parts.scheme != "https" or parts.hostname not in
                           ("discord.com", "discordapp.com")) or
                len(path) != 5 or path[:3] != ["", "api", "webhooks"] or
                not path[3].isdigit() or not path[4] or parts.fragment or
                any(key != "wait" for key, _ in parse_qsl(parts.query))):
            raise ValueError("invalid Discord webhook URL")
    return url


def send_discord_message(message: str, url: str | None = None) -> str:
    """Require Discord's message-creation receipt, not just an accepted POST."""
    url = url or alert_webhook_url(True)
    parts = urlsplit(url)
    query = [(key, value) for key, value in parse_qsl(parts.query) if key != "wait"]
    query.append(("wait", "true"))
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))
    body = json.dumps({"content": message[:2000],
                       "allowed_mentions": {"parse": []}}, separators=(",", ":")).encode()
    request = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json", "User-Agent": "GuardianKit/1.0"})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, _request, _fp, _code, _msg, _headers, _newurl):
            return None

    opener = urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=rpc_ssl_context()))
    with opener.open(request, timeout=3) as response:
        if not 200 <= response.status < 300:
            raise ValueError(f"http_status_{response.status}")
        receipt = json.load(response)
    if not isinstance(receipt, dict) or not isinstance(receipt.get("id"), str):
        raise ValueError("Discord did not confirm message creation")
    return receipt["id"]


def short_address(value: str | None) -> str:
    if not isinstance(value, str) or len(value) <= 16:
        return value or "알 수 없음"
    return f"{value[:8]}…{value[-6:]}"


def discord_case_message(alert: dict, case_id: str, signature: str) -> str:
    result = alert["result"]
    risk = {
        "program_upgrade": "프로그램 업그레이드",
        "withdraw_cap_change": "출금 한도 변경",
        "oracle_change": "오라클 변경",
        "collateral_change": "담보 자산 변경",
        "transfer_fee_change": "토큰 전송 수수료 변경",
    }.get(result.get("risk_type"), "운영 설정 변경")
    assessment = result.get("assessment")
    if assessment == "CANCEL_CONFIRMED":
        title = "🛡️ **Guardian Kit · 변경 제안 취소 확인**"
        outcome = "정책에 없는 변경 제안을 자동 취소했습니다."
    elif assessment == "REINSPECTION_ACTION_DIVERGENCE":
        title = "🚨 **Guardian Kit · 후속 상태 불일치**"
        outcome = "이전 처리 결과와 현재 온체인 상태가 다릅니다. 즉시 확인이 필요합니다."
    elif assessment == "EXECUTED_AFTER_ACK":
        title = "ℹ️ **Guardian Kit · 승인된 변경 실행 확인**"
        outcome = "승인된 변경의 실행이 확인됐습니다."
    else:
        title = "ℹ️ **Guardian Kit · 운영 변경 알림**"
        outcome = "온체인 처리 결과를 확인했습니다."
    lines = [title, f"**변경:** {risk}", f"**결과:** {outcome}"]
    details = (result.get("evidence") or {}).get("proposal_fields") or {}
    if (result.get("risk_type") == "withdraw_cap_change" and
            details.get("operation_kind") == 3 and isinstance(details.get("value_hex"), str)):
        try:
            value = bytes.fromhex(details["value_hex"])
            if len(value) == 32 and value[8:] == bytes(24):
                lines.append(f"**제안 값:** {int.from_bytes(value[:8], 'little'):,}")
        except ValueError:
            pass
    proposal = result.get("proposal") or case_id.rsplit(":", 1)[-1]
    lines.append(f"**제안:** `{short_address(proposal)}`")
    if result.get("recorded_action") and result.get("observed_status"):
        lines.append(f"**재확인:** 기록={result['recorded_action']}, 현재={result['observed_status']}")
    if signature and signature != "NO_TRANSACTION":
        cluster = "?cluster=devnet" if result.get("genesis_hash") == (
            "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG") else ""
        lines.append(f"**거래 확인:** https://explorer.solana.com/tx/{signature}{cluster}")
    return "\n".join(lines)


def send_alert(url: str, genesis: str, case_id: str, signature: str, payload: str,
               alert_key: str = "", discord: bool = False) -> None:
    alert = json.loads(payload)
    result = alert["result"]
    identity = f"{genesis}\0{case_id}\0{signature}"
    if alert_key:
        identity += f"\0{alert_key}"
    dedup = hashlib.sha256(identity.encode()).hexdigest()
    message = (f"Guardian {alert['severity']}: {result['assessment']} "
               f"({result['protocol']}/{result['risk_type']}) case={case_id} "
               f"tx={signature} commitment=confirmed")
    if result.get("recorded_action") and result.get("observed_status"):
        message += (f" recorded_action={result['recorded_action']}"
                    f" observed_status={result['observed_status']}"
                    f" reinspection_slot={result['reinspection_context_slot']}"
                    " review_required=true")
    if discord:
        send_discord_message(discord_case_message(alert, case_id, signature), url)
        return
    body = json.dumps({"kind": "guardian_case_alert", "idempotency_key": dedup,
                       "case_id": case_id, "severity": alert["severity"],
                       "content": message, "text": message}, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "Idempotency-Key": dedup}
    request = urllib.request.Request(url, data=body, headers=headers)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, _request, _fp, _code, _msg, _headers, _newurl):
            return None

    opener = urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=rpc_ssl_context()))
    with opener.open(request, timeout=3) as response:
        if not 200 <= response.status < 300:
            raise ValueError(f"http_status_{response.status}")


def alert_retry_delay(attempts: int, failure: urllib.error.HTTPError | None = None) -> int:
    backoff = min(60, 2 ** min(attempts - 1, 6))
    if failure is not None and failure.code == 429:
        try:
            retry_after = float(failure.headers.get("Retry-After", ""))
        except (TypeError, ValueError):
            pass
        else:
            if 0 <= retry_after <= 3600:
                return max(backoff * 1_000_000_000, int(retry_after * 1_000_000_000))
    return backoff * 1_000_000_000


def deliver_pending(db: sqlite3.Connection, url: str, limit: int = 20,
                    discord: bool = False) -> tuple[int, int]:
    """At-least-once delivery. Generic receivers may deduplicate by idempotency key."""
    now = time.time_ns()
    delivery_table = "discord_alert_delivery" if discord else "alert_delivery"
    reinspection_table = ("discord_reinspection_alert_delivery" if discord else
                          "reinspection_alert_delivery")
    rows = db.execute(
        f"""SELECT a.genesis_hash, a.case_id, a.signature, a.alert_json,
                  COALESCE(d.attempts, 0)
           FROM alert_outbox AS a LEFT JOIN {delivery_table} AS d
             ON d.genesis_hash=a.genesis_hash AND d.case_id=a.case_id
             AND d.signature=a.signature
           WHERE d.delivered_unix_ns IS NULL AND COALESCE(d.next_attempt_unix_ns, 0) <= ?
           ORDER BY a.rowid LIMIT ?""", (now, limit),
    ).fetchall()
    delivered = 0
    for genesis, case_id, signature, payload, previous_attempts in rows:
        attempts = previous_attempts + 1
        error = None
        retry_delay_ns = alert_retry_delay(attempts)
        try:
            send_alert(url, genesis, case_id, signature, payload, discord=discord)
            delivered += 1
        except urllib.error.HTTPError as failure:
            error = f"http_status_{failure.code}"
            retry_delay_ns = alert_retry_delay(attempts, failure)
            failure.close()
        except (OSError, ValueError, KeyError, TypeError):
            error = "transport_or_payload_error"
        completed_at = time.time_ns()
        next_attempt = 0 if error is None else completed_at + retry_delay_ns
        db.execute(
            f"""INSERT INTO {delivery_table}
               (genesis_hash, case_id, signature, attempts, next_attempt_unix_ns,
                delivered_unix_ns, last_error)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(genesis_hash, case_id, signature) DO UPDATE SET
                attempts=excluded.attempts,
                next_attempt_unix_ns=excluded.next_attempt_unix_ns,
                delivered_unix_ns=excluded.delivered_unix_ns,
                last_error=excluded.last_error""",
            (genesis, case_id, signature, attempts, next_attempt,
             completed_at if error is None else None, error),
        )
        db.commit()
    remaining = limit - len(rows)
    if remaining <= 0:
        return len(rows), delivered
    followup_rows = db.execute(
        f"""SELECT a.genesis_hash, a.case_id, a.signature, a.assessment,
                  a.alert_json, COALESCE(d.attempts, 0)
           FROM reinspection_alert_outbox AS a
           LEFT JOIN {reinspection_table} AS d
             ON d.genesis_hash=a.genesis_hash AND d.case_id=a.case_id
             AND d.signature=a.signature AND d.assessment=a.assessment
           WHERE d.delivered_unix_ns IS NULL AND COALESCE(d.next_attempt_unix_ns, 0) <= ?
           ORDER BY a.rowid LIMIT ?""", (now, remaining),
    ).fetchall()
    for genesis, case_id, signature, assessment, payload, previous_attempts in followup_rows:
        attempts = previous_attempts + 1
        error = None
        retry_delay_ns = alert_retry_delay(attempts)
        try:
            send_alert(url, genesis, case_id, signature, payload, assessment, discord=discord)
            delivered += 1
        except urllib.error.HTTPError as failure:
            error = f"http_status_{failure.code}"
            retry_delay_ns = alert_retry_delay(attempts, failure)
            failure.close()
        except (OSError, ValueError, KeyError, TypeError):
            error = "transport_or_payload_error"
        completed_at = time.time_ns()
        next_attempt = 0 if error is None else completed_at + retry_delay_ns
        db.execute(
            f"""INSERT INTO {reinspection_table}
               (genesis_hash, case_id, signature, assessment, attempts,
                next_attempt_unix_ns, delivered_unix_ns, last_error)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(genesis_hash, case_id, signature, assessment) DO UPDATE SET
                attempts=excluded.attempts,
                next_attempt_unix_ns=excluded.next_attempt_unix_ns,
                delivered_unix_ns=excluded.delivered_unix_ns,
                last_error=excluded.last_error""",
            (genesis, case_id, signature, assessment, attempts, next_attempt,
             completed_at if error is None else None, error),
        )
        db.commit()
    return len(rows) + len(followup_rows), delivered


def deliver_alerts(args: argparse.Namespace) -> None:
    url = alert_webhook_url(args.discord)
    with connect(args.db) as db:
        while True:
            attempted, delivered = deliver_pending(db, url, args.limit, args.discord)
            if args.once or attempted:
                print(json.dumps({"attempted": attempted, "delivered": delivered}), flush=True)
            if args.once:
                return
            time.sleep(args.poll_ms / 1000)


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def pubkey_bytes(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("missing public key")
    number = 0
    for character in value:
        if character not in BASE58_ALPHABET:
            raise ValueError("invalid public key")
        number = number * 58 + BASE58_ALPHABET.index(character)
    prefix = len(value) - len(value.lstrip("1"))
    raw = b"\0" * prefix + (number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b"")
    if len(raw) != 32:
        raise ValueError("public key must decode to 32 bytes")
    return raw


def rpc_account(rpc_url: str, address: str, commitment: str = "confirmed") -> tuple[int, dict | None]:
    if commitment not in ("confirmed", "finalized"):
        raise ValueError("unsupported account commitment")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
                       "params": [address, {"encoding": "base64", "commitment": commitment}]}).encode()
    request = urllib.request.Request(rpc_url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=5, context=rpc_ssl_context()) as response:
        payload = json.load(response)
    if payload.get("error") is not None:
        raise ValueError("getAccountInfo RPC error")
    result = payload.get("result")
    if (not isinstance(result, dict) or not isinstance(result.get("context"), dict) or
            not isinstance(result["context"].get("slot"), int) or "value" not in result):
        raise ValueError("invalid getAccountInfo response")
    return result["context"]["slot"], result.get("value")


def inspect_case(rpc_url: str, record: dict, commitment: str = "confirmed") -> dict:
    """Observe one confirmed account snapshot; never authorize or submit an action."""
    if commitment == "confirmed":
        slot, account = rpc_account(rpc_url, record["proposal"])
    else:
        slot, account = rpc_account(rpc_url, record["proposal"], commitment)
    result = {"kind": "case_reinspection", "proposal": record["proposal"],
              "context_slot": slot, "commitment": commitment, "status": "inconclusive"}
    if slot < record["observed_slot"]:
        raise ValueError("RPC snapshot predates case observation")
    if account is None:
        result["reason"] = "account_missing"
        return result
    try:
        encoded = account["data"]
        if not isinstance(encoded, list) or len(encoded) != 2 or encoded[1] != "base64":
            raise ValueError("unexpected account encoding")
        data = base64.b64decode(encoded[0], validate=True)
        protocol = record["protocol"]
        tag, length = {"loader_v3": (0xD1, 211), "token_2022": (0xE2, 77),
                       "defi_admin": (0xD7, 100)}[protocol]
        if (account["owner"] != record["program"] or len(data) != length or
                data[0] != tag or data[3:35] != pubkey_bytes(record["config"]) or
                int.from_bytes(data[35:43], "little") != record["proposal_id"]):
            result["reason"] = "proposal_identity_or_layout_mismatch"
            return result
        original = record["evidence"]["proposal_fields"]
        if protocol == "loader_v3":
            same = (data[43:75] == pubkey_bytes(original["buffer"]) and
                    data[123:155] == bytes.fromhex(original["buffer_hash"]) and
                    int.from_bytes(data[203:211], "little") == original["expected_execution_epoch"])
        elif protocol == "token_2022":
            same = (int.from_bytes(data[43:45], "little") == original["basis_points"] and
                    int.from_bytes(data[45:53], "little") == original["maximum_fee"] and
                    int.from_bytes(data[69:77], "little") == original["authority_epoch"])
        else:
            same = (data[43] == original["operation_kind"] and
                    data[44:76] == bytes.fromhex(original["value_hex"]) and
                    int.from_bytes(data[92:100], "little") == original["expected_epoch"])
        if not same:
            result["reason"] = "proposal_fields_changed"
            return result
        status = {0: "pending", 1: "cancelled", 2: "executed"}.get(data[2], "unknown")
        if status == "unknown":
            result["reason"] = "unknown_proposal_status"
            return result
        result.update(status=status,
                      comparison="matches_recorded_action" if
                      (record["action"] == "cancel" and status == "cancelled") or
                      (record["action"] == "ack" and status in ("pending", "executed"))
                      else "changed_since_case")
    except (KeyError, TypeError, ValueError, IndexError) as error:
        result["reason"] = "record_or_account_unreadable"
        result["detail"] = type(error).__name__
    return result


def resume_pending_acks(db: sqlite3.Connection, genesis: str | None = None) -> None:
    # Older databases may contain a one-time pending Ack from before scheduled
    # follow-up existed. Resume it without re-reading terminal Cancel cases.
    db.execute(
        """INSERT OR IGNORE INTO case_reinspection_history
           (genesis_hash, case_id, signature, checked_unix_ns, result_json)
           SELECT genesis_hash, case_id, signature, checked_unix_ns, result_json
           FROM case_reinspections WHERE ? IS NULL OR genesis_hash=?""",
        (genesis, genesis),
    )
    old_pending = db.execute(
        """SELECT a.genesis_hash, a.case_id, a.signature, r.result_json
           FROM case_actions AS a JOIN case_reinspections AS r
             ON r.genesis_hash=a.genesis_hash AND r.case_id=a.case_id
             AND r.signature=a.signature
           LEFT JOIN case_reinspection_schedule AS s
             ON s.genesis_hash=a.genesis_hash AND s.case_id=a.case_id
             AND s.signature=a.signature
           WHERE (? IS NULL OR a.genesis_hash=?) AND a.action='ack'
             AND s.signature IS NULL""",
        (genesis, genesis),
    ).fetchall()
    for network, case_id, signature, saved in old_pending:
        if json.loads(saved).get("status") == "pending":
            db.execute(
                """INSERT OR IGNORE INTO case_reinspection_schedule
                   VALUES (?, ?, ?, 1, 0)""", (network, case_id, signature),
            )


def reinspection_alert(record: dict, result: dict) -> dict | None:
    """Alert on a confirmed state divergent from the recorded action, not RPC ambiguity."""
    if result.get("comparison") != "changed_since_case":
        return None
    assessment = "REINSPECTION_ACTION_DIVERGENCE"
    severity = ("critical" if record["action"] == "cancel" and
                result.get("status") == "executed" else "warning")
    return {"severity": severity, "result": {
        "assessment": assessment, "protocol": record["protocol"],
        "risk_type": record["risk_type"], "case_id": record["case_id"],
        "signature": record["evidence"]["signature"],
        "recorded_action": record["action"], "observed_status": result["status"],
        "reinspection_context_slot": result["context_slot"],
        "commitment": "confirmed", "interpretation": "needs_review_not_proven_attack",
    }}


def reinspect_pending(db: sqlite3.Connection, rpc_url: str, genesis: str,
                      limit: int = 20) -> int:
    rows = db.execute(
        """SELECT a.genesis_hash, a.case_id, a.signature, a.record_json
           FROM case_actions AS a LEFT JOIN case_reinspections AS r
             ON r.genesis_hash=a.genesis_hash AND r.case_id=a.case_id
             AND r.signature=a.signature
           LEFT JOIN case_reinspection_schedule AS s
             ON s.genesis_hash=a.genesis_hash AND s.case_id=a.case_id
             AND s.signature=a.signature
           LEFT JOIN case_reinspection_retries AS retry
             ON retry.genesis_hash=a.genesis_hash AND retry.case_id=a.case_id
             AND retry.signature=a.signature
           WHERE a.genesis_hash=? AND (r.signature IS NULL OR s.next_check_unix_ns <= ?)
             AND COALESCE(retry.next_attempt_unix_ns, 0) <= ?
           ORDER BY a.observed_slot, a.signature LIMIT ?""",
        (genesis, time.time_ns(), time.time_ns(), limit),
    ).fetchall()
    completed = 0
    for network, case_id, signature, payload in rows:
        record = json.loads(payload)
        if not all(key in record for key in ("proposal", "program", "config", "proposal_id")):
            result = {"kind": "case_reinspection", "status": "inconclusive",
                      "reason": "stored_record_missing_fields", "commitment": "confirmed"}
        else:
            try:
                result = inspect_case(rpc_url, record)
            except (OSError, ValueError, KeyError, TypeError) as error:
                # Transient RPC failures are retried; never mistake them for a safe state.
                print(f"guardian-cases: reinspection retry for {case_id}: {type(error).__name__}",
                      file=sys.stderr, flush=True)
                previous = db.execute(
                    """SELECT attempts FROM case_reinspection_retries
                       WHERE genesis_hash=? AND case_id=? AND signature=?""",
                    (network, case_id, signature),
                ).fetchone()
                attempts = (previous[0] if previous else 0) + 1
                next_attempt = time.time_ns() + min(60, 2 ** min(attempts - 1, 6)) * 1_000_000_000
                db.execute(
                    """INSERT INTO case_reinspection_retries
                       (genesis_hash, case_id, signature, attempts, next_attempt_unix_ns)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(genesis_hash, case_id, signature) DO UPDATE SET
                         attempts=excluded.attempts,
                         next_attempt_unix_ns=excluded.next_attempt_unix_ns""",
                    (network, case_id, signature, attempts, next_attempt),
                )
                db.commit()
                continue
        checked = str(time.time_ns())
        result.update(genesis_hash=network, case_id=case_id, signature=signature,
                      checked_unix_ns=checked)
        previous = db.execute(
            """SELECT result_json FROM case_reinspections
               WHERE genesis_hash=? AND case_id=? AND signature=?""",
            (network, case_id, signature),
        ).fetchone()
        changed = previous is None or any(
            json.loads(previous[0]).get(key) != result.get(key)
            for key in ("status", "comparison", "reason")
        )
        encoded = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        db.execute(
            """INSERT INTO case_reinspections
               (genesis_hash, case_id, signature, checked_unix_ns, result_json)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(genesis_hash, case_id, signature) DO UPDATE SET
                 checked_unix_ns=excluded.checked_unix_ns,
                 result_json=excluded.result_json""",
            (network, case_id, signature, checked, encoded),
        )
        if changed:
            db.execute(
                """INSERT INTO case_reinspection_history
                   (genesis_hash, case_id, signature, checked_unix_ns, result_json)
                   VALUES (?, ?, ?, ?, ?)""",
                (network, case_id, signature, checked, encoded),
            )
            alert = reinspection_alert(record, result)
            if alert:
                db.execute(
                    """INSERT OR IGNORE INTO reinspection_alert_outbox
                       (genesis_hash, case_id, signature, assessment, severity,
                        alert_json, created_unix_ns)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (network, case_id, signature, alert["result"]["assessment"],
                     alert["severity"], json.dumps(alert, separators=(",", ":")), checked),
                )
        if record["action"] == "ack" and result["status"] == "pending":
            prior = db.execute(
                """SELECT checks FROM case_reinspection_schedule
                   WHERE genesis_hash=? AND case_id=? AND signature=?""",
                (network, case_id, signature),
            ).fetchone()
            checks = (prior[0] if prior else 0) + 1
            delay_seconds = min(300, 15 * 2 ** min(checks - 1, 5))
            db.execute(
                """INSERT INTO case_reinspection_schedule
                   (genesis_hash, case_id, signature, checks, next_check_unix_ns)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(genesis_hash, case_id, signature) DO UPDATE SET
                     checks=excluded.checks,
                     next_check_unix_ns=excluded.next_check_unix_ns""",
                (network, case_id, signature, checks,
                 time.time_ns() + delay_seconds * 1_000_000_000),
            )
        else:
            db.execute(
                """DELETE FROM case_reinspection_schedule
                   WHERE genesis_hash=? AND case_id=? AND signature=?""",
                (network, case_id, signature),
            )
        db.execute(
            """DELETE FROM case_reinspection_retries
               WHERE genesis_hash=? AND case_id=? AND signature=?""",
            (network, case_id, signature),
        )
        db.commit()
        completed += 1
    return completed


def reinspect_cases(args: argparse.Namespace) -> None:
    last_network_error = 0.0
    genesis = args.genesis_hash
    with connect(args.db) as db:
        resume_pending_acks(db)
        db.commit()
        while True:
            if genesis is None:
                try:
                    genesis = network_genesis_hash(args.rpc_url)
                except (OSError, ValueError) as error:
                    if args.once:
                        raise
                    if time.monotonic() - last_network_error >= 30:
                        print(f"guardian-cases: reinspection waiting: {type(error).__name__}",
                              file=sys.stderr, flush=True)
                        last_network_error = time.monotonic()
                    time.sleep(args.poll_ms / 1000)
                    continue
            if not args.once:
                due = db.execute(
                    """SELECT 1 FROM case_actions AS a
                       LEFT JOIN case_reinspections AS r
                         ON r.genesis_hash=a.genesis_hash AND r.case_id=a.case_id
                         AND r.signature=a.signature
                       LEFT JOIN case_reinspection_schedule AS s
                         ON s.genesis_hash=a.genesis_hash AND s.case_id=a.case_id
                         AND s.signature=a.signature
                       LEFT JOIN case_reinspection_retries AS retry
                         ON retry.genesis_hash=a.genesis_hash AND retry.case_id=a.case_id
                         AND retry.signature=a.signature
                       WHERE a.genesis_hash = ?
                         AND (r.signature IS NULL OR s.next_check_unix_ns <= ?)
                         AND COALESCE(retry.next_attempt_unix_ns, 0) <= ?
                       LIMIT 1""", (genesis, time.time_ns(), time.time_ns()),
                ).fetchone()
                if due is None:
                    time.sleep(args.poll_ms / 1000)
                    continue
            try:
                observed_genesis = network_genesis_hash(args.rpc_url)
                if observed_genesis != genesis:
                    raise ValueError("RPC genesis changed during case reinspection")
                completed = reinspect_pending(db, args.rpc_url, genesis, args.limit)
                if args.once or completed:
                    print(json.dumps({"kind": "case_reinspection_batch", "genesis_hash": genesis,
                                      "completed": completed}), flush=True)
            except (OSError, ValueError) as error:
                if args.once:
                    raise
                if time.monotonic() - last_network_error >= 30:
                    print(f"guardian-cases: reinspection waiting: {type(error).__name__}",
                          file=sys.stderr, flush=True)
                    last_network_error = time.monotonic()
            if args.once:
                return
            time.sleep(args.poll_ms / 1000)


def show_evidence(args: argparse.Namespace) -> None:
    with connect(args.db) as db:
        rows = db.execute(
            """SELECT record_json FROM case_evidence WHERE case_id=?
               ORDER BY genesis_hash, expected_hash""", (args.case_id,)
        ).fetchall()
    for (payload,) in rows:
        print(payload)


def show_history(args: argparse.Namespace) -> None:
    with connect(args.db) as db:
        rows = db.execute(
            """SELECT result_json FROM case_reinspection_history
               WHERE case_id=? ORDER BY genesis_hash, signature, checked_unix_ns""",
            (args.case_id,),
        ).fetchall()
    for (payload,) in rows:
        print(payload)


def case_summary(args: argparse.Namespace) -> None:
    """Show what is proven now; never require a saved ELF to report a case."""
    with connect(args.db) as db:
        rows = db.execute(
            """SELECT a.genesis_hash, a.signature, a.record_json, f.assessment
               FROM case_actions AS a LEFT JOIN followup_results AS f
                 ON f.genesis_hash=a.genesis_hash AND f.case_id=a.case_id
                 AND f.signature=a.signature
               WHERE a.case_id=? ORDER BY a.genesis_hash, a.observed_slot, a.signature""",
            (args.case_id,),
        ).fetchall()
        if not rows:
            raise ValueError(f"case not found: {args.case_id}")
        for genesis, signature, payload, assessment in rows:
            record = json.loads(payload)
            reinspection_row = db.execute(
                """SELECT result_json FROM case_reinspections
                   WHERE genesis_hash=? AND case_id=? AND signature=?""",
                (genesis, args.case_id, signature),
            ).fetchone()
            reinspection = json.loads(reinspection_row[0]) if reinspection_row else None
            fields = record.get("evidence", {}).get("proposal_fields", {})
            availability = "not_applicable"
            capture_error = None
            capture_metrics = None
            if record["protocol"] == "loader_v3":
                availability = "hash_only"
                expected_hash = fields.get("buffer_hash")
                evidence = db.execute(
                    """SELECT status, record_json FROM case_evidence
                       WHERE genesis_hash=? AND case_id=? AND expected_hash=?""",
                    (genesis, args.case_id, expected_hash),
                ).fetchone()
                if evidence:
                    capture = json.loads(evidence[1])
                    capture_metrics = {
                        "status": evidence[0],
                        "source": capture.get("details", {}).get("source")
                        if evidence[0] == "saved" else None,
                        "queue_wait_ms": capture.get("queue_wait_ms"),
                        "capture_elapsed_ms": capture.get("capture_elapsed_ms"),
                        "capture_attempts": capture.get("capture_attempts"),
                    }
                    if evidence[0] == "saved":
                        path = Path(capture["details"]["file"])
                        try:
                            with path.open("rb") as stream:
                                if hashlib.file_digest(stream, "sha256").hexdigest() == expected_hash:
                                    availability = "verified_elf"
                                else:
                                    capture_error = "saved file hash changed"
                        except OSError:
                            capture_error = "saved file unavailable"
                    else:
                        capture_error = capture.get("reason", "capture unavailable")
            print(json.dumps({
                "genesis_hash": genesis, "case_id": args.case_id, "signature": signature,
                "protocol": record["protocol"], "risk_type": record["risk_type"],
                "action": record["action"], "assessment": assessment or "PENDING",
                "commitment": record["commitment"], "observed_slot": record["observed_slot"],
                "proposal_fields": fields, "evidence_availability": availability,
                "capture_error": capture_error, "capture_metrics": capture_metrics,
                "reinspection": reinspection,
            }, ensure_ascii=False))


def list_cases(args: argparse.Namespace) -> None:
    with connect(args.db) as db:
        rows = db.execute(
            """SELECT genesis_hash, case_id, signature, action, protocol,
                      risk_type, observed_slot
               FROM case_actions ORDER BY observed_slot DESC LIMIT ?""",
            (args.limit,),
        ).fetchall()
    for row in rows:
        print(json.dumps(dict(zip(
            ("genesis_hash", "case_id", "signature", "action", "protocol", "risk_type", "observed_slot"),
            row,
        ))))


def show_case(args: argparse.Namespace) -> None:
    with connect(args.db) as db:
        rows = db.execute(
            """SELECT genesis_hash, record_json FROM case_actions
               WHERE case_id=? ORDER BY observed_slot, signature""",
            (args.case_id,),
        ).fetchall()
    if not rows:
        raise ValueError(f"case not found: {args.case_id}")
    for genesis, payload in rows:
        print(json.dumps({"genesis_hash": genesis, "record": json.loads(payload)}, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="SQLite case database")
    subcommands = parser.add_subparsers(dest="command", required=True)
    sync_command = subcommands.add_parser("sync", help="replay one or more worker logs idempotently")
    sync_command.add_argument("--log", type=Path, action="append", required=True)
    network = sync_command.add_mutually_exclusive_group(required=True)
    network.add_argument("--rpc-url", help="read the network genesis hash from RPC")
    network.add_argument("--genesis-hash", help="known genesis hash for offline replay")
    follow_command = subcommands.add_parser("follow", help="persist new cases as the worker log grows")
    follow_command.add_argument("--log", type=Path, required=True)
    follow_network = follow_command.add_mutually_exclusive_group(required=True)
    follow_network.add_argument("--rpc-url")
    follow_network.add_argument("--genesis-hash")
    follow_command.add_argument("--poll-ms", type=int, default=250)
    list_command = subcommands.add_parser("list", help="show recent confirmed actions")
    list_command.add_argument("--limit", type=int, default=20)
    show_command = subcommands.add_parser("show", help="show all actions for a case ID")
    show_command.add_argument("case_id")
    process_command = subcommands.add_parser("process", help="run pending local follow-up rules")
    process_command.add_argument("--limit", type=int, default=100)
    alerts_command = subcommands.add_parser("alerts", help="show local, undelivered alert outbox")
    alerts_command.add_argument("--limit", type=int, default=20)
    evidence_command = subcommands.add_parser("evidence", help="show saved or unavailable ELF capture for a case")
    evidence_command.add_argument("case_id")
    history_command = subcommands.add_parser("history", help="show recorded reinspection state changes")
    history_command.add_argument("case_id")
    summary_command = subcommands.add_parser("summary", help="show case assessment and current evidence availability")
    summary_command.add_argument("case_id")
    deliver_command = subcommands.add_parser("deliver", help="send outbox alerts using a generic or Discord webhook")
    deliver_command.add_argument("--poll-ms", type=int, default=500)
    deliver_command.add_argument("--limit", type=int, default=20)
    deliver_command.add_argument("--once", action="store_true")
    deliver_command.add_argument("--discord", action="store_true",
                                 help="use GUARDIAN_DISCORD_WEBHOOK_URL and Discord message format")
    reinspect_command = subcommands.add_parser(
        "reinspect", help="read confirmed proposal state in an independent process")
    reinspect_command.add_argument("--rpc-url", required=True)
    reinspect_command.add_argument("--genesis-hash", help="reject a different RPC network")
    reinspect_command.add_argument("--poll-ms", type=int, default=1000)
    reinspect_command.add_argument("--limit", type=int, default=20)
    reinspect_command.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if args.command == "follow" and not 50 <= args.poll_ms <= 5000:
        parser.error("--poll-ms must be between 50 and 5000")
    if args.command in ("process", "alerts") and not 1 <= args.limit <= 10000:
        parser.error("--limit must be between 1 and 10000")
    if args.command == "deliver" and (not 50 <= args.poll_ms <= 5000 or not 1 <= args.limit <= 100):
        parser.error("deliver needs poll-ms 50..5000 and limit 1..100")
    if args.command == "reinspect" and (not 100 <= args.poll_ms <= 60000 or not 1 <= args.limit <= 100):
        parser.error("reinspect needs poll-ms 100..60000 and limit 1..100")
    try:
        {"sync": sync, "follow": follow, "list": list_cases, "show": show_case,
         "process": process_cases, "alerts": list_alerts,
         "evidence": show_evidence, "history": show_history, "summary": case_summary,
         "deliver": deliver_alerts, "reinspect": reinspect_cases}[args.command](args)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"guardian-cases: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
