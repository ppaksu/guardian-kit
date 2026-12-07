#!/usr/bin/env python3
"""Forward confirmed Solana account changes to the guardian worker's JSONL feed.

This is an optional low-latency trigger, not an authority: the worker re-reads
confirmed RPC state before acting and retains its periodic RPC reconciliation.
"""

import argparse
import asyncio
import base64
import binascii
import json
import os
from pathlib import Path
import ssl
import sys
import time

import certifi
import websockets


ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
PROPOSAL_LEN = 211
CONFIG_LEN = 452
PROPOSAL_TAG = 0xD1
CONFIG_TAG = 0xC1
FEE_PROPOSAL_LEN = 77
FEE_CONFIG_LEN = 412
CONFIG_GUARD_PROPOSAL_LEN = 100
CONFIG_GUARD_CONFIG_LEN = 334


def decode_pubkey(value):
    if not isinstance(value, str) or not value:
        raise ValueError("invalid public key")
    number = 0
    for character in value:
        try:
            digit = ALPHABET.index(character)
        except ValueError as error:
            raise ValueError("invalid public key") from error
        number = number * 58 + digit
    if number >= 1 << 256:
        raise ValueError("invalid public key length")
    raw = number.to_bytes(32, "big")
    if len(value) - len(value.lstrip("1")) != len(raw) - len(raw.lstrip(b"\0")):
        raise ValueError("noncanonical public key")
    return raw


def account_data(value):
    if not isinstance(value, dict):
        raise ValueError("missing account")
    data = value.get("data")
    if not isinstance(data, list) or len(data) != 2 or data[1] != "base64":
        raise ValueError("account data is not base64")
    try:
        return base64.b64decode(data[0], validate=True)
    except (binascii.Error, TypeError) as error:
        raise ValueError("invalid account data") from error


def notification_frame(message, subscriptions, config, config_bytes):
    method = message.get("method")
    if method not in ("programNotification", "accountNotification", "logsNotification"):
        return None
    params = message.get("params", {})
    source = subscriptions.get(params.get("subscription"))
    if source == "log" and method == "logsNotification":
        result = params.get("result", {})
        slot = result.get("context", {}).get("slot")
        value = result.get("value", {})
        if not isinstance(slot, int) or slot < 0 or not isinstance(value, dict):
            raise ValueError("log notification lacks slot or value")
        if value.get("err") is not None:
            return None
        logs = value.get("logs")
        if not isinstance(logs, list) or not any(
                isinstance(line, str) and "Program log: gf-timelock: proposed id=" in line
                for line in logs):
            return None
        signature = value.get("signature")
        if not isinstance(signature, str):
            raise ValueError("log notification lacks signature")
        return {"kind": "program_log", "slot": slot, "signature": signature,
                "received_unix_ns": str(time.time_ns()), "source": "solana_ws_confirmed"}
    if isinstance(source, tuple):
        kind, owner, source_config, expected_len, tag = source
    elif source in ("proposal", "config"):
        kind, owner, source_config, expected_len, tag = (
            source, None, config,
            PROPOSAL_LEN if source == "proposal" else CONFIG_LEN,
            PROPOSAL_TAG if source == "proposal" else CONFIG_TAG,
        )
    else:
        return None
    if (kind == "proposal") != (method == "programNotification"):
        return None
    result = params.get("result", {})
    slot = result.get("context", {}).get("slot")
    value = result.get("value")
    if not isinstance(slot, int) or slot < 0 or value is None:
        raise ValueError("subscription notification lacks slot or account")
    if kind == "proposal":
        pubkey = value.get("pubkey")
        account = value.get("account")
        data = account_data(account)
        if (len(data) != expected_len or data[0] != tag
                or data[3:35] != decode_pubkey(source_config)):
            return None
    else:
        pubkey = source_config
        account = value
        data = account_data(account)
        if len(data) != expected_len or data[0] != tag:
            raise ValueError("config account has unexpected layout")
    if owner is not None and account.get("owner") != owner:
        raise ValueError("subscription account owner differs from configured guard")
    received_ns = str(time.time_ns())
    return {"kind": "account", "pubkey_hex": decode_pubkey(pubkey).hex(),
            "owner_hex": decode_pubkey(owner).hex() if owner else None,
            "data_hex": data.hex(), "slot": slot,
            "received_unix_ns": received_ns, "source": "solana_ws_confirmed"}


def emit(frame):
    receiver_session = os.environ.get("GUARDIAN_RECEIVER_SESSION")
    if receiver_session is not None:
        frame["receiver_session"] = receiver_session
    print(json.dumps(frame, separators=(",", ":")), flush=True)


def publish_ready():
    path = os.environ.get("GUARDIAN_READY_PATH")
    session = os.environ.get("GUARDIAN_RECEIVER_SESSION")
    if path is None and session is None:
        return
    if not path or not session:
        raise ValueError("incomplete receiver readiness environment")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, session.encode())
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def heartbeat_file():
    path = os.environ.get("GUARDIAN_HEARTBEAT_PATH")
    if path is None:
        return
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(descriptor, str(time.time_ns()).encode())
    finally:
        os.close(descriptor)


async def subscribe(ws, program, config, fee_guards=(), config_guards=()):
    requests = [
        (1, ("proposal", program, config, PROPOSAL_LEN, PROPOSAL_TAG), "programSubscribe", [program, {
            "commitment": "confirmed", "encoding": "base64", "filters": [
                {"dataSize": PROPOSAL_LEN},
                {"memcmp": {"offset": 3, "bytes": config}},
            ]}]),
        (2, ("config", program, config, CONFIG_LEN, CONFIG_TAG), "accountSubscribe", [config, {
            "commitment": "confirmed", "encoding": "base64"}]),
        (3, "log", "logsSubscribe", [{"mentions": [program]},
                                     {"commitment": "confirmed"}]),
    ]
    request_id = 4
    for guards, proposal_len, proposal_tag, config_len, config_tag in (
            (fee_guards, FEE_PROPOSAL_LEN, 0xE2, FEE_CONFIG_LEN, 0xE1),
            (config_guards, CONFIG_GUARD_PROPOSAL_LEN, 0xD7,
             CONFIG_GUARD_CONFIG_LEN, 0xC7)):
        for guard in guards:
            guard_program = guard["program"]
            guard_config = guard["config_account"]
            decode_pubkey(guard_program)
            decode_pubkey(guard_config)
            requests.extend([
                (request_id, ("proposal", guard_program, guard_config,
                              proposal_len, proposal_tag), "programSubscribe", [guard_program, {
                    "commitment": "confirmed", "encoding": "base64", "filters": [
                        {"dataSize": proposal_len},
                        {"memcmp": {"offset": 3, "bytes": guard_config}},
                    ]}]),
                (request_id + 1, ("config", guard_program, guard_config,
                                  config_len, config_tag), "accountSubscribe", [guard_config, {
                    "commitment": "confirmed", "encoding": "base64"}]),
            ])
            request_id += 2
    subscriptions = {}
    for request_id, name, method, params in requests:
        await ws.send(json.dumps({"jsonrpc": "2.0", "id": request_id,
                                  "method": method, "params": params}))
        while True:
            reply = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
            if reply.get("id") != request_id:
                # Startup/reconnect is reconciled by RPC. Do not mistake an
                # unsolicited notification for a subscription acknowledgement.
                continue
            subscription = reply.get("result")
            if not isinstance(subscription, int) or "error" in reply:
                raise ValueError(f"{method} subscription rejected")
            subscriptions[subscription] = name
            break
    return subscriptions


async def run(url, program, config, fee_guards=(), config_guards=()):
    config_bytes = decode_pubkey(config)
    decode_pubkey(program)
    backoff = 0.25
    connected = False
    seen_proposals = {}
    while True:
        try:
            tls = ssl.create_default_context(cafile=certifi.where()) if url.startswith("wss://") else None
            async with websockets.connect(url, ssl=tls, ping_interval=10, ping_timeout=10,
                                          max_size=2 ** 20, max_queue=128) as ws:
                subscriptions = await subscribe(ws, program, config, fee_guards, config_guards)
                publish_ready()
                connected = True
                backoff = 0.25
                emit({"kind": "ws_gap", "feed_health": {"status": "degraded", "new_drops": 1},
                      "reason": "subscription_ready_reconcile", "observed_unix_ns": str(time.time_ns())})
                emit({"kind": "feed_heartbeat", "source": "solana_ws_confirmed",
                      "observed_unix_ns": str(time.time_ns())})
                last_signal = time.monotonic()
                while True:
                    heartbeat_file()
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=1)
                    except asyncio.TimeoutError:
                        if time.monotonic() - last_signal >= 10:
                            emit({"kind": "feed_heartbeat", "source": "solana_ws_confirmed",
                                  "observed_unix_ns": str(time.time_ns())})
                            last_signal = time.monotonic()
                        continue
                    try:
                        frame = notification_frame(json.loads(raw), subscriptions,
                                                   config, config_bytes)
                    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
                        raise ValueError("malformed subscription notification") from None
                    if frame is not None:
                        if frame["kind"] == "program_log":
                            signature = frame["signature"]
                            if signature in seen_proposals:
                                continue
                            seen_proposals[signature] = time.monotonic()
                            if len(seen_proposals) > 1024:
                                oldest = next(iter(seen_proposals))
                                del seen_proposals[oldest]
                        emit(frame)
                        last_signal = time.monotonic()
        except (OSError, websockets.exceptions.WebSocketException,
                asyncio.TimeoutError, ValueError) as error:
            # Avoid printing an authenticated URL or server-provided error body.
            print(f"solana WS feed reconnecting ({type(error).__name__})", file=sys.stderr)
            if connected:
                emit({"kind": "ws_gap", "feed_health": {"status": "degraded",
                                                       "new_drops": 1},
                      "observed_unix_ns": str(time.time_ns())})
                connected = False
            heartbeat_file()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 5.0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--ws-url", required=True)
    parser.add_argument("--worker-policy", required=True, type=Path)
    args = parser.parse_args()
    policy = json.loads(args.worker_policy.read_text())
    try:
        fee_guards = policy.get("fee_guards", [])
        if policy.get("fee_guard"):
            fee_guards = [policy["fee_guard"], *fee_guards]
        asyncio.run(run(args.ws_url, policy["timelock_program"], policy["config_account"],
                        fee_guards, policy.get("config_guards", [])))
    except (BrokenPipeError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    main()
