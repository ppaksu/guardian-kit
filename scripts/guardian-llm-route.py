#!/usr/bin/env python3
"""Route finalized Guardian cases: expected executions skip the optional LLM."""

import argparse
import importlib.util
import json
import sqlite3
import sys
import urllib.error
from pathlib import Path


def sibling(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cases = sibling("guardian-cases.py")
review = sibling("guardian-llm-review.py")


def load_network_case(path: Path, genesis: str, case_id: str) -> dict:
    if not path.is_file():
        raise ValueError("case database does not exist")
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
        row = db.execute(
            """SELECT record_json FROM case_actions
               WHERE genesis_hash=? AND case_id=?
               ORDER BY observed_slot DESC, signature DESC LIMIT 1""",
            (genesis, case_id),
        ).fetchone()
    if row is None:
        raise ValueError("case not found on the RPC network")
    record = json.loads(row[0])
    if (not isinstance(record, dict) or record.get("case_id") != case_id or
            record.get("commitment") != "confirmed"):
        raise ValueError("case database record is inconsistent")
    return record


def policy_match(record: dict, policy: dict) -> tuple[bool, str]:
    """Match the independent guardian policy, never just the admin signature."""
    protocol = record.get("protocol")
    program, config = record.get("program"), record.get("config")
    details = (record.get("evidence") or {}).get("proposal_fields")
    if not isinstance(details, dict) or type(record.get("proposal_id")) is not int:
        return False, "missing_case_fields"
    if protocol == "loader_v3":
        if program != policy.get("timelock_program") or config != policy.get("config_account"):
            return False, "guard_identity_mismatch"
        candidates = policy.get("approved_proposals", [])
        expected = {"buffer_hash": details.get("buffer_hash"),
                    "expected_execution_epoch": details.get("expected_execution_epoch")}
    elif protocol == "token_2022":
        guards = list(policy.get("fee_guards", []))
        if policy.get("fee_guard") is not None:
            guards.append(policy["fee_guard"])
        guards = [g for g in guards if g.get("program") == program and
                  g.get("config_account") == config and g.get("mint") == record.get("subject")]
        if len(guards) != 1:
            return False, "guard_identity_mismatch"
        candidates = guards[0].get("approved_changes", [])
        expected = {"basis_points": details.get("basis_points"),
                    "maximum_fee": details.get("maximum_fee")}
    elif protocol == "defi_admin":
        guards = [g for g in policy.get("config_guards", []) if
                  g.get("program") == program and g.get("config_account") == config and
                  g.get("state") == record.get("subject")]
        if len(guards) != 1:
            return False, "guard_identity_mismatch"
        candidates = guards[0].get("approved_changes", [])
        expected = {"kind": details.get("operation_kind"), "value_hex": details.get("value_hex")}
    else:
        return False, "unsupported_protocol"
    if not isinstance(candidates, list) or any(value is None for value in expected.values()):
        return False, "missing_approval_fields"
    matches = [entry for entry in candidates if isinstance(entry, dict) and
               type(entry.get("id")) is int and entry["id"] == record["proposal_id"]]
    if len(matches) != 1:
        return False, "approval_missing_or_ambiguous"
    approval = matches[0]
    if any(approval.get(key) != value for key, value in expected.items()):
        return False, "approval_value_mismatch"
    expiry = approval.get("expires_at_slot")
    ack_expiry = details.get("ack_expiry_slot")
    if (type(expiry) is not int or type(ack_expiry) is not int or
            not 0 < ack_expiry <= expiry):
        return False, "ack_expiry_not_covered_by_approval"
    return True, "independent_policy_exact_match"


def route(record: dict, policy: dict, chain: dict) -> tuple[str, str]:
    """Only an exact, finalized Ack -> executed path can be skipped."""
    if chain.get("commitment") != "finalized" or chain.get("status") == "inconclusive":
        return "defer", chain.get("reason", "finalized_state_unavailable")
    if chain.get("status") == "pending":
        return "defer", "proposal_not_executed"
    if chain.get("status") == "cancelled":
        return "review", "proposal_cancelled"
    if chain.get("status") != "executed":
        return "defer", "unknown_proposal_status"
    if record.get("action") != "ack" or chain.get("comparison") != "matches_recorded_action":
        return "review", "execution_diverged_from_recorded_action"
    matched, reason = policy_match(record, policy)
    return ("skip_llm", "expected_execution_finalized") if matched else ("review", reason)


def discord_review_message(result: dict) -> str:
    verdict = result["verdict"]
    impact = {"CRITICAL": "매우 높음", "HIGH": "높음", "MEDIUM": "보통",
              "LOW": "낮음", "UNKNOWN": "판단 보류"}[verdict["impact_assessment"]]
    followup = {"NONE": "추가 조치 제안 없음",
                "INVESTIGATE_RELATED_PROPOSALS": "같은 권한의 다른 제안 조사",
                "CONSIDER_QUARANTINE": "격리 필요성 검토"}[verdict["recommended_followup"]]
    proposal = result["case_id"].rsplit(":", 1)[-1]
    return "\n".join([
        "🔎 **Guardian Kit · LLM 사후 분석**",
        f"**같은 제안:** `{cases.short_address(proposal)}` · 취소된 변경을 분석했습니다.",
        f"**잠재 영향:** {impact}",
        f"**권장 확인:** {followup}",
        f"**근거:** 온체인 사건 기록 {len(verdict['evidence_refs'])}건 · 최종 확정 상태 확인",
    ])


def run(args: argparse.Namespace) -> dict:
    if getattr(args, "notify_discord", False) and args.dry_run:
        raise ValueError("Discord follow-up requires a live LLM review")
    policy = json.loads(args.policy.read_text(encoding="utf-8"))
    if not isinstance(policy, dict) or not isinstance(policy.get("rpc_url"), str):
        raise ValueError("invalid guardian policy")
    genesis = cases.network_genesis_hash(args.rpc_url)
    if cases.network_genesis_hash(policy["rpc_url"]) != genesis:
        raise ValueError("guardian policy and case RPC are on different networks")
    record = load_network_case(args.db, genesis, args.case_id)
    try:
        chain = cases.inspect_case(args.rpc_url, record, "finalized")
    except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError):
        chain = {"status": "inconclusive", "reason": "finalized_rpc_unavailable",
                 "commitment": "finalized"}
    decision, reason = route(record, policy, chain)
    result = {"case_id": args.case_id, "route": decision, "reason": reason,
              "genesis_hash": genesis, "proposal_status": chain.get("status"),
              "context_slot": chain.get("context_slot"), "commitment": chain.get("commitment"),
              "llm_called": False, "automatic_action": "none"}
    if decision != "review" or args.dry_run:
        return result
    public_case, refs = review.review_input(record)
    signal = public_case["potential_impact_signal"]
    model = review.free_model(args.model)
    response = review.call_openrouter(review.request_body(model, public_case), review.load_api_key())
    result["llm_called"] = True
    result["model"] = response.get("model")
    try:
        result["verdict"] = review.validate_response(response, refs, signal["level"])
        result["llm_status"] = "schema_validated"
    except ValueError as error:
        result["llm_status"] = "rejected_model_output"
        result["model_error"] = str(error)
    if result["llm_status"] == "schema_validated" and getattr(args, "notify_discord", False):
        result["discord_message_id"] = cases.send_discord_message(discord_review_message(result))
        result["discord_delivered"] = True
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--rpc-url", required=True)
    parser.add_argument("--model", default=review.DEFAULT_MODEL)
    parser.add_argument("--dry-run", action="store_true", help="route without an external LLM call")
    parser.add_argument("--notify-discord", action="store_true",
                        help="send a Discord follow-up only after schema validation")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args), ensure_ascii=False))
        return 0
    except (OSError, ValueError, sqlite3.Error, urllib.error.URLError) as error:
        print(f"guardian-llm-route: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
