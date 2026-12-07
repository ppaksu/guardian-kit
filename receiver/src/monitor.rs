//! Narrow, explicit policy checks that run after the fast validator callback.

use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;

const LOADER_V3: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

#[derive(Deserialize)]
struct Config {
    programdata: Vec<ProgramDataPolicy>,
}

#[derive(Deserialize)]
struct ProgramDataPolicy {
    account: String,
    expected_upgrade_authority: Option<String>,
    expected_deploy_slot: Option<u64>,
}

struct Rule {
    expected_authority: Option<String>,
    expected_deploy_slot: Option<u64>,
    last_seen_deploy_slot: Option<u64>,
}

pub struct Monitor {
    rules: HashMap<String, Rule>,
    loader_hex: String,
}

fn decode_address(address: &str) -> Result<String, String> {
    let bytes = bs58::decode(address)
        .into_vec()
        .map_err(|error| error.to_string())?;
    if bytes.len() != 32 {
        return Err(format!("invalid 32-byte address: {address}"));
    }
    Ok(hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

fn unhex(input: &str) -> Result<Vec<u8>, String> {
    if input.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16).ok_or("invalid hex")?;
            let low = (pair[1] as char).to_digit(16).ok_or("invalid hex")?;
            Ok(((high << 4) | low) as u8)
        })
        .collect()
}

fn decode_programdata(data: &[u8]) -> Result<(u64, Option<String>), String> {
    if data.len() < 45 {
        return Err("ProgramData metadata requires 45 bytes".into());
    }
    if u32::from_le_bytes(data[0..4].try_into().unwrap()) != 3 {
        return Err("account is not loader-v3 ProgramData".into());
    }
    let deploy_slot = u64::from_le_bytes(data[4..12].try_into().unwrap());
    let authority = match data[12] {
        0 => None,
        1 => Some(hex(&data[13..45])),
        _ => return Err("invalid authority option tag".into()),
    };
    Ok((deploy_slot, authority))
}

impl Monitor {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|error| error.to_string())?;
        let source: Value = serde_json::from_str(&raw).map_err(|error| error.to_string())?;
        if let Some(policies) = source["programdata"].as_array() {
            if policies
                .iter()
                .any(|policy| policy.get("expected_upgrade_authority").is_none())
            {
                return Err("every ProgramData rule must state expected_upgrade_authority (an address or null)".into());
            }
        }
        let config: Config = serde_json::from_str(&raw).map_err(|error| error.to_string())?;
        let mut rules = HashMap::new();
        for policy in config.programdata {
            let account = decode_address(&policy.account)?;
            let expected_authority = policy
                .expected_upgrade_authority
                .as_deref()
                .map(decode_address)
                .transpose()?;
            if rules
                .insert(
                    account.clone(),
                    Rule {
                        expected_authority,
                        expected_deploy_slot: policy.expected_deploy_slot,
                        last_seen_deploy_slot: None,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate ProgramData rule: {}", policy.account));
            }
        }
        Ok(Self {
            rules,
            loader_hex: decode_address(LOADER_V3)?,
        })
    }

    #[cfg(test)]
    pub fn inspect(&mut self, event: &mut Value) {
        self.inspect_bytes(event, None);
    }

    pub fn inspect_bytes(&mut self, event: &mut Value, raw_data: Option<&[u8]>) {
        if event["kind"] != "account" {
            return;
        }
        let Some(pubkey) = event["pubkey_hex"].as_str() else {
            return;
        };
        let Some(rule) = self.rules.get_mut(pubkey) else {
            return;
        };
        let mut findings = Vec::new();
        if event["owner_hex"].as_str() != Some(self.loader_hex.as_str()) {
            findings.push(json!({"type":"programdata_owner_changed"}));
        } else if let Some(data_hex) = event["data_hex"].as_str() {
            let decoded = match raw_data {
                Some(bytes) => decode_programdata(bytes),
                None => unhex(data_hex).and_then(|bytes| decode_programdata(&bytes)),
            };
            match decoded {
                Ok((deploy_slot, authority_hex)) => {
                    event["programdata"] = json!({
                        "deploy_slot": deploy_slot,
                        "upgrade_authority_hex": authority_hex,
                    });
                    if authority_hex != rule.expected_authority {
                        findings.push(json!({
                            "type":"upgrade_authority_policy_mismatch",
                            "expected_authority_hex":rule.expected_authority,
                            "observed_authority_hex":authority_hex,
                        }));
                    }
                    if let Some(expected) = rule.expected_deploy_slot {
                        if expected != deploy_slot {
                            findings.push(json!({
                                "type":"deploy_slot_policy_mismatch",
                                "expected_deploy_slot":expected,
                                "observed_deploy_slot":deploy_slot,
                            }));
                        }
                    }
                    if let Some(previous) = rule.last_seen_deploy_slot {
                        if previous != deploy_slot {
                            findings.push(json!({
                                "type":"program_bytecode_deployment_changed",
                                "previous_deploy_slot":previous,
                                "observed_deploy_slot":deploy_slot,
                            }));
                        }
                    }
                    rule.last_seen_deploy_slot = Some(deploy_slot);
                }
                Err(error) => {
                    findings.push(json!({"type":"programdata_decode_error","reason":error}))
                }
            }
        }
        if !findings.is_empty() {
            event["findings"] = json!(findings);
            event["finding_finality"] = json!("observed_only");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programdata_header_decodes_authority_and_slot() {
        let mut data = vec![0; 45];
        data[0..4].copy_from_slice(&3u32.to_le_bytes());
        data[4..12].copy_from_slice(&42u64.to_le_bytes());
        data[12] = 1;
        data[13..45].fill(7);
        assert_eq!(
            decode_programdata(&data).unwrap(),
            (42, Some("07".repeat(32)))
        );
        data[12] = 0;
        assert_eq!(decode_programdata(&data).unwrap(), (42, None));
    }

    const ACCOUNT: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const AUTHORITY: &str = "0303030303030303030303030303030303030303030303030303030303030303";

    fn monitor(expected_authority: &str, expected_deploy_slot: Option<u64>) -> Monitor {
        Monitor {
            rules: HashMap::from([(
                ACCOUNT.to_string(),
                Rule {
                    expected_authority: Some(expected_authority.to_string()),
                    expected_deploy_slot,
                    last_seen_deploy_slot: None,
                },
            )]),
            loader_hex: decode_address(LOADER_V3).unwrap(),
        }
    }

    /// Inspects one ProgramData observation (authority 03..03) and returns
    /// the finding types plus the full event.
    fn observe(monitor: &mut Monitor, deploy_slot: u64) -> (Vec<String>, Value) {
        let mut data = vec![0; 45];
        data[0..4].copy_from_slice(&3u32.to_le_bytes());
        data[4..12].copy_from_slice(&deploy_slot.to_le_bytes());
        data[12] = 1;
        data[13..45].fill(3);
        let mut event = json!({
            "kind":"account", "pubkey_hex":ACCOUNT,
            "owner_hex":monitor.loader_hex, "data_hex":hex(&data),
        });
        monitor.inspect(&mut event);
        let types = event["findings"]
            .as_array()
            .map(|findings| {
                findings
                    .iter()
                    .map(|finding| finding["type"].as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default();
        (types, event)
    }

    #[test]
    fn first_observation_is_policy_mismatch_not_transition() {
        let mut monitor = monitor(&"02".repeat(32), Some(41));
        let (types, event) = observe(&mut monitor, 42);
        assert_eq!(
            types,
            [
                "upgrade_authority_policy_mismatch",
                "deploy_slot_policy_mismatch"
            ]
        );
        let findings = event["findings"].as_array().unwrap();
        assert_eq!(findings[0]["expected_authority_hex"], "02".repeat(32));
        assert_eq!(findings[0]["observed_authority_hex"], AUTHORITY);
        assert_eq!(findings[1]["expected_deploy_slot"], 41);
        assert_eq!(findings[1]["observed_deploy_slot"], 42);
        assert_eq!(event["finding_finality"], "observed_only");
    }

    #[test]
    fn pinned_mismatch_repeats_on_every_differing_observation() {
        let mut monitor = monitor(AUTHORITY, Some(41));
        assert_eq!(observe(&mut monitor, 42).0, ["deploy_slot_policy_mismatch"]);
        // Same slot again: still violates the pin, but no transition.
        assert_eq!(observe(&mut monitor, 42).0, ["deploy_slot_policy_mismatch"]);
        // Matching the pin clears the mismatch, yet the slot did change.
        let (types, event) = observe(&mut monitor, 41);
        assert_eq!(types, ["program_bytecode_deployment_changed"]);
        assert_eq!(event["findings"][0]["previous_deploy_slot"], 42);
        assert_eq!(event["findings"][0]["observed_deploy_slot"], 41);
        assert!(observe(&mut monitor, 41).0.is_empty());
    }

    #[test]
    fn transition_and_pin_mismatch_fire_together() {
        let mut monitor = monitor(AUTHORITY, Some(41));
        assert!(observe(&mut monitor, 41).0.is_empty());
        let (types, event) = observe(&mut monitor, 43);
        assert_eq!(
            types,
            [
                "deploy_slot_policy_mismatch",
                "program_bytecode_deployment_changed"
            ]
        );
        assert_eq!(event["findings"][0]["expected_deploy_slot"], 41);
        assert_eq!(event["findings"][1]["previous_deploy_slot"], 41);
        assert_eq!(event["findings"][1]["observed_deploy_slot"], 43);
        assert_eq!(event["finding_finality"], "observed_only");
    }

    #[test]
    fn unpinned_rule_reports_only_successive_transitions() {
        let mut monitor = monitor(AUTHORITY, None);
        let (types, event) = observe(&mut monitor, 50);
        assert!(types.is_empty());
        assert!(event.get("findings").is_none());
        assert!(event.get("finding_finality").is_none());
        assert_eq!(event["programdata"]["deploy_slot"], 50);
        assert!(observe(&mut monitor, 50).0.is_empty());
        let (types, event) = observe(&mut monitor, 51);
        assert_eq!(types, ["program_bytecode_deployment_changed"]);
        assert_eq!(event["findings"][0]["previous_deploy_slot"], 50);
        assert_eq!(event["finding_finality"], "observed_only");
    }
}
