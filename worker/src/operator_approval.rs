//! Detached operator authorization for DeFi configuration changes.
//! The mutable worker policy is only a transport; operator public keys are
//! supplied independently to the worker at startup.
use serde::{Deserialize, Serialize};
use solana_sdk::{
    hash::Hash,
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
};
use std::{collections::HashSet, str::FromStr};

const DOMAIN: &[u8] = b"guardian-kit/config-approval/v1\0";
const ENVELOPE_DOMAIN: &[u8] = b"guardian-kit/config-cap-envelope/v1\0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperatorSignature {
    pub signer: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub id: u64,
    pub execution_epoch: u64,
    pub authorization_nonce: u64,
    pub kind: u8,
    pub value_hex: String,
    pub expires_at_slot: u64,
    #[serde(default)]
    pub review_seconds: u64,
    pub genesis_hash: String,
    #[serde(default)]
    pub operator_signatures: Vec<OperatorSignature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub program: String,
    pub config_account: String,
    pub state: String,
    pub approval: Approval,
}

/// A short-lived, quorum-signed operating envelope for the reviewed Solend
/// market outflow cap. It never authorizes another operation kind.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapEnvelope {
    /// Shared on-chain recovery/authorization generation. Guardian invalidation
    /// and every role/code safety event advances it, unlike normal execution.
    pub authorization_nonce: u64,
    pub created_at_slot: u64,
    pub epoch_start: u64,
    pub epoch_end: u64,
    pub min_cap: u64,
    pub max_cap: u64,
    pub max_step_bps: u16,
    pub expires_at_slot: u64,
    pub review_seconds: u64,
    pub genesis_hash: String,
    #[serde(default)]
    pub operator_signatures: Vec<OperatorSignature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeBundle {
    pub program: String,
    pub config_account: String,
    pub state: String,
    pub envelope: CapEnvelope,
}

#[derive(Clone, Debug)]
pub struct Council {
    signers: HashSet<Pubkey>,
    threshold: usize,
}

impl Council {
    #[allow(dead_code)] // Used by the worker; the shared CLI module only verifies signatures.
    pub fn is_member(&self, key: Pubkey) -> bool {
        self.signers.contains(&key)
    }

    pub fn from_environment() -> Result<Self, String> {
        let keys = std::env::var("GUARDIAN_OPERATOR_PUBKEYS").map_err(|_| {
            "GUARDIAN_OPERATOR_PUBKEYS must list independent operator public keys".to_owned()
        })?;
        let threshold = std::env::var("GUARDIAN_OPERATOR_THRESHOLD")
            .map_err(|_| "GUARDIAN_OPERATOR_THRESHOLD must be set".to_owned())?
            .parse::<usize>()
            .map_err(|_| "invalid GUARDIAN_OPERATOR_THRESHOLD".to_owned())?;
        Self::new(&keys, threshold)
    }

    pub fn new(keys: &str, threshold: usize) -> Result<Self, String> {
        let mut signers = HashSet::new();
        for key in keys.split(',') {
            let key = Pubkey::from_str(key.trim())
                .map_err(|_| "invalid operator public key".to_owned())?;
            if key == Pubkey::default() {
                return Err("default public key cannot approve operations".into());
            }
            if !signers.insert(key) {
                return Err("duplicate operator public key".into());
            }
        }
        if signers.is_empty() || signers.len() > 16 || threshold == 0 || threshold > signers.len() {
            return Err(
                "operator threshold must be between 1 and the number of public keys (max 16)"
                    .into(),
            );
        }
        Ok(Self { signers, threshold })
    }

    pub fn verify(&self, bundle: &Bundle, actual_genesis: &Hash) -> Result<(), String> {
        let message = bundle.message(actual_genesis)?;
        self.verify_signatures(&bundle.approval.operator_signatures, &message)
    }

    pub fn verify_envelope(
        &self,
        bundle: &EnvelopeBundle,
        actual_genesis: &Hash,
    ) -> Result<(), String> {
        let message = bundle.message(actual_genesis)?;
        self.verify_signatures(&bundle.envelope.operator_signatures, &message)
    }

    fn verify_signatures(
        &self,
        signatures: &[OperatorSignature],
        message: &[u8],
    ) -> Result<(), String> {
        if signatures.len() > self.signers.len() {
            return Err("too many operator signatures".into());
        }
        let mut verified = HashSet::new();
        for item in signatures {
            let signer =
                Pubkey::from_str(&item.signer).map_err(|_| "invalid approval signer".to_owned())?;
            if !self.signers.contains(&signer) || !verified.insert(signer) {
                return Err("untrusted or duplicate approval signer".into());
            }
            let signature = Signature::from_str(&item.signature)
                .map_err(|_| "invalid operator signature encoding".to_owned())?;
            if !signature.verify(signer.as_ref(), &message) {
                return Err("operator approval signature verification failed".into());
            }
        }
        if verified.len() < self.threshold {
            return Err(format!(
                "operator approval quorum not met: {}/{}",
                verified.len(),
                self.threshold
            ));
        }
        Ok(())
    }
}

impl EnvelopeBundle {
    pub fn message(&self, actual_genesis: &Hash) -> Result<Vec<u8>, String> {
        let claimed_genesis = Hash::from_str(&self.envelope.genesis_hash)
            .map_err(|_| "invalid envelope genesis hash".to_owned())?;
        if &claimed_genesis != actual_genesis {
            return Err("operator envelope is for another Solana cluster".into());
        }
        let program =
            Pubkey::from_str(&self.program).map_err(|_| "invalid envelope program".to_owned())?;
        let config = Pubkey::from_str(&self.config_account)
            .map_err(|_| "invalid envelope config".to_owned())?;
        let state =
            Pubkey::from_str(&self.state).map_err(|_| "invalid envelope state".to_owned())?;
        let e = &self.envelope;
        if e.epoch_end < e.epoch_start
            || e.epoch_end - e.epoch_start >= 8
            || e.min_cap == 0
            || e.max_cap < e.min_cap
            || !(1..=10_000).contains(&e.max_step_bps)
            || e.expires_at_slot == 0
            || e.created_at_slot == 0
            || e.expires_at_slot <= e.created_at_slot
            || e.expires_at_slot - e.created_at_slot > 3_600
            || e.review_seconds > 86_400
        {
            return Err("invalid cap envelope bounds".into());
        }
        let mut message = Vec::with_capacity(ENVELOPE_DOMAIN.len() + 32 * 4 + 8 * 6 + 2);
        message.extend_from_slice(ENVELOPE_DOMAIN);
        message.extend_from_slice(actual_genesis.as_ref());
        message.extend_from_slice(program.as_ref());
        message.extend_from_slice(config.as_ref());
        message.extend_from_slice(state.as_ref());
        message.extend_from_slice(&e.authorization_nonce.to_le_bytes());
        message.extend_from_slice(&e.created_at_slot.to_le_bytes());
        message.extend_from_slice(&e.epoch_start.to_le_bytes());
        message.extend_from_slice(&e.epoch_end.to_le_bytes());
        message.extend_from_slice(&e.min_cap.to_le_bytes());
        message.extend_from_slice(&e.max_cap.to_le_bytes());
        message.extend_from_slice(&e.max_step_bps.to_le_bytes());
        message.extend_from_slice(&e.expires_at_slot.to_le_bytes());
        message.extend_from_slice(&e.review_seconds.to_le_bytes());
        Ok(message)
    }

    #[allow(dead_code)] // Used by the CLI; the worker shares only verification.
    pub fn sign(&mut self, key: &Keypair) -> Result<(), String> {
        let genesis = Hash::from_str(&self.envelope.genesis_hash)
            .map_err(|_| "invalid envelope genesis hash".to_owned())?;
        let message = self.message(&genesis)?;
        if self
            .envelope
            .operator_signatures
            .iter()
            .any(|item| item.signer == key.pubkey().to_string())
        {
            return Err("operator already signed this envelope".into());
        }
        self.envelope.operator_signatures.push(OperatorSignature {
            signer: key.pubkey().to_string(),
            signature: key.sign_message(&message).to_string(),
        });
        Ok(())
    }
}

impl Bundle {
    pub fn message(&self, actual_genesis: &Hash) -> Result<Vec<u8>, String> {
        let claimed_genesis = Hash::from_str(&self.approval.genesis_hash)
            .map_err(|_| "invalid approval genesis hash".to_owned())?;
        if &claimed_genesis != actual_genesis {
            return Err("operator approval is for another Solana cluster".into());
        }
        let program =
            Pubkey::from_str(&self.program).map_err(|_| "invalid approval program".to_owned())?;
        let config = Pubkey::from_str(&self.config_account)
            .map_err(|_| "invalid approval config".to_owned())?;
        let state =
            Pubkey::from_str(&self.state).map_err(|_| "invalid approval state".to_owned())?;
        let value = hex::decode(&self.approval.value_hex)
            .map_err(|_| "invalid approval value hex".to_owned())?;
        if value.len() != 32
            || !(1..=4).contains(&self.approval.kind)
            || value == [0; 32]
            || self.approval.expires_at_slot == 0
            || self.approval.review_seconds > 86_400
            || (self.approval.kind == 3 && value[..8] == [0; 8])
        {
            return Err("invalid operator approval fields".into());
        }
        let mut message = Vec::with_capacity(DOMAIN.len() + 32 * 5 + 8 * 4 + 1);
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(actual_genesis.as_ref());
        message.extend_from_slice(program.as_ref());
        message.extend_from_slice(config.as_ref());
        message.extend_from_slice(state.as_ref());
        message.extend_from_slice(&self.approval.id.to_le_bytes());
        message.extend_from_slice(&self.approval.execution_epoch.to_le_bytes());
        message.extend_from_slice(&self.approval.authorization_nonce.to_le_bytes());
        message.push(self.approval.kind);
        message.extend_from_slice(&value);
        message.extend_from_slice(&self.approval.expires_at_slot.to_le_bytes());
        message.extend_from_slice(&self.approval.review_seconds.to_le_bytes());
        Ok(message)
    }

    #[allow(dead_code)] // The worker verifies; the operator CLI signs.
    pub fn sign(&mut self, key: &Keypair) -> Result<(), String> {
        let genesis = Hash::from_str(&self.approval.genesis_hash)
            .map_err(|_| "invalid approval genesis hash".to_owned())?;
        let message = self.message(&genesis)?;
        if self
            .approval
            .operator_signatures
            .iter()
            .any(|item| item.signer == key.pubkey().to_string())
        {
            return Err("operator already signed this approval".into());
        }
        self.approval.operator_signatures.push(OperatorSignature {
            signer: key.pubkey().to_string(),
            signature: key.sign_message(&message).to_string(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(genesis: Hash) -> Bundle {
        Bundle {
            program: Pubkey::new_unique().to_string(),
            config_account: Pubkey::new_unique().to_string(),
            state: Pubkey::new_unique().to_string(),
            approval: Approval {
                id: 7,
                execution_epoch: 1,
                authorization_nonce: 0,
                kind: 3,
                value_hex: format!("07{}", "00".repeat(31)),
                expires_at_slot: 1000,
                review_seconds: 5,
                genesis_hash: genesis.to_string(),
                operator_signatures: Vec::new(),
            },
        }
    }

    #[test]
    fn quorum_is_bound_to_all_fields_and_cluster() {
        let genesis = Hash::new_unique();
        let first = Keypair::new();
        let second = Keypair::new();
        let outsider = Keypair::new();
        let council = Council::new(&format!("{},{}", first.pubkey(), second.pubkey()), 2).unwrap();
        let mut approval = bundle(genesis);
        approval.sign(&first).unwrap();
        assert!(council.verify(&approval, &genesis).is_err());
        approval.sign(&second).unwrap();
        council.verify(&approval, &genesis).unwrap();
        let mut changed = approval.clone();
        changed.approval.value_hex = format!("63{}", "00".repeat(31));
        assert!(council.verify(&changed, &genesis).is_err());
        changed.approval.value_hex = format!("07{}01", "00".repeat(30));
        assert!(council.verify(&changed, &genesis).is_err());
        changed = approval.clone();
        changed.approval.id += 1;
        assert!(council.verify(&changed, &genesis).is_err());
        changed = approval.clone();
        changed.approval.execution_epoch += 1;
        assert!(council.verify(&changed, &genesis).is_err());
        changed = approval.clone();
        changed.approval.authorization_nonce += 1;
        assert!(council.verify(&changed, &genesis).is_err());
        assert!(council.verify(&approval, &Hash::new_unique()).is_err());
        let mut untrusted = bundle(genesis);
        untrusted.sign(&outsider).unwrap();
        assert!(council.verify(&untrusted, &genesis).is_err());
        let mut duplicate = approval.clone();
        duplicate
            .approval
            .operator_signatures
            .push(duplicate.approval.operator_signatures[0].clone());
        assert!(council.verify(&duplicate, &genesis).is_err());
    }

    #[test]
    fn legacy_unsigned_approval_cannot_be_loaded() {
        let old = r#"{"id":1,"kind":3,"value_hex":"0100000000000000000000000000000000000000000000000000000000000000","expires_at_slot":1000}"#;
        assert!(serde_json::from_str::<Approval>(old).is_err());
    }

    #[test]
    fn cap_envelope_is_quorum_signed_and_domain_separated() {
        let genesis = Hash::new_unique();
        let a = Keypair::new();
        let b = Keypair::new();
        let council = Council::new(&format!("{},{}", a.pubkey(), b.pubkey()), 2).unwrap();
        let mut bundle = EnvelopeBundle {
            program: Pubkey::new_unique().to_string(),
            config_account: Pubkey::new_unique().to_string(),
            state: Pubkey::new_unique().to_string(),
            envelope: CapEnvelope {
                authorization_nonce: 3,
                created_at_slot: 500,
                epoch_start: 2,
                epoch_end: 4,
                min_cap: 5,
                max_cap: 20,
                max_step_bps: 2_500,
                expires_at_slot: 3_000,
                review_seconds: 60,
                genesis_hash: genesis.to_string(),
                operator_signatures: vec![],
            },
        };
        bundle.sign(&a).unwrap();
        assert!(council.verify_envelope(&bundle, &genesis).is_err());
        bundle.sign(&b).unwrap();
        council.verify_envelope(&bundle, &genesis).unwrap();
        let mut forged = bundle.clone();
        forged.envelope.max_cap = 100;
        assert!(council.verify_envelope(&forged, &genesis).is_err());
        forged = bundle.clone();
        forged.envelope.epoch_end = 5;
        assert!(council.verify_envelope(&forged, &genesis).is_err());
        forged = bundle.clone();
        forged.state = Pubkey::new_unique().to_string();
        assert!(council.verify_envelope(&forged, &genesis).is_err());
        assert!(council
            .verify_envelope(&bundle, &Hash::new_unique())
            .is_err());
        assert_ne!(
            bundle.message(&genesis).unwrap(),
            Bundle {
                program: bundle.program.clone(),
                config_account: bundle.config_account.clone(),
                state: bundle.state.clone(),
                approval: Approval {
                    id: 2,
                    execution_epoch: 2,
                    authorization_nonce: 0,
                    kind: 3,
                    value_hex: format!("0a{}", "00".repeat(31)),
                    expires_at_slot: 10_000,
                    review_seconds: 60,
                    genesis_hash: genesis.to_string(),
                    operator_signatures: vec![],
                },
            }
            .message(&genesis)
            .unwrap()
        );
        let mut invalid = bundle.clone();
        invalid.envelope.epoch_end = invalid.envelope.epoch_start + 16;
        assert!(invalid.message(&genesis).is_err());
        invalid = bundle.clone();
        invalid.envelope.expires_at_slot = invalid.envelope.created_at_slot + 3_601;
        assert!(invalid.message(&genesis).is_err());
    }
}
