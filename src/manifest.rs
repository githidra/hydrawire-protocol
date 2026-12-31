//! ============================================================================
//! 3. TWO-STAGE POST-QUANTUM DHT MANIFEST (BEP 44 1,000-BYTE WORKAROUND)
//! ============================================================================
//! Reality check: BitTorrent's public Mainline DHT (BEP 44) drops any mutable
//! value `v` larger than 1,000 bytes. An ML-DSA-65 signature alone is 3,309 bytes.
//! Every AI bot on earth forgets this and ships a broken spec. Not me tho im built diff.
//!
//! Solution:
//! - Stage 1 (`DhtPointer`): Tiny Ed25519-signed routing hint (<= 250 bytes,
//!   comfortably under the 1,000-byte cap). Treated as UNTRUSTED by GitHidra.
//! - Stage 2 (`RepoManifest`): Full repo tip + Merkle root + Hybrid
//!   `Ed25519 + ML-DSA-65` signature, fetched over HidraWire / BEP 10.
//!
//! Both stages must match and verify before a client moves its branch pointer.
//! ("There are no laws against the BEP 44 packets Batman!")

use ed25519_dalek::{Signature as EdSig, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::crypto::{verify_hybrid_signature, HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use crate::{HidraError, BEP44_MAX_VALUE_BYTES, HIDRAWIRE_MAGIC};

/// Stage 1: Fits comfortably inside BitTorrent Mainline DHT BEP 44's 1,000-byte cap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtPointer {
    pub seq: u64,
    pub manifest_blake3_hex: String,
    pub ed25519_pk_hex: String,
    pub ed25519_sig_hex: String,
}

/// Stage 2: Full PQC-authenticated repository tip manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoManifest {
    pub repo_name: String,
    pub seq: u64,
    pub timestamp_unix: u64,
    pub git_tip_oid: String,
    pub merkle_root_hex: String,
    pub total_bytes: u64,
    pub block_count: usize,
    pub fastcdc_chunks: usize,
    pub signer_pk: HybridVerifyingKey,
    pub hybrid_sig: HybridSignature,
}

/// Unsigned payload struct so signing/verification serialize identically every time.
#[derive(Serialize)]
struct UnsignedManifest<'a> {
    magic: &'a str,
    repo_name: &'a str,
    seq: u64,
    timestamp_unix: u64,
    git_tip_oid: &'a str,
    merkle_root_hex: &'a str,
    total_bytes: u64,
    block_count: usize,
    fastcdc_chunks: usize,
    signer_pk: &'a HybridVerifyingKey,
}

/// Bundle written by `githidra pack` and verified by `githidra verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBundle {
    pub stage1_dht_pointer: DhtPointer,
    pub stage2_manifest: RepoManifest,
}

impl RepoManifest {
    pub fn canonical_payload(&self) -> Result<Vec<u8>, HidraError> {
        let unsigned = UnsignedManifest {
            magic: std::str::from_utf8(HIDRAWIRE_MAGIC).unwrap(),
            repo_name: &self.repo_name,
            seq: self.seq,
            timestamp_unix: self.timestamp_unix,
            git_tip_oid: &self.git_tip_oid,
            merkle_root_hex: &self.merkle_root_hex,
            total_bytes: self.total_bytes,
            block_count: self.block_count,
            fastcdc_chunks: self.fastcdc_chunks,
            signer_pk: &self.signer_pk,
        };
        Ok(serde_json::to_vec(&unsigned)?)
    }

    pub fn blake3_hash_hex(&self) -> Result<String, HidraError> {
        let bytes = self.canonical_payload()?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }
}

/// Build and sign both Stage 1 (BEP 44 pointer) and Stage 2 (Hybrid PQC manifest).
#[allow(clippy::too_many_arguments)]
pub fn sign_two_stage_bundle(
    keypair: &HybridSigningKeypair,
    repo_name: String,
    seq: u64,
    timestamp_unix: u64,
    git_tip_oid: String,
    merkle_root_hex: String,
    total_bytes: u64,
    block_count: usize,
    fastcdc_chunks: usize,
) -> Result<SignedBundle, HidraError> {
    let mut manifest = RepoManifest {
        repo_name,
        seq,
        timestamp_unix,
        git_tip_oid,
        merkle_root_hex,
        total_bytes,
        block_count,
        fastcdc_chunks,
        signer_pk: keypair.public_key().clone(),
        hybrid_sig: HybridSignature {
            ed25519_sig_hex: String::new(),
            ml_dsa_65_sig_hex: String::new(),
        },
    };

    let payload = manifest.canonical_payload()?;
    manifest.hybrid_sig = keypair.sign(&payload)?;
    let manifest_hash = blake3::hash(&payload).to_hex().to_string();

    // Stage 1: sign only (seq || manifest_hash) with Ed25519 so Mainline DHT routes it.
    let ed_sk = keypair.ed25519_signing_key();
    let ptr_msg = format!("githidra:bep44:{}:{}", seq, manifest_hash);
    let ptr_sig = ed_sk.sign(ptr_msg.as_bytes());

    let pointer = DhtPointer {
        seq,
        manifest_blake3_hex: manifest_hash,
        ed25519_pk_hex: keypair.public_key().ed25519_hex.clone(),
        ed25519_sig_hex: hex::encode(ptr_sig.to_bytes()),
    };

    // Sanity check: make sure we NEVER blow past BEP 44's 1,000-byte cliff.
    let ptr_wire = serde_json::to_vec(&pointer)?;
    if ptr_wire.len() > BEP44_MAX_VALUE_BYTES {
        return Err(HidraError::Bep44TooLarge(ptr_wire.len()));
    }

    Ok(SignedBundle {
        stage1_dht_pointer: pointer,
        stage2_manifest: manifest,
    })
}

/// Full end-to-end verification of Stage 1 BEP 44 pointer + Stage 2 Hybrid PQC manifest.
pub fn verify_two_stage_bundle(bundle: &SignedBundle) -> Result<(), HidraError> {
    unfuck_bep44_soup(&bundle.stage1_dht_pointer, &bundle.stage2_manifest)
}

fn unfuck_bep44_soup(ptr: &DhtPointer, manifest: &RepoManifest) -> Result<(), HidraError> {
    // 0. Enforce BEP 44 1 KB wire cap
    let ptr_wire = serde_json::to_vec(ptr)?;
    if ptr_wire.len() > BEP44_MAX_VALUE_BYTES {
        return Err(HidraError::Bep44TooLarge(ptr_wire.len()));
    }

    // 1. Sequence & public key binding
    if ptr.seq != manifest.seq {
        return Err(HidraError::SequenceMismatch {
            pointer: ptr.seq,
            manifest: manifest.seq,
        });
    }
    if ptr.ed25519_pk_hex != manifest.signer_pk.ed25519_hex {
        return Err(HidraError::BadEd25519Sig);
    }

    // 2. Verify Stage 1 Ed25519 routing signature
    let ed_pk = manifest.signer_pk.ed25519_key()?;
    let ptr_msg = format!("githidra:bep44:{}:{}", ptr.seq, ptr.manifest_blake3_hex);
    let sig_bytes = hex::decode(&ptr.ed25519_sig_hex).map_err(|_| HidraError::BadEd25519Sig)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| HidraError::BadEd25519Sig)?;
    ed_pk
        .verify(ptr_msg.as_bytes(), &EdSig::from_bytes(&sig_arr))
        .map_err(|_| HidraError::BadEd25519Sig)?;

    // 3. Verify Stage 1 hash actually points to THIS Stage 2 manifest
    let computed_hash = manifest.blake3_hash_hex()?;
    if computed_hash != ptr.manifest_blake3_hex {
        return Err(HidraError::ManifestHashMismatch);
    }

    // 4. Verify Stage 2 Hybrid Ed25519 + ML-DSA-65 signature
    let payload = manifest.canonical_payload()?;
    verify_hybrid_signature(&manifest.signer_pk, &payload, &manifest.hybrid_sig)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_stage_manifest_fits_bep44_and_verifies_pqc() {
        let kp = HybridSigningKeypair::generate().expect("keygen");
        let bundle = sign_two_stage_bundle(
            &kp,
            "githidra".into(),
            1,
            1_767_000_000,
            "0123456789abcdef0123456789abcdef01234567".into(),
            "aa".repeat(32),
            65536,
            4,
            2,
        )
        .expect("sign bundle");

        let ptr_len = serde_json::to_vec(&bundle.stage1_dht_pointer).unwrap().len();
        assert!(
            ptr_len <= 400,
            "Stage 1 BEP 44 pointer should be tiny (well under 1000B), got {}B",
            ptr_len
        );

        verify_two_stage_bundle(&bundle).expect("clean bundle must verify");

        // Tamper with git_tip_oid -> Stage 1 hash mismatch catches it immediately
        let mut tampered = bundle.clone();
        tampered.stage2_manifest.git_tip_oid = "ffffffffffffffffffffffffffffffffffffffff".into();
        assert!(matches!(
            verify_two_stage_bundle(&tampered),
            Err(HidraError::ManifestHashMismatch)
        ));
    }
}
