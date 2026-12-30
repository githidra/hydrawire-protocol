//! # hidrawire
//!
//! Core post-quantum cryptography, BEP 52 16 KiB Merkle proofs, FastCDC binary
//! chunking, two-stage BEP 44 DHT manifests, and anti-scraper session PoW for GitHidra.
//!
//! Handwritten in Rust because letting an AI hallucinate crypto glue is a felony.
//! (I wish I had a Claude subscription or a real job in 2026)

pub mod chunking;
pub mod crypto;
pub mod manifest;
pub mod pow;

use thiserror::Error;

/// Protocol magic banner so we don't accidentally parse random BitTorrent garbage.
pub const HIDRAWIRE_MAGIC: &[u8; 8] = b"HIDRA001";

/// Public Mainline DHT BEP 44 strictly caps mutable `v` payloads at 1,000 bytes.
/// Anything bigger gets silently dropped by the swarm (ask me how I know).
pub const BEP44_MAX_VALUE_BYTES: usize = 1000;

/// BEP 52 standard block size: 16 KiB. Poisoned chunks die on the very first block.
pub const BEP52_BLOCK_SIZE: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum HidraError {
    #[error("classical Ed25519 signature verification failed")]
    BadEd25519Sig,

    #[error("post-quantum ML-DSA-65 signature verification failed")]
    BadMlDsaSig,

    #[error("invalid key material or length: {0}")]
    InvalidKey(&'static str),

    #[error("post-quantum KEM failure: {0}")]
    KemFailure(&'static str),

    #[error("AEAD decryption/authentication failed (tampered ciphertext or wrong key)")]
    AeadFailure,

    #[error("BEP 44 payload size {0} exceeds 1000-byte Mainline DHT limit")]
    Bep44TooLarge(usize),

    #[error("manifest hash mismatch between Stage 1 DHT pointer and Stage 2 manifest")]
    ManifestHashMismatch,

    #[error("sequence number mismatch between Stage 1 ({pointer}) and Stage 2 ({manifest})")]
    SequenceMismatch { pointer: u64, manifest: u64 },

    #[error("Merkle proof verification failed for block {0} (poisoned chunk detected)")]
    BadMerkleProof(usize),

    #[error("session PoW solution failed verification (needed {required} leading zero bits)")]
    BadPow { required: u8 },

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}
