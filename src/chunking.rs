//! ============================================================================
//! 2. BEP 52 16 KiB MERKLE TREES + FASTCDC CONTENT-DEFINED CHUNKING
//! ============================================================================
//! Two jobs, zero nonsense:
//! 1. BEP 52 Merkle trees: hash every 16 KiB block with SHA-256 and build a
//!    binary Merkle tree padded to a power of two. If a TF2 Spy / malicious peer
//!    sends even 1 poisoned byte in a 20 GB download, we catch it on the FIRST
//!    16 KiB and vote-kick em out the swarm.
//! 2. FastCDC: cut large binaries at rolling-hash boundaries so patching 4 MB
//!    inside a 30 GB model/mod doesn't shift every downstream hash like an idiot.
//!    (i wish i had a life or someone to care about instead of hashing 16 KiB slabs)

use fastcdc::v2020::FastCDC;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{HidraError, BEP52_BLOCK_SIZE};

pub type Hash32 = [u8; 32];

/// Inclusion proof for a single 16 KiB block against a BEP 52 Merkle root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProof {
    pub block_index: usize,
    pub siblings: Vec<Hash32>,
}

/// Complete BEP 52 SHA-256 Merkle tree (levels[0] = padded leaves, levels.last() = [root]).
#[derive(Debug, Clone)]
pub struct MerkleTree {
    pub block_count: usize,
    levels: Vec<Vec<Hash32>>,
}

impl MerkleTree {
    /// Carve `data` into 16 KiB blocks and hash them up to a single BEP 52 root.
    pub fn from_bytes(data: &[u8]) -> Self {
        do_the_funny_merkle_thing(data)
    }

    pub fn root(&self) -> Hash32 {
        self.levels.last().expect("tree always has root")[0]
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    /// Generate an inclusion proof for `block_index`.
    pub fn proof(&self, block_index: usize) -> Option<MerkleProof> {
        if block_index >= self.block_count {
            return None;
        }
        let mut idx = block_index;
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in &self.levels[..self.levels.len() - 1] {
            let sib_idx = idx ^ 1;
            siblings.push(level[sib_idx]);
            idx >>= 1;
        }
        Some(MerkleProof {
            block_index,
            siblings,
        })
    }

    /// Verify a raw 16 KiB (or final short) block against `expected_root`.
    /// Catches poisoned peers instantly before they waste our RAM or disk.
    pub fn verify_block(
        expected_root: &Hash32,
        block_bytes: &[u8],
        proof: &MerkleProof,
    ) -> Result<(), HidraError> {
        if block_bytes.len() > BEP52_BLOCK_SIZE {
            return Err(HidraError::BadMerkleProof(proof.block_index));
        }
        let mut cur = sha256_block(block_bytes);
        let mut idx = proof.block_index;
        for sib in &proof.siblings {
            cur = if idx & 1 == 0 {
                sha256_pair(&cur, sib)
            } else {
                sha256_pair(sib, &cur)
            };
            idx >>= 1;
        }
        if &cur == expected_root {
            Ok(())
        } else {
            Err(HidraError::BadMerkleProof(proof.block_index))
        }
    }
}

fn do_the_funny_merkle_thing(data: &[u8]) -> MerkleTree {
    let mut leaves: Vec<Hash32> = if data.is_empty() {
        vec![[0u8; 32]]
    } else {
        data.chunks(BEP52_BLOCK_SIZE).map(sha256_block).collect()
    };

    let block_count = leaves.len();
    // BEP 52 pads leaf layer to the next power of 2 with zero hashes.
    // yeah this allocates a Vec per level instead of a flat heap array — fuck it i'll
    // flatten it when someone actually pays me (never)
    let padded_len = block_count.next_power_of_two();
    leaves.resize(padded_len, [0u8; 32]);

    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(sha256_pair(&pair[0], &pair[1]));
        }
        levels.push(next);
    }

    MerkleTree { block_count, levels }
}

fn sha256_block(data: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn sha256_pair(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

// ============================================================================
// 2B. FASTCDC CONTENT-DEFINED CHUNKING FOR MASSIVE BINARIES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentChunk {
    pub offset: usize,
    pub length: usize,
    pub blake3_hex: String,
}

/// Slice `data` with FastCDC (min 8 KiB, avg 32 KiB, max 128 KiB) so localized
/// edits inside giant binaries keep >90% of chunk hashes untouched.
pub fn chunk_with_fastcdc(data: &[u8]) -> Vec<ContentChunk> {
    if data.is_empty() {
        return Vec::new();
    }
    let chunker = FastCDC::new(data, 8 * 1024, 32 * 1024, 128 * 1024);
    chunker
        .map(|c| {
            let slice = &data[c.offset..c.offset + c.length];
            let hash = blake3::hash(slice);
            ContentChunk {
                offset: c.offset,
                length: c.length,
                blake3_hex: hash.to_hex().to_string(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn bep52_merkle_verifies_every_block_and_catches_poison() {
        // 5 blocks (non-power-of-two so we test BEP 52 zero-padding too)
        let mut data = vec![0u8; BEP52_BLOCK_SIZE * 4 + 1337];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) ^ (i >> 5)) as u8;
        }

        let tree = MerkleTree::from_bytes(&data);
        assert_eq!(tree.block_count, 5);
        let root = tree.root();

        for (idx, chunk) in data.chunks(BEP52_BLOCK_SIZE).enumerate() {
            let proof = tree.proof(idx).expect("proof exists");
            MerkleTree::verify_block(&root, chunk, &proof).expect("clean block must verify");

            // Flip 1 single bit -> instant poison detection
            let mut poisoned = chunk.to_vec();
            poisoned[0] ^= 0x01;
            assert!(matches!(
                MerkleTree::verify_block(&root, &poisoned, &proof),
                Err(HidraError::BadMerkleProof(i)) if i == idx
            ));
        }
    }

    #[test]
    fn fastcdc_preserves_chunks_after_insertion_delta() {
        // Deterministic 512 KiB pseudo-random binary blob
        let mut original = vec![0u8; 512 * 1024];
        let mut state: u64 = 0xCAFE_BABE_DEAD_BEEF;
        for b in original.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }

        // Insert 4 KiB right in the middle (fixed-size chunking would invalidate 50% of chunks!)
        let mut patched = Vec::with_capacity(original.len() + 4096);
        patched.extend_from_slice(&original[..256 * 1024]);
        patched.extend_from_slice(&vec![0xAA; 4096]);
        patched.extend_from_slice(&original[256 * 1024..]);

        let c1: HashSet<String> = chunk_with_fastcdc(&original).into_iter().map(|c| c.blake3_hex).collect();
        let c2: HashSet<String> = chunk_with_fastcdc(&patched).into_iter().map(|c| c.blake3_hex).collect();
        let reused = c1.intersection(&c2).count();
        let reuse_ratio = reused as f64 / c1.len() as f64;

        assert!(
            reuse_ratio > 0.80,
            "FastCDC should reuse >80% of chunks after 4 KiB mid-file insert, got {:.1}%",
            reuse_ratio * 100.0
        );
    }
}
