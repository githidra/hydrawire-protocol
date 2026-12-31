//! ============================================================================
//! 4. ANTI-AI SCRAPER SESSION PROOF-OF-WORK (BLAKE3)
//! ============================================================================
//! Per-chunk PoW would murder normal users cloning big repos (16 mins for 1,000 chunks,
//! who wrote that spec lmao).
//! Per-session PoW (~1s puzzle = 50 MB / 10 min quota) is invisible to a human
//! dev and turns bulk AI scraping farms into $40,000 space heaters. (fuck em)
//! Oh you want to train GPT-69 on my handwritten code for free? Solve 22 zero bits first bozo.

use serde::{Deserialize, Serialize};

use crate::HidraError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowChallenge {
    pub peer_nonce: [u8; 16],
    pub epoch: u64,
    pub difficulty_bits: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowSolution {
    pub nonce: u64,
    pub digest_hex: String,
}

/// Exponential PoW escalation for Tor/I2P flooders or pure leechers.
/// Each strike adds +1 bit (2x CPU work), capped at 32 bits so we don't overflow u8.
pub fn escalate_difficulty(base_bits: u8, strikes: u8) -> u8 {
    base_bits.saturating_add(strikes).min(32)
}

/// Brute-force a valid BLAKE3 PoW nonce for `challenge`.
pub fn solve_challenge(challenge: &PowChallenge) -> PowSolution {
    slap_the_pow_tax(challenge)
}

fn slap_the_pow_tax(challenge: &PowChallenge) -> PowSolution {
    let mut nonce: u64 = 0;
    loop {
        let hash = pow_hash(challenge, nonce);
        if count_leading_zero_bits(&hash) >= challenge.difficulty_bits {
            return PowSolution {
                nonce,
                digest_hex: hex::encode(hash),
            };
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Verify a peer's PoW solution in ~100 nanoseconds.
pub fn verify_solution(challenge: &PowChallenge, solution: &PowSolution) -> Result<(), HidraError> {
    let hash = pow_hash(challenge, solution.nonce);
    if hex::encode(hash) != solution.digest_hex {
        return Err(HidraError::BadPow {
            required: challenge.difficulty_bits,
        });
    }
    if count_leading_zero_bits(&hash) < challenge.difficulty_bits {
        return Err(HidraError::BadPow {
            required: challenge.difficulty_bits,
        });
    }
    Ok(())
}

fn pow_hash(challenge: &PowChallenge, nonce: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"githidra:pow:v1:");
    h.update(&challenge.peer_nonce);
    h.update(&challenge.epoch.to_le_bytes());
    h.update(&[challenge.difficulty_bits]);
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

fn count_leading_zero_bits(bytes: &[u8; 32]) -> u8 {
    let mut bits: u8 = 0;
    for &b in bytes {
        if b == 0 {
            bits = bits.saturating_add(8);
        } else {
            bits = bits.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_solves_verifies_and_rejects_cheaters() {
        let ch = PowChallenge {
            peer_nonce: [0x69; 16],
            epoch: 42,
            difficulty_bits: 12,
        };
        let sol = solve_challenge(&ch);
        verify_solution(&ch, &sol).expect("valid PoW must pass");

        // Wrong nonce must fail
        let mut fake = sol.clone();
        fake.nonce = fake.nonce.wrapping_add(1);
        assert!(matches!(
            verify_solution(&ch, &fake),
            Err(HidraError::BadPow { required: 12 })
        ));

        // Escalation doubles work per strike
        assert_eq!(escalate_difficulty(16, 0), 16);
        assert_eq!(escalate_difficulty(16, 3), 19);
        assert_eq!(escalate_difficulty(28, 10), 32);
    }
}
