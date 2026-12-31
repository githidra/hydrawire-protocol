//! ============================================================================
//! 1. HYBRID POST-QUANTUM CRYPTOGRAPHY
//! ============================================================================
//! Rules of the house:
//! - Never trust classical crypto alone (Harvest Now, Decrypt Later).
//! - Never trust brand-new lattice math alone either (trust issues, mostly).
//! - Attacker has to break BOTH Ed25519 AND NIST FIPS 204 ML-DSA-65 to forge a commit,
//!   and BOTH X25519 AND NIST FIPS 203 ML-KEM-768 to decrypt wire traffic.
//!
//! If you're reading this at 3 AM wondering why I'm doing this handwritten instead of
//! paying $200/mo for an AI agent: because i'm broke, i wish i was paid, and AI writes
//! CVE factories while confidently saying "Certainly! Here is your secure implementation!"
//! fuck me and fuck y'all, at least this compiles and actually verifies.

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature as EdSig, Signer, SigningKey as EdSigningKey, Verifier, VerifyingKey as EdVerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::HidraError;

const HYBRID_SIG_DOMAIN: &[u8] = b"githidra:hybrid-sig:v1:";
const HYBRID_KEM_KDF_CTX: &str = "githidra 2026 hybrid-kem x25519+ml-kem-768";

// ============================================================================
// 1A. HYBRID DAILY SIGNATURES (Ed25519 + ML-DSA-65 / NIST FIPS 204)
// ============================================================================

/// Public verifying key: 32-byte Ed25519 + 1952-byte ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridVerifyingKey {
    pub ed25519_hex: String,
    pub ml_dsa_65_hex: String,
}

impl HybridVerifyingKey {
    /// Short human-readable repo identity prefix (`pq_pk_<16 hex chars>`).
    pub fn short_id(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.ed25519_hex.as_bytes());
        hasher.update(self.ml_dsa_65_hex.as_bytes());
        let digest = hasher.finalize();
        format!("pq_pk_{}", &hex::encode(digest.as_bytes())[..16])
    }

    pub fn ed25519_key(&self) -> Result<EdVerifyingKey, HidraError> {
        let bytes = hex::decode(&self.ed25519_hex).map_err(|_| HidraError::InvalidKey("bad ed25519 hex"))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| HidraError::InvalidKey("ed25519 pk must be 32 bytes"))?;
        EdVerifyingKey::from_bytes(&arr).map_err(|_| HidraError::InvalidKey("invalid ed25519 point"))
    }

    pub fn ml_dsa_key(&self) -> Result<ml_dsa_65::PublicKey, HidraError> {
        let bytes = hex::decode(&self.ml_dsa_65_hex).map_err(|_| HidraError::InvalidKey("bad ml-dsa-65 hex"))?;
        let arr: [u8; ml_dsa_65::PK_LEN] = bytes
            .try_into()
            .map_err(|_| HidraError::InvalidKey("ml-dsa-65 pk wrong length"))?;
        ml_dsa_65::PublicKey::try_from_bytes(arr).map_err(|_| HidraError::InvalidKey("invalid ml-dsa-65 pk"))
    }
}

/// Combined signature: 64-byte Ed25519 + 3309-byte ML-DSA-65.
/// Yeah it's 3.3 KB. Cry about it to Shor's algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519_sig_hex: String,
    pub ml_dsa_65_sig_hex: String,
}

/// Secret signing keypair. Wiped from RAM on drop because memory dumps are a war crime.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSigningKeypair {
    ed25519_secret: [u8; 32],
    ml_dsa_65_secret: Vec<u8>,
    #[zeroize(skip)]
    public: HybridVerifyingKey,
}

/// Serializable vault blob for disk storage (keep permissions tight or nuke it).
#[derive(Serialize, Deserialize)]
pub struct SerializedKeypair {
    pub ed25519_secret_hex: String,
    pub ml_dsa_65_secret_hex: String,
    pub public: HybridVerifyingKey,
}

impl HybridSigningKeypair {
    /// Generate a fresh Hybrid Ed25519 + ML-DSA-65 identity from OS entropy.
    pub fn generate() -> Result<Self, HidraError> {
        let mut csprng = OsRng;
        let ed = EdSigningKey::generate(&mut csprng);
        let ed_pk = ed.verifying_key();

        let (pq_pk, pq_sk) =
            ml_dsa_65::try_keygen().map_err(|_| HidraError::InvalidKey("ml-dsa-65 keygen failed"))?;

        let public = HybridVerifyingKey {
            ed25519_hex: hex::encode(ed_pk.to_bytes()),
            ml_dsa_65_hex: hex::encode(pq_pk.into_bytes()),
        };

        Ok(Self {
            ed25519_secret: ed.to_bytes(),
            ml_dsa_65_secret: pq_sk.into_bytes().to_vec(),
            public,
        })
    }

    pub fn public_key(&self) -> &HybridVerifyingKey {
        &self.public
    }

    /// Raw Ed25519 signing key needed exclusively for Stage 1 BEP 44 DHT routing envelopes.
    pub fn ed25519_signing_key(&self) -> EdSigningKey {
        EdSigningKey::from_bytes(&self.ed25519_secret)
    }

    pub fn to_serialized(&self) -> SerializedKeypair {
        SerializedKeypair {
            ed25519_secret_hex: hex::encode(self.ed25519_secret),
            ml_dsa_65_secret_hex: hex::encode(&self.ml_dsa_65_secret),
            public: self.public.clone(),
        }
    }

    pub fn from_serialized(blob: SerializedKeypair) -> Result<Self, HidraError> {
        let ed_bytes = hex::decode(&blob.ed25519_secret_hex)
            .map_err(|_| HidraError::InvalidKey("bad ed25519 sk hex"))?;
        let ed_arr: [u8; 32] = ed_bytes
            .try_into()
            .map_err(|_| HidraError::InvalidKey("ed25519 sk must be 32 bytes"))?;
        let pq_bytes = hex::decode(&blob.ml_dsa_65_secret_hex)
            .map_err(|_| HidraError::InvalidKey("bad ml-dsa-65 sk hex"))?;
        if pq_bytes.len() != ml_dsa_65::SK_LEN {
            return Err(HidraError::InvalidKey("ml-dsa-65 sk wrong length"));
        }
        Ok(Self {
            ed25519_secret: ed_arr,
            ml_dsa_65_secret: pq_bytes,
            public: blob.public,
        })
    }

    /// Sign `msg` with BOTH Ed25519 and ML-DSA-65 under a fixed domain separator.
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, HidraError> {
        let framed = slap_domain_sep(msg);

        // Classical half (fast, tiny, doomed in 2040)
        let ed = EdSigningKey::from_bytes(&self.ed25519_secret);
        let ed_sig = ed.sign(&framed);

        // Post-quantum half (FIPS 204 ML-DSA-65 — 3.3 KB chonker, cry about it)
        // yeah cloning the sk vec here is mildly ugly, fuck it i'll zeroize-slice it later
        let sk_arr: [u8; ml_dsa_65::SK_LEN] = self
            .ml_dsa_65_secret
            .clone()
            .try_into()
            .map_err(|_| HidraError::InvalidKey("ml-dsa-65 sk corrupted"))?;
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|_| HidraError::InvalidKey("ml-dsa-65 sk decode failed"))?;
        let pq_sig = pq_sk
            .try_sign(&framed, b"githidra")
            .map_err(|_| HidraError::BadMlDsaSig)?;

        Ok(HybridSignature {
            ed25519_sig_hex: hex::encode(ed_sig.to_bytes()),
            ml_dsa_65_sig_hex: hex::encode(pq_sig),
        })
    }
}

/// Verify BOTH halves of a HybridSignature. If either half fails, yeet the whole thing.
pub fn verify_hybrid_signature(
    pk: &HybridVerifyingKey,
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<(), HidraError> {
    unfuck_hybrid_sig_check(pk, msg, sig)
}

fn slap_domain_sep(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HYBRID_SIG_DOMAIN.len() + msg.len());
    out.extend_from_slice(HYBRID_SIG_DOMAIN);
    out.extend_from_slice(msg);
    out
}

fn unfuck_hybrid_sig_check(
    pk: &HybridVerifyingKey,
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<(), HidraError> {
    let framed = slap_domain_sep(msg);

    // 1. Check Ed25519 first (cheap fast-reject before touching lattice math)
    let ed_pk = pk.ed25519_key()?;
    let ed_sig_bytes = hex::decode(&sig.ed25519_sig_hex).map_err(|_| HidraError::BadEd25519Sig)?;
    let ed_sig_arr: [u8; 64] = ed_sig_bytes.try_into().map_err(|_| HidraError::BadEd25519Sig)?;
    let ed_sig = EdSig::from_bytes(&ed_sig_arr);
    ed_pk.verify(&framed, &ed_sig).map_err(|_| HidraError::BadEd25519Sig)?;

    // 2. Check ML-DSA-65 (NIST FIPS 204)
    let pq_pk = pk.ml_dsa_key()?;
    let pq_sig_bytes = hex::decode(&sig.ml_dsa_65_sig_hex).map_err(|_| HidraError::BadMlDsaSig)?;
    let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = pq_sig_bytes.try_into().map_err(|_| HidraError::BadMlDsaSig)?;
    if !pq_pk.verify(&framed, &pq_sig_arr, b"githidra") {
        return Err(HidraError::BadMlDsaSig);
    }

    Ok(())
}

// ============================================================================
// 1B. HYBRID TRANSPORT KEY EXCHANGE (X25519 + ML-KEM-768 / NIST FIPS 203)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub x25519_bytes: [u8; 32],
    pub ml_kem_768_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    pub ephemeral_x25519_pk: [u8; 32],
    pub ml_kem_768_ct: Vec<u8>,
}

/// Shared 32-byte session secret derived from BOTH X25519 and ML-KEM-768.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSessionKey(pub [u8; 32]);

pub struct HybridKemKeypair {
    x25519_sk: X25519Secret,
    ml_kem_dk: ml_kem_768::DecapsKey,
    public: HybridKemPublicKey,
}

impl HybridKemKeypair {
    pub fn generate() -> Result<Self, HidraError> {
        let x25519_sk = X25519Secret::random_from_rng(OsRng);
        let x25519_pk = X25519Public::from(&x25519_sk);

        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| HidraError::KemFailure("keygen failed"))?;
        let public = HybridKemPublicKey {
            x25519_bytes: x25519_pk.to_bytes(),
            ml_kem_768_bytes: ek.into_bytes().to_vec(),
        };

        Ok(Self {
            x25519_sk,
            ml_kem_dk: dk,
            public,
        })
    }

    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    /// Receiver side: combine X25519 DH + ML-KEM-768 decapsulation via BLAKE3 KDF.
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> Result<SharedSessionKey, HidraError> {
        let peer_x = X25519Public::from(ct.ephemeral_x25519_pk);
        let dh_shared = self.x25519_sk.diffie_hellman(&peer_x);

        let ct_arr: [u8; ml_kem_768::CT_LEN] = ct
            .ml_kem_768_ct
            .clone()
            .try_into()
            .map_err(|_| HidraError::KemFailure("bad ml-kem ciphertext len"))?;
        let pq_ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| HidraError::KemFailure("invalid ml-kem ciphertext"))?;
        let pq_shared = self
            .ml_kem_dk
            .try_decaps(&pq_ct)
            .map_err(|_| HidraError::KemFailure("ml-kem decaps failed"))?;

        Ok(cook_the_hybrid_key(dh_shared.as_bytes(), &pq_shared.into_bytes()))
    }
}

/// Sender side: encapsulate a fresh hybrid session key to `peer_pk`.
pub fn hybrid_encapsulate(
    peer_pk: &HybridKemPublicKey,
) -> Result<(HybridKemCiphertext, SharedSessionKey), HidraError> {
    let eph_sk = X25519Secret::random_from_rng(OsRng);
    let eph_pk = X25519Public::from(&eph_sk);
    let dh_shared = eph_sk.diffie_hellman(&X25519Public::from(peer_pk.x25519_bytes));

    let ek_arr: [u8; ml_kem_768::EK_LEN] = peer_pk
        .ml_kem_768_bytes
        .clone()
        .try_into()
        .map_err(|_| HidraError::KemFailure("bad ml-kem ek len"))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|_| HidraError::KemFailure("invalid ml-kem ek"))?;
    let (pq_shared, pq_ct) = ek
        .try_encaps()
        .map_err(|_| HidraError::KemFailure("ml-kem encaps failed"))?;

    let ct = HybridKemCiphertext {
        ephemeral_x25519_pk: eph_pk.to_bytes(),
        ml_kem_768_ct: pq_ct.into_bytes().to_vec(),
    };
    let key = cook_the_hybrid_key(dh_shared.as_bytes(), &pq_shared.into_bytes());
    Ok((ct, key))
}

/// Mix both classical and PQ shared secrets so breaking one gives the attacker fuck all.
/// "Jesse, we need to derive a 256-bit hybrid session key."
fn cook_the_hybrid_key(classical: &[u8; 32], pq: &[u8; 32]) -> SharedSessionKey {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(classical);
    material[32..].copy_from_slice(pq);
    let derived = blake3::derive_key(HYBRID_KEM_KDF_CTX, &material);
    material.zeroize();
    SharedSessionKey(derived)
}

// ============================================================================
// 1C. SYMMETRIC AEAD (XChaCha20-Poly1305) FOR DARK REPOS & SHARDS
// ============================================================================

/// Encrypts `plaintext` with a random 192-bit nonce prepended to the output.
/// 256-bit key = 128-bit post-quantum security even after Grover's algorithm.
pub fn encrypt_dark_blob(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, HidraError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| HidraError::AeadFailure)?;

    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts a blob produced by `encrypt_dark_blob`.
pub fn decrypt_dark_blob(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, HidraError> {
    if blob.len() < 24 + 16 {
        return Err(HidraError::AeadFailure);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&blob[..24]);
    cipher
        .decrypt(nonce, &blob[24..])
        .map_err(|_| HidraError::AeadFailure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_sign_verify_and_tamper_detection() {
        let kp = HybridSigningKeypair::generate().expect("keygen");
        let msg = b"commit 0xdeadbeef: delete centralized servers";
        let sig = kp.sign(msg).expect("sign");

        // Valid signature passes
        verify_hybrid_signature(kp.public_key(), msg, &sig).expect("valid sig must verify");

        // Flip 1 byte in message -> must fail
        assert!(verify_hybrid_signature(kp.public_key(), b"commit 0xdeadbeee", &sig).is_err());

        // Flip 1 bit in Ed25519 signature -> must fail with BadEd25519Sig
        let mut bad_ed = sig.clone();
        let mut raw = hex::decode(&bad_ed.ed25519_sig_hex).unwrap();
        raw[0] ^= 0x01;
        bad_ed.ed25519_sig_hex = hex::encode(raw);
        assert!(matches!(
            verify_hybrid_signature(kp.public_key(), msg, &bad_ed),
            Err(HidraError::BadEd25519Sig)
        ));

        // Flip 1 bit in ML-DSA-65 signature -> must fail with BadMlDsaSig
        let mut bad_pq = sig.clone();
        let mut raw_pq = hex::decode(&bad_pq.ml_dsa_65_sig_hex).unwrap();
        raw_pq[42] ^= 0x80;
        bad_pq.ml_dsa_65_sig_hex = hex::encode(raw_pq);
        assert!(matches!(
            verify_hybrid_signature(kp.public_key(), msg, &bad_pq),
            Err(HidraError::BadMlDsaSig)
        ));
    }

    #[test]
    fn hybrid_kem_round_trip() {
        let bob = HybridKemKeypair::generate().expect("bob kem");
        let (ct, alice_secret) = hybrid_encapsulate(bob.public_key()).expect("encaps");
        let bob_secret = bob.decapsulate(&ct).expect("decaps");
        assert_eq!(alice_secret.0, bob_secret.0);

        // Tampering with ML-KEM ciphertext changes the implicit-reject secret -> mismatch
        let mut poisoned_ct = ct.clone();
        poisoned_ct.ml_kem_768_ct[0] ^= 0xFF;
        let bad_secret = bob.decapsulate(&poisoned_ct).expect("implicit reject still outputs key");
        assert_ne!(alice_secret.0, bad_secret.0);
    }

    #[test]
    fn dark_blob_aead_round_trip() {
        let key = [0x42u8; 32];
        let secret = b"hidra-dark://top-secret-repo-shard";
        let enc = encrypt_dark_blob(&key, secret).expect("encrypt");
        let dec = decrypt_dark_blob(&key, &enc).expect("decrypt");
        assert_eq!(dec, secret);

        // Flip 1 bit in ciphertext -> AEAD must reject
        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_dark_blob(&key, &tampered).is_err());
    }
}
