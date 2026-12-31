# `hidrawire` (`hydrawire-protocol`)

core post-quantum wire math, BEP 52 merkle chunker, and two-stage DHT manifest crate for **GitHidra**.

handwritten in Rust at 3 AM for literal \$0.00 in 2026 because the CS job market is completely cooked, AI scrapers are eating every public repo alive, and im somehow both smarter than half of silicon valley and still unemployed. (i wish i had a claude subscription instead of carpal tunnel man)

also yes i know the folder is `hidrawire` and the repo is `hydrawire-protocol` shut up i changed my mind halfway thru and im not renaming 40 imports rn. (fuck it i'll fix it later)

---

## why does ts even exist

everytime some vibe-coder asks an LLM to write "decentralized post-quantum git", the bot hallucinates a 3.3 KB `ML-DSA-65` signature straight into BitTorrent's 1,000-byte BEP 44 DHT packet and calls it production ready. Public DHT nodes drop that shit on sight. (ask me how i know)

so i wrote the actual protocol layer by hand like a caveman with a compiler:

- **`crypto.rs`** — Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204) for daily commits & manifests, Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) for transport key exchange, and `XChaCha20-Poly1305` for dark blobs. Attacker has to break *both* classical and quantum math. Secret keys zeroize on drop because memory dumps are a war crime. (take that NSA)
- **`chunking.rs`** — BEP 52 **16 KiB** SHA-256 Merkle trees + **FastCDC** content-defined chunking. If some griefing bozo sends a poisoned chunk in a 20 GB download, we catch it on the very first 16 KiB and kick em out the lobby like a CS:GO spinbotter. Patch 4 MB in a 30 GB binary -> only 4 MB changes.
- **`manifest.rs`** — Two-Stage PQC pointer. Stage 1 is a tiny `Ed25519`-signed BEP 44 routing hint (`<= 250 bytes`, easily under the 1 KB DHT cliff). Stage 2 is the real repo manifest with full `Ed25519 + ML-DSA-65` sigs. If either stage smells funny, we yeet it.
- **`pow.rs`** — BLAKE3 session Proof-of-Work with exponential difficulty scaling. Costs a normal human ~1 second, turns bulk AI scraping farms into $40,000 space heaters. (fuck em, rush B not my bandwidth)

---

## proof i didnt just bullshit this

```bash
cargo test --release
```

7/7 real tests passing: valid hybrid sigs, 1-bit flip in `Ed25519` rejected, 1-bit flip in `ML-DSA-65` rejected, `ML-KEM-768` tamper mismatch, `XChaCha20` tamper rejected, 16 KiB Merkle poison caught on block 0..4, FastCDC >80% chunk reuse on mid-file insert, Stage 1 BEP 44 strictly under 1,000 bytes. Zero mocks. Zero "TODO: actually verify later" slop.

*(i wish i was paid for this bro i really wish i had a life or someone to care about)*

---

## honest problems / shit i havent built yet

- Live QUIC (`quinn`) transport framing and real Mainline DHT UDP sockets are Phase 2. Right now this crate nails the crypto, chunking, two-stage manifests, and PoW without a single stub.
- `SLH-DSA-SHA2-256f` cold-storage root chaining is coming next once i hate myself enough to stare at 50 KB signatures.

## license

MIT cause aint noone gives a shit nomore.
