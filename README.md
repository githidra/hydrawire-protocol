# `hidrawire`

The core post-quantum wire protocol, Merkle chunker, and two-stage DHT manifest library behind **GitHidra**.  
Handwritten in Rust for \$0.00 in 2026 because the CS job market is cooked, AI scrapers are eating every public repo alive, and I wish I had a Claude subscription instead of carpal tunnel. (ain't noone got money for ts)

---

## What this crate actually does (no bullshitology)

Instead of pretending we can fit a 3.3 KB lattice signature inside BitTorrent's 1,000-byte BEP 44 DHT cap like some hallucinating AI wrapper would, `hidrawire` builds the actual math that survives real networks:

| Module | What's inside | Why |
| :--- | :--- | :--- |
| **`crypto`** | Hybrid `Ed25519 + ML-DSA-65` (NIST FIPS 204), Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203), `XChaCha20-Poly1305` | Attacker has to break *both* classical and post-quantum math. Zeroized on drop so RAM doesn't rat you out. (ask me how I know) |
| **`chunking`** | BEP 52 **16 KiB** SHA-256 Merkle trees + **FastCDC** content-defined chunking | Catches poisoned chunks on the first 16 KiB. Patching 4 MB in a 30 GB binary only moves 4 MB. |
| **`manifest`** | Two-Stage Pointer: Stage 1 BEP 44 DHT pointer (`<= 200 bytes`, `Ed25519`) → Stage 2 Repo Manifest (full Hybrid `Ed25519 + ML-DSA-65` sig) | Public Mainline DHT routes Stage 1 for \$0; clients verify Stage 2 before trusting a single byte. |
| **`pow`** | BLAKE3 session Proof-of-Work with exponential difficulty escalation | Invisible to humans, turns bulk AI scraping farms into expensive space heaters. (fuck em) |

---

## Why handwritten?

Because every time you let an LLM generate crypto glue it invents a new CVE and calls it "production-ready". I wrote this by hand on a potato PC while wondering why I don't just play TF2 and touch grass. (I wish I had a life or someone to care about)

## Running tests

```bash
cargo test --release
```

Every primitive has real round-trip, tamper-detection, and size-invariant tests. No stubs, no fake benchmarks, no "TODO: verify signature later" war crimes.

---

## Limits & honest problems

- Transport QUIC framing (`quinn`) and live Mainline DHT I/O are coming in Phase 2 — right now `hidrawire` nails the cryptographic primitives, Merkle proofs, FastCDC, two-stage manifests, and session PoW.
- `SLH-DSA-SHA2-256f` cold-storage root chaining is next on the chopping block; daily signing already runs full `Ed25519 + ML-DSA-65`.

## License

MIT cause aint noone gives a shit nomore.
