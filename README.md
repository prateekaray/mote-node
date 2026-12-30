# mote-node (v0.1)

> **Experimental Open-Source Software Notice**
> `mote-node v0.1` is experimental open-source software for research and engineering evaluation of the Mote post-quantum, stateless settlement protocol.
> **Zero market value. Zero presale. Zero admin keys.**

## Philosophy

- **Minimal v0.1:** Small, readable, auditable Rust codebase with only three runtime dependencies (`blake3`, `getrandom`, `tokio`).
- **Zero Elliptic Curves:** Strictly hash-based cryptography (`blake3` + Winternitz One-Time Signatures / WOTS+, `w = 16`, `L = 67`). No ECDSA, Ed25519, or BLS.
- **Fail-Closed & Panic-Free:** No `.unwrap()` or `.expect()` on untrusted network or transaction inputs. Malformed bytes, integer overflows (`checked_mul` / `checked_add` / `u128`), replayed nullifiers, and invalid proofs are rejected immediately.

## Architecture (`src/`)

| File | Responsibility |
| --- | --- |
| `src/crypto.rs` | Domain-separated `blake3` hashing, canonical fixed-endian binary `Encoder`/`Decoder`, and pure hash-chain WOTS+ keygen, sign, and verify. |
| `src/state.rs` | 256-bit `blake3` `SparseMerkleTree` (producing a canonical 32-byte `StateRoot`), `NullifierSet`, `Account`, `PoolState`, `EscrowEntry`, and atomic `ProtocolState` transitions. |
| `src/invariants.rs` | Deterministic verifier kernel mirroring Mote's Lean 4 invariants: `verify_token_conservation`, `verify_constant_product`, `verify_outflow_circuit_breaker` (5% per-epoch drain cap in integer bps), and `requires_exit_escrow` (2% single-slot withdrawal threshold). |
| `src/genesis.rs` | Verifiable fair-launch `GenesisBlock` with embedded UTF-8 launch headline, enforcing `has_presale == false` and `has_admin_keys == false`. |
| `src/node.rs` | Async TCP P2P gossip node (`tokio`) with strict 64 KB max message size (`MAX_MESSAGE_SIZE`), per-peer token-bucket rate limiting, bounded FIFO deduplication cache, and WOTS+ transaction verification. |
| `src/main.rs` | Zero-dependency CLI: `init-genesis`, `run`, `keygen`, `status`. |

## Build & Test

```bash
cargo test
cargo build --release
```

## CLI Usage

```bash
# 1. Initialize fair-launch genesis and empty protocol state
./target/release/mote-node init-genesis --data-dir .mote-data

# 2. Generate a fresh WOTS+ one-time keypair (mode 0600 on Unix)
./target/release/mote-node keygen --out alice.key

# 3. Start the P2P gossip node (default port 7331)
./target/release/mote-node run --port 7331 --peer 127.0.0.1:7332 --data-dir .mote-data

# 4. Inspect live (or offline snapshot) 32-byte state root, slot height, and peer count
./target/release/mote-node status --addr 127.0.0.1:7331 --data-dir .mote-data
```

> **Security Warning:** Winternitz One-Time Signatures (WOTS+) are strictly single-use. Never sign two different messages with the same secret key.

## License

[MIT](LICENSE)
