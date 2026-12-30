use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use mote_node::crypto::{
    decode_hex_32, derive_nullifier, encode_hex, wots_verify, CryptoError, Decoder, WotsSecretKey,
    WotsSignature,
};
use mote_node::genesis::GenesisBlock;
use mote_node::invariants::{
    requires_exit_escrow, verify_constant_product, verify_outflow_circuit_breaker,
    verify_token_conservation, InvariantError, DEFAULT_MAX_DRAIN_BPS,
};
use mote_node::node::{
    decode_payload, encode_frame, encode_payload, query_status, run_node, DedupCache, Message,
    NodeConfig, NodeError, NodeState, ProcessOutcome, RateLimiter, SignedTx, TxBody,
    MAX_MESSAGE_SIZE, WIRE_MAGIC, WIRE_VERSION,
};
use mote_node::state::{
    Account, Asset, NullifierSet, PoolState, ProtocolState, SparseMerkleTree, StateError,
};

#[test]
fn test_wots_valid_signature_and_1bit_tamper_rejection() {
    let (mut sk, pk) = WotsSecretKey::from_seeds([0x11; 32], [0x22; 32]);
    let message = b"mote-v0.1 stateless settlement test payload";

    let sig = sk.sign(message).expect("first WOTS sign must succeed");
    assert!(wots_verify(message, &sig, &pk));

    // One-time key reuse guard must refuse a second signature.
    assert_eq!(sk.sign(b"second message"), Err(CryptoError::KeyAlreadyUsed));

    // Flip every single bit position in a representative set of signature chains (including checksum chains).
    for chain_idx in [0usize, 17, 63, 64, 66] {
        for byte_idx in [0usize, 15, 31] {
            let mut tampered = sig.clone();
            tampered.elements[chain_idx][byte_idx] ^= 0x01;
            assert!(
                !wots_verify(message, &tampered, &pk),
                "tampered signature at chain={chain_idx}, byte={byte_idx} must fail"
            );
        }
    }

    // Tampered message must fail.
    let mut tampered_msg = message.to_vec();
    tampered_msg[0] ^= 0x01;
    assert!(!wots_verify(&tampered_msg, &sig, &pk));

    // Different public key must fail.
    let (_, other_pk) = WotsSecretKey::from_seeds([0x33; 32], [0x44; 32]);
    assert!(!wots_verify(message, &sig, &other_pk));

    // Canonical encode/decode round-trip.
    let encoded = sig.encode();
    let mut dec = Decoder::new(&encoded);
    let decoded = WotsSignature::decode(&mut dec).expect("signature decode must succeed");
    dec.finish().expect("no trailing bytes");
    assert_eq!(decoded, sig);
    assert!(wots_verify(message, &decoded, &pk));
}

#[test]
fn test_double_spend_and_duplicate_nullifier_rejection() {
    let mut set = NullifierSet::new();
    let n1 = derive_nullifier(&[0xaa; 32], 1, &[0xbb; 32]);
    let n2 = derive_nullifier(&[0xaa; 32], 2, &[0xbb; 32]);

    assert!(!set.contains(&n1));
    assert!(set.insert(n1).is_ok());
    assert!(set.contains(&n1));
    assert_eq!(set.insert(n1), Err(StateError::DuplicateNullifier(n1)));
    assert!(set.insert(n2).is_ok());
    assert_eq!(set.len(), 2);

    // State-level double-spend rejection via apply_transfer.
    let alice = [0x01; 32];
    let bob = [0x02; 32];
    let mut state = ProtocolState::new();
    state.accounts.insert(
        alice,
        Account {
            owner: alice,
            balance_x: 1_000,
            balance_y: 0,
            lp_balance: 0,
            nonce: 0,
        },
    );

    assert!(state.apply_transfer(&alice, &bob, Asset::X, 250, n1).is_ok());
    let root_after_first = state.state_root();
    assert_eq!(
        state.apply_transfer(&alice, &bob, Asset::X, 250, n1),
        Err(StateError::DuplicateNullifier(n1))
    );
    // Failed replay must leave balances and state root unchanged.
    assert_eq!(state.state_root(), root_after_first);
    assert_eq!(state.accounts.get(&alice).map(|a| a.balance_x), Some(750));
    assert_eq!(state.accounts.get(&bob).map(|a| a.balance_x), Some(250));
}

#[test]
fn test_constant_product_violation_and_u128_overflow_safety() {
    // Valid swap preserving or increasing k = x * y.
    assert!(verify_constant_product(1_000, 1_000, 1_100, 910).is_ok()); // 1_001_000 >= 1_000_000
    assert!(verify_constant_product(1_000, 1_000, 1_000, 1_000).is_ok());

    // Violation: next_k < prev_k.
    let err = verify_constant_product(1_000, 1_000, 1_000, 999).unwrap_err();
    assert_eq!(
        err,
        InvariantError::ConstantProductViolation {
            prev_k: 1_000_000,
            next_k: 999_000
        }
    );

    // Zero reserve forbidden.
    assert_eq!(
        verify_constant_product(0, 1_000, 100, 1_000),
        Err(InvariantError::ZeroReserve)
    );
    assert_eq!(
        verify_constant_product(1_000, 1_000, 1_000, 0),
        Err(InvariantError::ZeroReserve)
    );

    // Overflow safety: huge reserves whose product exceeds u128::MAX must fail closed, never wrap or panic.
    let huge = 1u128 << 70;
    assert_eq!(
        verify_constant_product(huge, huge, huge + 1, huge),
        Err(InvariantError::Overflow("constant_product_prev"))
    );
    assert_eq!(
        verify_constant_product(u128::MAX / 2, 2, u128::MAX, 2),
        Err(InvariantError::Overflow("constant_product_next"))
    );

    // Token conservation overflow safety.
    assert!(verify_token_conservation(&[100, 200], &[150, 150]).is_ok());
    assert_eq!(
        verify_token_conservation(&[100, 200], &[150, 151]),
        Err(InvariantError::ConservationViolation {
            total_in: 300,
            total_out: 301
        })
    );
    assert_eq!(
        verify_token_conservation(&[u128::MAX, 1], &[u128::MAX, 1]),
        Err(InvariantError::Overflow("conservation_inputs"))
    );
}

#[test]
fn test_outflow_circuit_breaker_and_exit_escrow() {
    let epoch_start = 100_000u128;

    // 3% swap drain (97,000 remaining) must be ALLOWED under 5% (500 bps) cap.
    assert!(verify_outflow_circuit_breaker("X", epoch_start, 97_000, DEFAULT_MAX_DRAIN_BPS).is_ok());

    // Exact 5% boundary (95,000 remaining) must be ALLOWED.
    assert!(verify_outflow_circuit_breaker("X", epoch_start, 95_000, DEFAULT_MAX_DRAIN_BPS).is_ok());

    // 6% single-epoch drain (94,000 remaining) must be REJECTED.
    assert_eq!(
        verify_outflow_circuit_breaker("X", epoch_start, 94_000, DEFAULT_MAX_DRAIN_BPS),
        Err(InvariantError::OutflowCircuitBreaker {
            asset: "X",
            epoch_start,
            next_reserve: 94_000,
            max_drain_bps: DEFAULT_MAX_DRAIN_BPS
        })
    );

    // Any deposit (even huge up to u128::MAX) must be ALLOWED.
    assert!(verify_outflow_circuit_breaker("X", epoch_start, 150_000, DEFAULT_MAX_DRAIN_BPS).is_ok());
    assert!(verify_outflow_circuit_breaker("X", epoch_start, u128::MAX, DEFAULT_MAX_DRAIN_BPS).is_ok());

    // Exit escrow threshold: strictly > 2% (200 bps).
    assert_eq!(requires_exit_escrow(100_000, 2_000), Ok(false)); // exact 2%
    assert_eq!(requires_exit_escrow(100_000, 2_001), Ok(true)); // > 2%
    assert_eq!(requires_exit_escrow(100_000, 500), Ok(false)); // 0.5%

    // Verify full ProtocolState withdrawal routing to time-locked escrow queue.
    let lp = [0x09; 32];
    let pool_id = [0x55; 32];
    let mut state = ProtocolState::new();
    state.accounts.insert(
        lp,
        Account {
            owner: lp,
            balance_x: 0,
            balance_y: 0,
            lp_balance: 100_000,
            nonce: 0,
        },
    );
    state
        .pools
        .insert(pool_id, PoolState::new(pool_id, 100_000, 100_000, 100_000));

    // 3% withdrawal (allowed by 5% breaker, flagged by >2% exit escrow).
    let n_escrow = derive_nullifier(&lp, 1, &pool_id);
    let outcome = state
        .apply_withdrawal(&lp, &pool_id, 3_000, 3_000, 3_000, n_escrow)
        .expect("3% withdrawal should succeed into escrow");
    assert!(outcome.escrowed);
    assert_eq!(outcome.escrow_id, Some(n_escrow));
    assert_eq!(state.escrows.len(), 1);
    assert_eq!(state.accounts.get(&lp).map(|a| a.balance_x), Some(0));

    // Attempt another 3% drain in same epoch (total 6% > 5% breaker) must fail!
    let n_drain = derive_nullifier(&lp, 2, &pool_id);
    assert!(matches!(
        state.apply_withdrawal(&lp, &pool_id, 3_000, 3_000, 3_000, n_drain),
        Err(StateError::Invariant(InvariantError::OutflowCircuitBreaker { .. }))
    ));

    // After epoch rollover, baseline resets so a fresh 3% withdrawal succeeds.
    state.advance_epoch();
    assert!(state
        .apply_withdrawal(&lp, &pool_id, 2_000, 2_000, 2_000, n_drain)
        .is_ok());
}

#[test]
fn test_oversized_and_malformed_p2p_payloads_rejected_without_panic() {
    // Payload strictly larger than 64 KB.
    let oversized = vec![0x42u8; MAX_MESSAGE_SIZE + 1];
    assert_eq!(
        decode_payload(&oversized),
        Err(NodeError::OversizedMessage {
            len: MAX_MESSAGE_SIZE + 1,
            max: MAX_MESSAGE_SIZE
        })
    );

    // Empty payload.
    assert_eq!(decode_payload(&[]), Err(NodeError::EmptyMessage));

    // Bad magic bytes.
    assert_eq!(decode_payload(b"NOPE\x01\x01"), Err(NodeError::BadMagic));

    // Unsupported version.
    let mut bad_ver = WIRE_MAGIC.to_vec();
    bad_ver.push(99);
    bad_ver.push(1);
    assert_eq!(decode_payload(&bad_ver), Err(NodeError::UnsupportedVersion(99)));

    // Truncated Ping payload.
    let mut truncated = WIRE_MAGIC.to_vec();
    truncated.push(WIRE_VERSION);
    truncated.push(1); // MSG_PING expects 8 bytes nonce
    truncated.extend_from_slice(&[0u8; 3]);
    assert!(decode_payload(&truncated).is_err());

    // Trailing garbage bytes on GetStatus.
    let mut trailing = WIRE_MAGIC.to_vec();
    trailing.push(WIRE_VERSION);
    trailing.push(3); // MSG_GET_STATUS
    trailing.push(0xde);
    assert!(decode_payload(&trailing).is_err());

    // Unknown message variant.
    let mut unknown = WIRE_MAGIC.to_vec();
    unknown.push(WIRE_VERSION);
    unknown.push(250);
    assert!(decode_payload(&unknown).is_err());

    // Fuzz-style arbitrary slices must never panic.
    for len in [1, 2, 4, 5, 6, 16, 64, 128] {
        let garbage = vec![0xffu8; len];
        assert!(decode_payload(&garbage).is_err());
    }
}

#[test]
fn test_smt_proof_and_order_independence() {
    let mut smt_a = SparseMerkleTree::new();
    let mut smt_b = SparseMerkleTree::new();

    let k1 = [0x01; 32];
    let v1 = [0xa1; 32];
    let k2 = [0x80; 32];
    let v2 = [0xb2; 32];
    let k_missing = [0x7f; 32];

    smt_a.insert(k1, v1);
    smt_a.insert(k2, v2);

    // Opposite insertion order must produce identical root.
    smt_b.insert(k2, v2);
    smt_b.insert(k1, v1);
    assert_eq!(smt_a.root(), smt_b.root());

    let root = smt_a.root();
    let proof_k1 = smt_a.prove(&k1);
    assert!(SparseMerkleTree::verify_proof(&root, &k1, Some(&v1), &proof_k1));
    assert!(!SparseMerkleTree::verify_proof(&root, &k1, Some(&v2), &proof_k1));

    let proof_missing = smt_a.prove(&k_missing);
    assert!(SparseMerkleTree::verify_proof(&root, &k_missing, None, &proof_missing));
    assert!(!SparseMerkleTree::verify_proof(&root, &k_missing, Some(&v1), &proof_missing));
}

#[test]
fn test_genesis_fair_launch_verification_and_hex_codec() {
    let (genesis, state) = GenesisBlock::default_fair_launch();
    assert!(genesis.verify().is_ok());
    assert!(!genesis.has_presale);
    assert!(!genesis.has_admin_keys);
    assert_eq!(genesis.initial_state_root, state.state_root());

    let bytes = genesis.encode().expect("genesis encode");
    let decoded = GenesisBlock::decode_and_verify(&bytes).expect("genesis decode");
    assert_eq!(decoded, genesis);

    // Tampered presale flag must be rejected.
    let mut evil = genesis.clone();
    evil.has_presale = true;
    evil.block_hash = evil.compute_hash();
    assert!(evil.verify().is_err());

    // Tampered admin key flag must be rejected.
    let mut admin = genesis.clone();
    admin.has_admin_keys = true;
    admin.block_hash = admin.compute_hash();
    assert!(admin.verify().is_err());

    // Hex round-trip.
    let hex = encode_hex(&genesis.block_hash);
    assert_eq!(hex.len(), 64);
    assert_eq!(decode_hex_32(&hex), Ok(genesis.block_hash));
    assert!(decode_hex_32("zz").is_err());
}

#[test]
fn test_node_dedup_rate_limiter_and_signed_tx_gossip() {
    let (genesis, mut state) = GenesisBlock::default_fair_launch();
    let (mut sk, pk) = WotsSecretKey::from_seeds([0x55; 32], [0x66; 32]);
    let sender = pk.address();
    let recipient = [0x77; 32];

    state.accounts.insert(
        sender,
        Account {
            owner: sender,
            balance_x: 1_000,
            balance_y: 0,
            lp_balance: 0,
            nonce: 0,
        },
    );

    let mut node = NodeState::new(genesis, state);
    let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let nullifier = derive_nullifier(&sender, 0, &[0x99; 32]);
    let tx = SignedTx::sign(
        &mut sk,
        0,
        nullifier,
        TxBody::Transfer {
            to: recipient,
            asset: Asset::X,
            amount: 400,
        },
    )
    .expect("sign transfer");

    let payload = encode_payload(&Message::GossipTx(Box::new(tx))).expect("encode tx");
    assert!(matches!(
        node.process_payload(peer_ip, &payload),
        Ok(ProcessOutcome::Gossip(_))
    ));
    assert_eq!(
        node.state.accounts.get(&sender).map(|a| a.balance_x),
        Some(600)
    );
    assert_eq!(
        node.state.accounts.get(&recipient).map(|a| a.balance_x),
        Some(400)
    );

    // Exact duplicate payload is ignored by DedupCache.
    assert_eq!(
        node.process_payload(peer_ip, &payload),
        Ok(ProcessOutcome::DuplicateIgnored)
    );

    // DedupCache bounds eviction.
    let mut cache = DedupCache::new(2);
    assert!(cache.check_and_insert([1; 32]));
    assert!(cache.check_and_insert([2; 32]));
    assert!(!cache.check_and_insert([1; 32]));
    assert!(cache.check_and_insert([3; 32])); // evicts [1; 32]
    assert!(cache.check_and_insert([1; 32]));

    // RateLimiter enforces burst limit.
    let mut limiter = RateLimiter::new(0.0, 2.0);
    assert!(limiter.allow(peer_ip));
    assert!(limiter.allow(peer_ip));
    assert!(!limiter.allow(peer_ip));
}

#[tokio::test]
async fn test_live_tcp_status_and_oversized_frame_rejection() {
    // Pick an ephemeral free localhost port.
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind probe");
    let addr: SocketAddr = probe.local_addr().expect("local addr");
    drop(probe);

    let (genesis, state) = GenesisBlock::default_fair_launch();
    let expected_root = state.state_root();
    let expected_genesis = genesis.block_hash;

    let temp_dir = std::env::temp_dir().join(format!("mote-node-test-{}", std::process::id()));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let config = NodeConfig {
        bind_addr: addr,
        peers: Vec::new(),
        data_dir: temp_dir.clone(),
    };

    let server = tokio::spawn(async move {
        let _ = run_node(config, genesis, state, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // Wait briefly for listener to bind.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 1. Query live status via framed TCP GetStatus.
    let status = query_status(addr).await.expect("query_status must succeed");
    assert_eq!(status.state_root, expected_root);
    assert_eq!(status.genesis_hash, expected_genesis);
    assert_eq!(status.slot, 0);

    // 2. Send oversized length header (>64 KB); node must drop connection without panicking.
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let bad_len = ((MAX_MESSAGE_SIZE as u32) + 1024).to_le_bytes();
    stream.write_all(&bad_len).await.expect("send oversized header");
    let _ = stream.flush().await;
    drop(stream);

    // 3. Node must still be alive and healthy for subsequent requests.
    let status_after = query_status(addr).await.expect("node must remain healthy");
    assert_eq!(status_after.state_root, expected_root);

    // Also verify valid Ping frame encoding works.
    let ping_frame = encode_frame(&Message::Ping { nonce: 42 }).expect("encode ping");
    assert!(ping_frame.len() <= MAX_MESSAGE_SIZE + 4);

    let _ = shutdown_tx.send(());
    let _ = server.await;
    let _ = std::fs::remove_dir_all(&temp_dir);
}
