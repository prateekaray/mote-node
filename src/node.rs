//! Lightweight async TCP P2P gossip node (`tokio`) with fail-closed framing.
//!
//! Security guards enforced on every peer message:
//! - Strict 64 KB maximum payload size (`MAX_MESSAGE_SIZE`), rejected before allocation.
//! - Per-peer sliding token-bucket rate limiting with bounded peer tracking table.
//! - Bounded FIFO message deduplication cache keyed by BLAKE3 hash.
//! - Real WOTS+ signature verification on all gossiped transactions.
//! - Zero `.unwrap()` / `.expect()` on untrusted network or transaction inputs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};

use crate::crypto::{
    ct_eq_32, domain, hash_tagged, wots_verify, CodecError, Decoder, Encoder, Hash32,
    WotsPublicKey, WotsSecretKey, WotsSignature,
};
use crate::genesis::GenesisBlock;
use crate::state::{Asset, ProtocolState, StateError, StateRoot};

/// Frame magic identifying Mote v0.1 P2P packets.
pub const WIRE_MAGIC: [u8; 4] = *b"MOTE";
/// Wire protocol version byte.
pub const WIRE_VERSION: u8 = 1;
/// Strict maximum P2P payload size (64 KB).
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;
/// Maximum number of concurrent peer connections.
pub const MAX_PEERS: usize = 64;
/// Default deduplication cache capacity.
pub const DEFAULT_DEDUP_CAPACITY: usize = 4_096;
/// Default maximum messages per second sustained per peer IP.
pub const DEFAULT_RATE_LIMIT_PER_SEC: f64 = 20.0;
/// Default burst allowance per peer IP.
pub const DEFAULT_RATE_LIMIT_BURST: f64 = 40.0;
/// Maximum peer entries tracked by the rate limiter to prevent memory exhaustion.
const MAX_RATE_LIMIT_ENTRIES: usize = 10_000;
/// Read timeout per framed message.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Connect timeout for outbound peers and status probes.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Outbound per-peer send queue capacity.
const PEER_QUEUE_CAPACITY: usize = 64;

const MSG_PING: u8 = 1;
const MSG_PONG: u8 = 2;
const MSG_GET_STATUS: u8 = 3;
const MSG_STATUS: u8 = 4;
const MSG_GOSSIP_TX: u8 = 5;
const MSG_ANNOUNCE_HEAD: u8 = 6;

const TX_TRANSFER: u8 = 1;
const TX_SWAP: u8 = 2;
const TX_WITHDRAW: u8 = 3;

/// Errors returned by P2P framing, validation, and node I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeError {
    OversizedMessage { len: usize, max: usize },
    EmptyMessage,
    BadMagic,
    UnsupportedVersion(u8),
    RateLimited,
    InvalidSignature,
    GenesisMismatch,
    Codec(CodecError),
    State(StateError),
    Io(String),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::OversizedMessage { len, max } => {
                write!(f, "message size {len} exceeds maximum {max} bytes")
            }
            NodeError::EmptyMessage => write!(f, "empty P2P message rejected"),
            NodeError::BadMagic => write!(f, "invalid P2P magic bytes"),
            NodeError::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            NodeError::RateLimited => write!(f, "peer rate limit exceeded"),
            NodeError::InvalidSignature => write!(f, "transaction WOTS signature invalid"),
            NodeError::GenesisMismatch => write!(f, "peer genesis hash mismatch"),
            NodeError::Codec(e) => write!(f, "codec error: {e}"),
            NodeError::State(e) => write!(f, "state error: {e}"),
            NodeError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<CodecError> for NodeError {
    fn from(value: CodecError) -> Self {
        NodeError::Codec(value)
    }
}

impl From<StateError> for NodeError {
    fn from(value: StateError) -> Self {
        NodeError::State(value)
    }
}

impl From<std::io::Error> for NodeError {
    fn from(value: std::io::Error) -> Self {
        NodeError::Io(value.to_string())
    }
}

/// Minimal transaction body signed by a WOTS+ one-time key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxBody {
    Transfer {
        to: Hash32,
        asset: Asset,
        amount: u128,
    },
    Swap {
        pool_id: Hash32,
        x_to_y: bool,
        amount_in: u128,
        amount_out: u128,
    },
    Withdraw {
        pool_id: Hash32,
        amount_x: u128,
        amount_y: u128,
        lp_burn: u128,
    },
}

impl TxBody {
    fn write_to(&self, enc: &mut Encoder) {
        match self {
            TxBody::Transfer { to, asset, amount } => {
                enc.write_u8(TX_TRANSFER);
                enc.write_bytes32(to);
                enc.write_u8(asset.to_u8());
                enc.write_u128_le(*amount);
            }
            TxBody::Swap {
                pool_id,
                x_to_y,
                amount_in,
                amount_out,
            } => {
                enc.write_u8(TX_SWAP);
                enc.write_bytes32(pool_id);
                enc.write_bool(*x_to_y);
                enc.write_u128_le(*amount_in);
                enc.write_u128_le(*amount_out);
            }
            TxBody::Withdraw {
                pool_id,
                amount_x,
                amount_y,
                lp_burn,
            } => {
                enc.write_u8(TX_WITHDRAW);
                enc.write_bytes32(pool_id);
                enc.write_u128_le(*amount_x);
                enc.write_u128_le(*amount_y);
                enc.write_u128_le(*lp_burn);
            }
        }
    }

    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        match dec.read_u8()? {
            TX_TRANSFER => Ok(TxBody::Transfer {
                to: dec.read_bytes32()?,
                asset: Asset::from_u8(dec.read_u8()?)?,
                amount: dec.read_u128_le()?,
            }),
            TX_SWAP => Ok(TxBody::Swap {
                pool_id: dec.read_bytes32()?,
                x_to_y: dec.read_bool()?,
                amount_in: dec.read_u128_le()?,
                amount_out: dec.read_u128_le()?,
            }),
            TX_WITHDRAW => Ok(TxBody::Withdraw {
                pool_id: dec.read_bytes32()?,
                amount_x: dec.read_u128_le()?,
                amount_y: dec.read_u128_le()?,
                lp_burn: dec.read_u128_le()?,
            }),
            other => Err(CodecError::InvalidVariant(other)),
        }
    }
}

/// WOTS-signed stateless settlement transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTx {
    pub nonce: u64,
    pub nullifier: Hash32,
    pub sender_pk: WotsPublicKey,
    pub body: TxBody,
    pub signature: WotsSignature,
}

impl SignedTx {
    /// Canonical bytes covered by the WOTS+ signature.
    pub fn signing_bytes(
        nonce: u64,
        nullifier: &Hash32,
        sender_pk: &WotsPublicKey,
        body: &TxBody,
    ) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_bytes(domain::TX_SIGN);
        enc.write_u64_le(nonce);
        enc.write_bytes32(nullifier);
        sender_pk.write_to(&mut enc);
        body.write_to(&mut enc);
        enc.into_bytes()
    }

    /// Signs a transaction body using a one-time WOTS+ secret key.
    pub fn sign(
        sk: &mut WotsSecretKey,
        nonce: u64,
        nullifier: Hash32,
        body: TxBody,
    ) -> Result<Self, crate::crypto::CryptoError> {
        let sender_pk = sk.public_key();
        let bytes = Self::signing_bytes(nonce, &nullifier, &sender_pk, &body);
        let signature = sk.sign(&bytes)?;
        Ok(Self {
            nonce,
            nullifier,
            sender_pk,
            body,
            signature,
        })
    }

    /// Verifies the transaction's WOTS+ signature against its canonical body.
    pub fn verify_signature(&self) -> bool {
        let bytes = Self::signing_bytes(self.nonce, &self.nullifier, &self.sender_pk, &self.body);
        wots_verify(&bytes, &self.signature, &self.sender_pk)
    }

    pub fn write_to(&self, enc: &mut Encoder) {
        enc.write_u64_le(self.nonce);
        enc.write_bytes32(&self.nullifier);
        self.sender_pk.write_to(enc);
        self.body.write_to(enc);
        self.signature.write_to(enc);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        self.write_to(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let nonce = dec.read_u64_le()?;
        let nullifier = dec.read_bytes32()?;
        let sender_pk = WotsPublicKey::decode(dec)?;
        let body = TxBody::decode(dec)?;
        let signature = WotsSignature::decode(dec)?;
        Ok(Self {
            nonce,
            nullifier,
            sender_pk,
            body,
            signature,
        })
    }

    pub fn id(&self) -> Hash32 {
        hash_tagged(domain::TX, &self.encode())
    }
}

/// Snapshot reported by `mote-node status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub state_root: StateRoot,
    pub slot: u64,
    pub peer_count: u32,
    pub genesis_hash: Hash32,
}

/// P2P wire message enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Ping { nonce: u64 },
    Pong { nonce: u64 },
    GetStatus,
    Status(NodeStatus),
    GossipTx(Box<SignedTx>),
    AnnounceHead {
        slot: u64,
        state_root: StateRoot,
        genesis_hash: Hash32,
    },
}

/// Encodes a message payload (without the 4-byte TCP length prefix), enforcing `MAX_MESSAGE_SIZE`.
pub fn encode_payload(msg: &Message) -> Result<Vec<u8>, NodeError> {
    let mut enc = Encoder::new();
    enc.write_bytes(&WIRE_MAGIC);
    enc.write_u8(WIRE_VERSION);

    match msg {
        Message::Ping { nonce } => {
            enc.write_u8(MSG_PING);
            enc.write_u64_le(*nonce);
        }
        Message::Pong { nonce } => {
            enc.write_u8(MSG_PONG);
            enc.write_u64_le(*nonce);
        }
        Message::GetStatus => {
            enc.write_u8(MSG_GET_STATUS);
        }
        Message::Status(status) => {
            enc.write_u8(MSG_STATUS);
            enc.write_bytes32(&status.state_root);
            enc.write_u64_le(status.slot);
            enc.write_u32_le(status.peer_count);
            enc.write_bytes32(&status.genesis_hash);
        }
        Message::GossipTx(tx) => {
            enc.write_u8(MSG_GOSSIP_TX);
            tx.write_to(&mut enc);
        }
        Message::AnnounceHead {
            slot,
            state_root,
            genesis_hash,
        } => {
            enc.write_u8(MSG_ANNOUNCE_HEAD);
            enc.write_u64_le(*slot);
            enc.write_bytes32(state_root);
            enc.write_bytes32(genesis_hash);
        }
    }

    let payload = enc.into_bytes();
    if payload.len() > MAX_MESSAGE_SIZE {
        return Err(NodeError::OversizedMessage {
            len: payload.len(),
            max: MAX_MESSAGE_SIZE,
        });
    }
    Ok(payload)
}

/// Decodes and validates an untrusted P2P payload strictly within `MAX_MESSAGE_SIZE`.
pub fn decode_payload(payload: &[u8]) -> Result<Message, NodeError> {
    if payload.is_empty() {
        return Err(NodeError::EmptyMessage);
    }
    if payload.len() > MAX_MESSAGE_SIZE {
        return Err(NodeError::OversizedMessage {
            len: payload.len(),
            max: MAX_MESSAGE_SIZE,
        });
    }

    let mut dec = Decoder::new(payload);
    let magic = dec.read_exact(4)?;
    if magic != WIRE_MAGIC {
        return Err(NodeError::BadMagic);
    }
    let version = dec.read_u8()?;
    if version != WIRE_VERSION {
        return Err(NodeError::UnsupportedVersion(version));
    }

    let msg = match dec.read_u8()? {
        MSG_PING => Message::Ping {
            nonce: dec.read_u64_le()?,
        },
        MSG_PONG => Message::Pong {
            nonce: dec.read_u64_le()?,
        },
        MSG_GET_STATUS => Message::GetStatus,
        MSG_STATUS => Message::Status(NodeStatus {
            state_root: dec.read_bytes32()?,
            slot: dec.read_u64_le()?,
            peer_count: dec.read_u32_le()?,
            genesis_hash: dec.read_bytes32()?,
        }),
        MSG_GOSSIP_TX => Message::GossipTx(Box::new(SignedTx::decode(&mut dec)?)),
        MSG_ANNOUNCE_HEAD => Message::AnnounceHead {
            slot: dec.read_u64_le()?,
            state_root: dec.read_bytes32()?,
            genesis_hash: dec.read_bytes32()?,
        },
        other => return Err(CodecError::InvalidVariant(other).into()),
    };

    dec.finish()?;
    Ok(msg)
}

/// Encodes a message into a length-prefixed wire frame `[len_u32_le][payload]`.
pub fn encode_frame(msg: &Message) -> Result<Vec<u8>, NodeError> {
    let payload = encode_payload(msg)?;
    let len = u32::try_from(payload.len()).map_err(|_| NodeError::OversizedMessage {
        len: payload.len(),
        max: MAX_MESSAGE_SIZE,
    })?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Writes a length-prefixed frame over an async TCP stream.
async fn write_frame(stream: &mut TcpStream, frame: &[u8]) -> Result<(), NodeError> {
    stream.write_all(frame).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads a single length-prefixed frame with strict pre-allocation size validation.
async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, NodeError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(READ_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| NodeError::Io("read timeout".to_string()))??;

    let payload_len = u32::from_le_bytes(len_buf) as usize;
    if payload_len == 0 {
        return Err(NodeError::EmptyMessage);
    }
    if payload_len > MAX_MESSAGE_SIZE {
        return Err(NodeError::OversizedMessage {
            len: payload_len,
            max: MAX_MESSAGE_SIZE,
        });
    }

    let mut payload = vec![0u8; payload_len];
    tokio::time::timeout(READ_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| NodeError::Io("read timeout".to_string()))??;
    Ok(payload)
}

/// Bounded FIFO deduplication cache keyed by 32-byte BLAKE3 message hashes.
pub struct DedupCache {
    capacity: usize,
    order: VecDeque<Hash32>,
    seen: HashSet<Hash32>,
}

impl DedupCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::with_capacity(capacity.max(1).min(4_096)),
            seen: HashSet::with_capacity(capacity.max(1).min(4_096)),
        }
    }

    /// Returns `true` if `hash` is newly observed, or `false` if it is a duplicate.
    pub fn check_and_insert(&mut self, hash: Hash32) -> bool {
        if self.seen.contains(&hash) {
            return false;
        }
        if self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        self.order.push_back(hash);
        self.seen.insert(hash);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Per-peer IP token-bucket rate limiter with bounded map size.
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    buckets: HashMap<IpAddr, TokenBucket>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            rate_per_sec,
            burst,
            buckets: HashMap::new(),
        }
    }

    /// Returns `true` if the peer IP is within budget, `false` if rate-limited.
    pub fn allow(&mut self, peer: IpAddr) -> bool {
        let now = Instant::now();
        if !self.buckets.contains_key(&peer) && self.buckets.len() >= MAX_RATE_LIMIT_ENTRIES {
            // Evict idle buckets older than 60 seconds before refusing new entries.
            self.buckets
                .retain(|_, b| now.duration_since(b.last_refill) < Duration::from_secs(60));
            if self.buckets.len() >= MAX_RATE_LIMIT_ENTRIES {
                return false;
            }
        }

        let bucket = self.buckets.entry(peer).or_insert(TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Result of processing a single inbound P2P payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcome {
    Reply(Message),
    Gossip(Message),
    DuplicateIgnored,
    Accepted,
}

/// Shared mutable node state protected by an async mutex.
pub struct NodeState {
    pub genesis: GenesisBlock,
    pub state: ProtocolState,
    pub peers: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    pub dedup: DedupCache,
    pub rate_limiter: RateLimiter,
}

impl NodeState {
    pub fn new(genesis: GenesisBlock, state: ProtocolState) -> Self {
        Self {
            genesis,
            state,
            peers: HashMap::new(),
            dedup: DedupCache::new(DEFAULT_DEDUP_CAPACITY),
            rate_limiter: RateLimiter::new(DEFAULT_RATE_LIMIT_PER_SEC, DEFAULT_RATE_LIMIT_BURST),
        }
    }

    pub fn status(&self) -> NodeStatus {
        NodeStatus {
            state_root: self.state.state_root(),
            slot: self.state.slot,
            peer_count: self.peers.len() as u32,
            genesis_hash: self.genesis.block_hash,
        }
    }

    /// Validates rate limits, framing, deduplication, signatures, and invariants
    /// for a single untrusted message payload from `peer_ip`.
    pub fn process_payload(
        &mut self,
        peer_ip: IpAddr,
        payload: &[u8],
    ) -> Result<ProcessOutcome, NodeError> {
        if !self.rate_limiter.allow(peer_ip) {
            return Err(NodeError::RateLimited);
        }

        let msg = decode_payload(payload)?;
        let msg_hash = hash_tagged(domain::MSG, payload);

        match msg {
            Message::Ping { nonce } => Ok(ProcessOutcome::Reply(Message::Pong { nonce })),
            Message::Pong { .. } => Ok(ProcessOutcome::Accepted),
            Message::GetStatus => Ok(ProcessOutcome::Reply(Message::Status(self.status()))),
            Message::Status(ref status) => {
                if !ct_eq_32(&status.genesis_hash, &self.genesis.block_hash) {
                    return Err(NodeError::GenesisMismatch);
                }
                Ok(ProcessOutcome::Accepted)
            }
            Message::AnnounceHead {
                genesis_hash, ..
            } => {
                if !ct_eq_32(&genesis_hash, &self.genesis.block_hash) {
                    return Err(NodeError::GenesisMismatch);
                }
                if !self.dedup.check_and_insert(msg_hash) {
                    return Ok(ProcessOutcome::DuplicateIgnored);
                }
                Ok(ProcessOutcome::Gossip(msg))
            }
            Message::GossipTx(tx) => {
                if !self.dedup.check_and_insert(msg_hash) {
                    return Ok(ProcessOutcome::DuplicateIgnored);
                }
                if !tx.verify_signature() {
                    return Err(NodeError::InvalidSignature);
                }
                let sender = tx.sender_pk.address();
                match &tx.body {
                    TxBody::Transfer { to, asset, amount } => {
                        self.state
                            .apply_transfer(&sender, to, *asset, *amount, tx.nullifier)?;
                    }
                    TxBody::Swap {
                        pool_id,
                        x_to_y,
                        amount_in,
                        amount_out,
                    } => {
                        self.state.apply_swap(
                            &sender,
                            pool_id,
                            *x_to_y,
                            *amount_in,
                            *amount_out,
                            tx.nullifier,
                        )?;
                    }
                    TxBody::Withdraw {
                        pool_id,
                        amount_x,
                        amount_y,
                        lp_burn,
                    } => {
                        self.state.apply_withdrawal(
                            &sender,
                            pool_id,
                            *amount_x,
                            *amount_y,
                            *lp_burn,
                            tx.nullifier,
                        )?;
                    }
                }
                Ok(ProcessOutcome::Gossip(Message::GossipTx(tx)))
            }
        }
    }
}

/// Runtime configuration for `run_node`.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub bind_addr: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub data_dir: PathBuf,
}

/// Atomically writes a binary snapshot file inside `data_dir`.
pub fn save_binary_atomic(path: &Path, bytes: &[u8]) -> Result<(), NodeError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Queries a running node's live status via the framed TCP `GetStatus` message.
pub async fn query_status(addr: SocketAddr) -> Result<NodeStatus, NodeError> {
    let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| NodeError::Io("connect timeout".to_string()))??;
    let req = encode_frame(&Message::GetStatus)?;
    write_frame(&mut stream, &req).await?;
    let payload = read_frame(&mut stream).await?;
    match decode_payload(&payload)? {
        Message::Status(status) => Ok(status),
        _ => Err(NodeError::Io("unexpected response to GetStatus".to_string())),
    }
}

async fn handle_peer_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    shared: Arc<Mutex<NodeState>>,
) {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(PEER_QUEUE_CAPACITY);

    {
        let mut guard = shared.lock().await;
        if guard.peers.len() >= MAX_PEERS && !guard.peers.contains_key(&peer_addr) {
            return;
        }
        guard.peers.insert(peer_addr, tx);
    }

    let (mut reader, mut writer) = stream.into_split();
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    let peer_ip = peer_addr.ip();
    loop {
        let mut len_buf = [0u8; 4];
        let read_res = tokio::time::timeout(READ_TIMEOUT, reader.read_exact(&mut len_buf)).await;
        match read_res {
            Ok(Ok(_)) => {}
            _ => break,
        }

        let payload_len = u32::from_le_bytes(len_buf) as usize;
        if payload_len == 0 || payload_len > MAX_MESSAGE_SIZE {
            // Fail-closed: reject oversized or empty frame without allocating.
            break;
        }

        let mut payload = vec![0u8; payload_len];
        match tokio::time::timeout(READ_TIMEOUT, reader.read_exact(&mut payload)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }

        let (reply_frame, gossip_targets) = {
            let mut guard = shared.lock().await;
            match guard.process_payload(peer_ip, &payload) {
                Ok(ProcessOutcome::Reply(reply)) => match encode_frame(&reply) {
                    Ok(frame) => (Some(frame), Vec::new()),
                    Err(_) => break,
                },
                Ok(ProcessOutcome::Gossip(msg)) => match encode_frame(&msg) {
                    Ok(frame) => {
                        let targets = guard
                            .peers
                            .iter()
                            .filter(|(addr, _)| **addr != peer_addr)
                            .map(|(_, sender)| (sender.clone(), frame.clone()))
                            .collect::<Vec<_>>();
                        (None, targets)
                    }
                    Err(_) => break,
                },
                Ok(ProcessOutcome::DuplicateIgnored) | Ok(ProcessOutcome::Accepted) => {
                    (None, Vec::new())
                }
                Err(NodeError::RateLimited) => continue,
                Err(_) => break,
            }
        };

        if let Some(frame) = reply_frame {
            let guard = shared.lock().await;
            if let Some(sender) = guard.peers.get(&peer_addr) {
                let _ = sender.try_send(frame);
            }
        }

        for (sender, frame) in gossip_targets {
            let _ = sender.try_send(frame);
        }
    }

    {
        let mut guard = shared.lock().await;
        guard.peers.remove(&peer_addr);
    }
    writer_task.abort();
}

/// Starts the async TCP P2P gossip server, connects to configured bootstrap peers,
/// and persists state on graceful shutdown.
pub async fn run_node(
    config: NodeConfig,
    genesis: GenesisBlock,
    state: ProtocolState,
    shutdown: impl Future<Output = ()>,
) -> Result<(), NodeError> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let shared = Arc::new(Mutex::new(NodeState::new(genesis, state)));

    println!(
        "mote-node listening on {local_addr} (max message size: {MAX_MESSAGE_SIZE} bytes)"
    );

    // Dial configured bootstrap peers in the background.
    for peer_addr in config.peers {
        let shared_clone = Arc::clone(&shared);
        tokio::spawn(async move {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(peer_addr)).await
            {
                handle_peer_connection(stream, peer_addr, shared_clone).await;
            }
        });
    }

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((stream, peer_addr)) = accept_res {
                    let shared_clone = Arc::clone(&shared);
                    tokio::spawn(async move {
                        handle_peer_connection(stream, peer_addr, shared_clone).await;
                    });
                }
            }
            _ = &mut shutdown => {
                break;
            }
        }
    }

    let state_bytes = {
        let guard = shared.lock().await;
        guard.state.encode()?
    };
    let state_path = config.data_dir.join("state.bin");
    save_binary_atomic(&state_path, &state_bytes)?;
    println!("saved state snapshot to {}", state_path.display());
    Ok(())
}
