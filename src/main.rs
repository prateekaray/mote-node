//! Minimal zero-dependency CLI for `mote-node` v0.1.
//!
//! Commands:
//! - `mote-node init-genesis [--data-dir <dir>] [--force]`
//! - `mote-node run [--bind <ip>] [--port 7331] [--peer <addr>]... [--data-dir <dir>]`
//! - `mote-node keygen [--out <file>]`
//! - `mote-node status [--addr 127.0.0.1:7331] [--data-dir <dir>]`

use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use mote_node::crypto::{encode_hex, Encoder, WotsSecretKey};
use mote_node::genesis::GenesisBlock;
use mote_node::node::{query_status, run_node, save_binary_atomic, NodeConfig};
use mote_node::state::ProtocolState;

const DEFAULT_PORT: u16 = 7331;
const DEFAULT_DATA_DIR: &str = ".mote-data";

fn print_usage() {
    println!(
        "mote-node v0.1 — experimental post-quantum hash-only settlement node\n\
         \n\
         USAGE:\n\
           mote-node init-genesis [--data-dir <dir>] [--force]\n\
           mote-node run [--bind <ip>] [--port 7331] [--peer <addr>]... [--data-dir <dir>]\n\
           mote-node keygen [--out <file>]\n\
           mote-node status [--addr 127.0.0.1:7331] [--data-dir <dir>]\n\
           mote-node --help | --version\n\
         \n\
         NOTICE: Experimental open-source software. Zero market value, zero presale, zero admin keys."
    );
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn genesis_path(data_dir: &Path) -> PathBuf {
    data_dir.join("genesis.bin")
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("state.bin")
}

fn load_genesis_and_state(data_dir: &Path) -> Result<(GenesisBlock, ProtocolState), String> {
    let g_bytes = fs::read(genesis_path(data_dir))
        .map_err(|e| format!("failed to read genesis.bin (run `mote-node init-genesis`): {e}"))?;
    let genesis = GenesisBlock::decode_and_verify(&g_bytes)
        .map_err(|e| format!("genesis verification failed: {e}"))?;

    let s_bytes = fs::read(state_path(data_dir))
        .map_err(|e| format!("failed to read state.bin: {e}"))?;
    let state =
        ProtocolState::decode(&s_bytes).map_err(|e| format!("state decode failed: {e}"))?;

    Ok((genesis, state))
}

fn cmd_init_genesis(args: &[String]) -> Result<(), String> {
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => data_dir = PathBuf::from(next_arg(args, &mut i, "--data-dir")?),
            "--force" => force = true,
            other => return Err(format!("unknown flag for init-genesis: {other}")),
        }
        i += 1;
    }

    let g_path = genesis_path(&data_dir);
    if g_path.exists() && !force {
        return Err(format!(
            "genesis already exists at {} (pass --force to overwrite)",
            g_path.display()
        ));
    }

    let (genesis, state) = GenesisBlock::default_fair_launch();
    genesis
        .verify()
        .map_err(|e| format!("genesis self-check failed: {e}"))?;

    let g_bytes = genesis
        .encode()
        .map_err(|e| format!("genesis encode failed: {e}"))?;
    let s_bytes = state
        .encode()
        .map_err(|e| format!("state encode failed: {e}"))?;

    save_binary_atomic(&g_path, &g_bytes).map_err(|e| format!("write genesis failed: {e}"))?;
    save_binary_atomic(&state_path(&data_dir), &s_bytes)
        .map_err(|e| format!("write state failed: {e}"))?;

    println!("genesis initialized in {}", data_dir.display());
    println!("chain_id:     {}", genesis.chain_id);
    println!("timestamp:    {}", genesis.timestamp);
    println!("headline:     {}", genesis.headline);
    println!("genesis_hash: {}", encode_hex(&genesis.block_hash));
    println!("state_root:   {}", encode_hex(&genesis.initial_state_root));
    println!("has_presale:  {}", genesis.has_presale);
    println!("has_admin:    {}", genesis.has_admin_keys);
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => out_path = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            other => return Err(format!("unknown flag for keygen: {other}")),
        }
        i += 1;
    }

    let (sk, pk) = WotsSecretKey::generate().map_err(|e| format!("keygen failed: {e}"))?;

    if let Some(path) = out_path {
        let mut enc = Encoder::with_capacity(96);
        enc.write_bytes32(sk.secret_seed());
        enc.write_bytes32(sk.pub_seed());
        enc.write_bytes32(&pk.pk_hash);
        fs::write(&path, enc.as_bytes()).map_err(|e| format!("failed to write key file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(&path, perms)
                .map_err(|e| format!("failed to set 0600 permissions on key file: {e}"))?;
        }
        println!("saved WOTS one-time key to {} (mode 0600)", path.display());
    }

    println!("scheme:    WOTS+ (BLAKE3, w=16, L=67, zero elliptic curves)");
    println!("pub_seed:  {}", encode_hex(&pk.pub_seed));
    println!("pk_hash:   {}", encode_hex(&pk.pk_hash));
    println!("WARNING:   One-Time Signature key — NEVER sign two distinct messages with the same key.");
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let mut bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut port = DEFAULT_PORT;
    let mut peers: Vec<SocketAddr> = Vec::new();
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                let raw = next_arg(args, &mut i, "--bind")?;
                bind_ip = raw
                    .parse::<IpAddr>()
                    .map_err(|e| format!("invalid --bind IP '{raw}': {e}"))?;
            }
            "--port" => {
                let raw = next_arg(args, &mut i, "--port")?;
                port = raw
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port '{raw}': {e}"))?;
            }
            "--peer" => {
                let raw = next_arg(args, &mut i, "--peer")?;
                let addr = raw
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --peer address '{raw}': {e}"))?;
                peers.push(addr);
            }
            "--data-dir" => {
                data_dir = PathBuf::from(next_arg(args, &mut i, "--data-dir")?);
            }
            other => return Err(format!("unknown flag for run: {other}")),
        }
        i += 1;
    }

    let (genesis, state) = load_genesis_and_state(&data_dir)?;
    let config = NodeConfig {
        bind_addr: SocketAddr::new(bind_ip, port),
        peers,
        data_dir,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start async runtime: {e}"))?;

    rt.block_on(async move {
        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        run_node(config, genesis, state, shutdown)
            .await
            .map_err(|e| format!("node stopped with error: {e}"))
    })
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let mut addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT);
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" => {
                let raw = next_arg(args, &mut i, "--addr")?;
                addr = raw
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --addr '{raw}': {e}"))?;
            }
            "--data-dir" => {
                data_dir = PathBuf::from(next_arg(args, &mut i, "--data-dir")?);
            }
            other => return Err(format!("unknown flag for status: {other}")),
        }
        i += 1;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start async runtime: {e}"))?;

    if let Ok(status) = rt.block_on(query_status(addr)) {
        println!("mode:         live ({addr})");
        println!("state_root:   {}", encode_hex(&status.state_root));
        println!("slot:         {}", status.slot);
        println!("peer_count:   {}", status.peer_count);
        println!("genesis_hash: {}", encode_hex(&status.genesis_hash));
        return Ok(());
    }

    let (genesis, state) = load_genesis_and_state(&data_dir)?;
    println!("mode:         offline snapshot ({})", data_dir.display());
    println!("state_root:   {}", encode_hex(&state.state_root()));
    println!("slot:         {}", state.slot);
    println!("peer_count:   0");
    println!("genesis_hash: {}", encode_hex(&genesis.block_hash));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    let result = match cmd {
        "init-genesis" => cmd_init_genesis(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        "--version" | "-V" => {
            println!("mote-node {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (run with --help)")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
