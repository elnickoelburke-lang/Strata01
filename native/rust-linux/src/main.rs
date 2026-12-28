//! Strata + SemantLink Native Rust/Linux Dual-Link Bonding CLI.
//!
//! Usage examples:
//!   # 1. Probe physical 5G + Starlink/SATCOM NICs against live Strata server.ts:
//!   strata-native probe --http-url http://127.0.0.1:3000 --udp-addr 127.0.0.1:3001 --link0 wwan0 --link1 eth1
//!
//!   # 2. Run live 5G -> SATCOM jamming & XOR-FEC failover demonstration:
//!   strata-native failover-demo --http-url http://127.0.0.1:3000 --udp-addr 127.0.0.1:3001 --link0 auto --link1 auto
//!
//!   # 3. Send a file with XOR-FEC + AES-256-GCM over dual physical NICs:
//!   strata-native send-file --file ./mission.bin --http-url http://127.0.0.1:3000 --udp-addr 127.0.0.1:3001 --fec-k 3 --encrypt
//!
//!   # 4. Run standalone native Rust UDP Bonding Concentrator:
//!   strata-native concentrator --bind 0.0.0.0:3001 --cid <16-hex> --token <session-token>

mod bonding;
mod crypto;
mod fec;
mod gateway;
mod p384;
mod pq_hybrid;
mod reed_solomon;
mod semantlink;
mod tun_router;
mod wire;

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::bonding::{
    bootstrap_http_session, join_http_session, open_pinned_udp_socket, probe_links, run_field_failover_demo,
    run_udp_concentrator, send_bonded_payload, LinkRuntime, SendBondedOptions, TunnelNetworkConfig,
};
use crate::semantlink::{build_semantlink_test_frame, SemantLinkKind};
use crate::tun_router::run_two_way_bonded_tunnel;
use crate::wire::parse_cid_hex;

#[derive(Parser, Debug)]
#[command(
    name = "strata-native",
    version,
    about = "Strata + SemantLink Native Rust/Linux Dual-Link Multi-Path Transport Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start full two-way Linux /dev/net/tun bonded tunnel with ECDH/ECDSA P-384 auto-rotation & NAT keepalives
    Tunnel {
        #[arg(long, default_value = "http://127.0.0.1:3000")]
        http_url: String,
        #[arg(long, default_value = "127.0.0.1:3001")]
        udp_addr: SocketAddr,
        #[arg(long, default_value = "wwan0")]
        link0: String,
        #[arg(long, default_value = "eth1")]
        link1: String,
        #[arg(long, default_value = "strata0")]
        tun_name: String,
        #[arg(long, default_value = "strata-linux-field-01")]
        device_id: String,
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Probe dual physical NICs against a live Strata UDP concentrator
    Probe {
        #[arg(long, default_value = "http://127.0.0.1:3000")]
        http_url: String,
        #[arg(long, default_value = "127.0.0.1:3001")]
        udp_addr: SocketAddr,
        #[arg(long, default_value = "auto")]
        link0: String,
        #[arg(long, default_value = "auto")]
        link1: String,
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Stream a file over dual physical NICs with STRA v1 + XOR-FEC + optional AES-256-GCM
    SendFile {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:3000")]
        http_url: String,
        #[arg(long, default_value = "127.0.0.1:3001")]
        udp_addr: SocketAddr,
        #[arg(long, default_value = "auto")]
        link0: String,
        #[arg(long, default_value = "auto")]
        link1: String,
        #[arg(long, default_value_t = 3)]
        fec_k: usize,
        #[arg(long, default_value_t = false)]
        mirror: bool,
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        #[arg(long, default_value_t = false)]
        drop_link0_shard: bool,
        #[arg(long, default_value_t = 0)]
        satcom_delay_ms: u64,
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Send a priority-mirrored AES-256-GCM SemantLink SL/SD/SA frame across all active links
    SendSemantlink {
        #[arg(long, default_value = "SL")]
        kind: String,
        #[arg(long, default_value = "http://127.0.0.1:3000")]
        http_url: String,
        #[arg(long, default_value = "127.0.0.1:3001")]
        udp_addr: SocketAddr,
        #[arg(long, default_value = "auto")]
        link0: String,
        #[arg(long, default_value = "auto")]
        link1: String,
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Run live 5G + SATCOM packet-loss, XOR-FEC, and RF jamming failover demonstration
    FailoverDemo {
        #[arg(long, default_value = "http://127.0.0.1:3000")]
        http_url: String,
        #[arg(long, default_value = "127.0.0.1:3001")]
        udp_addr: SocketAddr,
        #[arg(long, default_value = "auto")]
        link0: String,
        #[arg(long, default_value = "auto")]
        link1: String,
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Run the privileged Linux TUN gateway sidecar for authenticated Node IPC
    Gateway {
        #[arg(long, default_value = "/run/strata/gateway.sock")]
        socket_path: String,
        #[arg(long, default_value = "strata-gw0")]
        tun_name: String,
        #[arg(long, default_value = "10.88.0.1")]
        gateway_ipv4: String,
        #[arg(long, default_value_t = 24)]
        pool_prefix: u8,
        #[arg(long, default_value_t = 1380)]
        mtu: u16,
    },
    /// Run a standalone native Rust UDP Bonding Concentrator
    Concentrator {
        #[arg(long, default_value = "0.0.0.0:3001")]
        bind: SocketAddr,
        #[arg(long)]
        cid: String,
        #[arg(long, env = "STRATA_SESSION_TOKEN")]
        token: String,
        #[arg(long, default_value_t = false)]
        decrypt_aead: bool,
    },
}

async fn resolve_tunnel_session(
    http_url: &str,
    cid_opt: Option<String>,
    token_opt: Option<String>,
) -> Result<([u8; 8], String, String, TunnelNetworkConfig), String> {
    let boot = match (cid_opt, token_opt) {
        (Some(cid), Some(token)) => join_http_session(http_url, &cid, &token).await?,
        (None, None) => bootstrap_http_session(http_url).await?,
        _ => return Err("Both --cid and --token must be supplied together".into()),
    };
    let cid_bytes = parse_cid_hex(&boot.cid)?;
    Ok((cid_bytes, boot.cid, boot.token, boot.network))
}

async fn resolve_session(
    http_url: &str,
    cid_opt: Option<String>,
    token_opt: Option<String>,
) -> Result<([u8; 8], String, String), String> {
    if let (Some(c), Some(t)) = (cid_opt, token_opt) {
        let cid_bytes = parse_cid_hex(&c)?;
        return Ok((cid_bytes, c, t));
    }
    let boot = bootstrap_http_session(http_url).await?;
    let cid_bytes = parse_cid_hex(&boot.cid)?;
    Ok((cid_bytes, boot.cid, boot.token))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result: Result<(), String> = match cli.command {
        Commands::Tunnel {
            http_url,
            udp_addr,
            link0,
            link1,
            tun_name,
            device_id,
            cid,
            token,
        } => async {
            let (cid_bytes, cid_hex, tok, network) = resolve_tunnel_session(&http_url, cid, token).await?;
            run_two_way_bonded_tunnel(
                &http_url,
                udp_addr,
                &link0,
                &link1,
                &device_id,
                &cid_hex,
                cid_bytes,
                &tok,
                &tun_name,
                &network,
            )
            .await
        }
        .await,

        Commands::Probe {
            http_url,
            udp_addr,
            link0,
            link1,
            cid,
            token,
        } => async {
            let (cid_bytes, cid_hex, tok) = resolve_session(&http_url, cid, token).await?;
            let s0 = open_pinned_udp_socket(Some(&link0), udp_addr)
                .await
                .map_err(|e| format!("Link 0 ({link0}) bind failed: {e}"))?;
            let s1 = open_pinned_udp_socket(Some(&link1), udp_addr)
                .await
                .map_err(|e| format!("Link 1 ({link1}) bind failed: {e}"))?;
            let sockets = vec![s0, s1];
            let mut links = vec![
                LinkRuntime::new(0, format!("5G/Primary ({link0})"), Some(link0)),
                LinkRuntime::new(1, format!("SATCOM/Secondary ({link1})"), Some(link1)),
            ];
            let (healthy, rec_bits) = probe_links(&sockets, &mut links, cid_bytes, &tok, 1).await;
            println!("Session CID: {cid_hex}");
            for l in &links {
                println!(
                    "  Slot {} [{}] healthy={} rtt_ewma={:.1}ms acked={}/{}",
                    l.slot,
                    l.label,
                    l.is_healthy(),
                    l.rtt_ewma_ms,
                    l.acked,
                    l.sent
                );
            }
            println!("Active links: {healthy}/2 | SemantLink recommended quantization: {rec_bits}-bit");
            Ok(())
        }
        .await,

        Commands::SendFile {
            file,
            http_url,
            udp_addr,
            link0,
            link1,
            fec_k,
            mirror,
            encrypt,
            drop_link0_shard,
            satcom_delay_ms,
            cid,
            token,
        } => async {
            let data = fs::read(&file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
            let (cid_bytes, cid_hex, tok) = resolve_session(&http_url, cid, token).await?;
            let s0 = open_pinned_udp_socket(Some(&link0), udp_addr)
                .await
                .map_err(|e| format!("Link 0 bind failed: {e}"))?;
            let s1 = open_pinned_udp_socket(Some(&link1), udp_addr)
                .await
                .map_err(|e| format!("Link 1 bind failed: {e}"))?;
            let sockets = vec![s0, s1];
            let mut links = vec![
                LinkRuntime::new(0, format!("Primary ({link0})"), Some(link0)),
                LinkRuntime::new(1, format!("Secondary ({link1})"), Some(link1)),
            ];
            let report = send_bonded_payload(
                &sockets,
                &mut links,
                cid_bytes,
                &tok,
                &data,
                &SendBondedOptions {
                    stream_id: 10,
                    fec_k,
                    mirror,
                    encrypt_aead: encrypt,
                    drop_first_shard_per_block: drop_link0_shard,
                    jam_link0_after_block: None,
                    satcom_delay_ms,
                },
            )
            .await?;
            println!(
                "Completed CID={cid_hex} bytes={} chunks={} frames={} dropped_link0={} fec_recovered={} acked={} sha256={} semantlink_bits={}",
                data.len(),
                report.total_chunks,
                report.total_frames_sent,
                report.dropped_on_link0,
                report.fec_recoveries_reported,
                report.acked_frames,
                report.sha256_hex,
                report.recommended_quant_bits
            );
            Ok(())
        }
        .await,

        Commands::SendSemantlink {
            kind,
            http_url,
            udp_addr,
            link0,
            link1,
            cid,
            token,
        } => async {
            let sl_kind = match kind.to_uppercase().as_str() {
                "SD" => SemantLinkKind::TemporalDelta,
                "SA" => SemantLinkKind::SemanticAudio,
                _ => SemantLinkKind::VisualStateVector,
            };
            let (cid_bytes, cid_hex, tok) = resolve_session(&http_url, cid, token).await?;
            let s0 = open_pinned_udp_socket(Some(&link0), udp_addr)
                .await
                .map_err(|e| format!("Link 0 bind failed: {e}"))?;
            let s1 = open_pinned_udp_socket(Some(&link1), udp_addr)
                .await
                .map_err(|e| format!("Link 1 bind failed: {e}"))?;
            let sockets = vec![s0, s1];
            let mut links = vec![
                LinkRuntime::new(0, format!("5G ({link0})"), Some(link0)),
                LinkRuntime::new(1, format!("SATCOM ({link1})"), Some(link1)),
            ];
            let (_, rec_bits) = probe_links(&sockets, &mut links, cid_bytes, &tok, 1).await;
            let payload = build_semantlink_test_frame(
                sl_kind,
                rec_bits,
                1,
                b"semantlink-optical-descriptor-vector-v2",
            );
            let report = send_bonded_payload(
                &sockets,
                &mut links,
                cid_bytes,
                &tok,
                &payload,
                &SendBondedOptions {
                    stream_id: 2,
                    fec_k: 2,
                    mirror: true,
                    encrypt_aead: false,
                    drop_first_shard_per_block: false,
                    jam_link0_after_block: None,
                    satcom_delay_ms: 0,
                },
            )
            .await?;
            println!(
                "Dispatched SemantLink {} (CID={cid_hex}, AES-256-GCM, 2x mirrored) frames={} acked={} next_quant={}-bit",
                sl_kind.magic_str(),
                report.total_frames_sent,
                report.acked_frames,
                report.recommended_quant_bits
            );
            Ok(())
        }
        .await,

        Commands::FailoverDemo {
            http_url,
            udp_addr,
            link0,
            link1,
            cid,
            token,
        } => async {
            let (cid_bytes, _cid_hex, tok) = resolve_session(&http_url, cid, token).await?;
            let s0 = open_pinned_udp_socket(Some(&link0), udp_addr)
                .await
                .map_err(|e| format!("Link 0 bind failed: {e}"))?;
            let s1 = open_pinned_udp_socket(Some(&link1), udp_addr)
                .await
                .map_err(|e| format!("Link 1 bind failed: {e}"))?;
            let sockets = vec![s0, s1];
            let mut links = vec![
                LinkRuntime::new(0, format!("5G NR ({link0})"), Some(link0)),
                LinkRuntime::new(1, format!("LEO SATCOM ({link1})"), Some(link1)),
            ];
            run_field_failover_demo(&sockets, &mut links, cid_bytes, &tok).await
        }
        .await,

        Commands::Gateway {
            socket_path,
            tun_name,
            gateway_ipv4,
            pool_prefix,
            mtu,
        } => {
            #[cfg(target_os = "linux")]
            { gateway::run_gateway(&socket_path, &tun_name, &gateway_ipv4, pool_prefix, mtu).await }
            #[cfg(not(target_os = "linux"))]
            { let _ = (socket_path, tun_name, gateway_ipv4, pool_prefix, mtu); Err("gateway sidecar requires Linux".into()) }
        },
        Commands::Concentrator {
            bind,
            cid,
            token,
            decrypt_aead,
        } => run_udp_concentrator(bind, &cid, &token, decrypt_aead).await,
    };

    if let Err(err) = result {
        eprintln!("strata-native error: {err}");
        std::process::exit(1);
    }
}
